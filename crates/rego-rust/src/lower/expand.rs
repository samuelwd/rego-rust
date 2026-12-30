//! Splits a statement into the same statements as OPA, if their order can affect the
//! result.
//!
//! OPA's compiler moves every nested call to a statement before the one that contains it
//! (`expandExpr` in `v1/ast/compile.go`). It then orders all statements, and after that
//! moves the references and comprehensions (`rewriteDynamics`). In
//! `data.t.rule >= data.list[_].n`, the rule is therefore evaluated first, and an error in
//! the rule ends the evaluation even if the list is empty. In `f(input.x, count(xs))`,
//! `count` is evaluated first. The order here must be exactly the same as in OPA. If an
//! error were lost, a condition that should end the evaluation could be passed over.
//!
//! Most statements can't cause an error, and iterate over at most one list without a
//! nested call. The order in which their parts are evaluated then makes no difference, and
//! they aren't split. A negated expression is always split.

use super::Lower;
use crate::builtins;
use crate::index::is_silent;
use crate::ir::{Callee, Head, Kind, Replacement, Stmt, Target, Term};
use crate::plan::{Op, Root};
use crate::value::{Repr, Value};
use std::cmp::Ordering;

/// A statement to order: a whole statement of the body, or one that a statement was split
/// into.
pub(super) struct Piece {
    pub stmt: Stmt,
    /// The position in the body of the original statement.
    pub of: usize,
    /// Whether the order in which the statement's parts are evaluated can affect the
    /// result.
    pub exact: bool,
}

/// The properties of a statement that decide whether its evaluation order matters.
#[derive(Default)]
struct Look {
    /// Whether a part of the statement can end the evaluation with an error.
    noisy: bool,
    /// The number of keys that can make a reference have several values.
    loops: usize,
    /// The number of nested calls.
    nested: usize,
}

impl Lower<'_> {
    /// Returns the statements to order. Statements whose evaluation order matters are
    /// split as in OPA.
    pub(super) fn expand(&mut self, stmts: Vec<Stmt>) -> Vec<Piece> {
        let mut out = Vec::with_capacity(stmts.len());
        for (of, stmt) in stmts.into_iter().enumerate() {
            // The caller checks the watch next, and returns the error.
            if self.watch.is_due() {
                break;
            }
            let exact = self.is_exact(&stmt);
            if exact {
                self.expand_one(stmt, of, &mut out);
            } else {
                out.push(Piece { stmt, of, exact });
            }
        }
        out
    }

    fn expand_one(&mut self, mut stmt: Stmt, of: usize, out: &mut Vec<Piece>) {
        // The values of the `with` modifiers are evaluated first and aren't affected by
        // them. A rule or package that replaces a function isn't evaluated here.
        let mut first = Vec::new();
        for with in &mut stmt.with {
            if let Replacement::Term(value) = &mut with.value {
                self.calls(value, &mut first);
            }
        }
        for with in &mut stmt.with {
            if let Replacement::Term(value) = &mut with.value
                && reads(value)
                && !(matches!(with.target, Target::Call(_)) && self.is_document(value))
            {
                self.take(value, &mut first);
            }
        }
        let mut taken = Vec::new();
        self.kind_calls(&mut stmt.kind, &mut taken);
        let mut piece = |kind: Kind, with: &[crate::ir::With]| {
            out.push(Piece {
                stmt: Stmt {
                    location: stmt.location.clone(),
                    kind,
                    with: with.to_vec(),
                },
                of,
                exact: true,
            });
        };
        first.into_iter().for_each(|kind| piece(kind, &[]));
        taken.into_iter().for_each(|kind| piece(kind, &stmt.with));
        piece(stmt.kind, &stmt.with);
    }

    /// Moves the nested calls of a statement to statements before it. A call that is the
    /// whole statement stays in place.
    fn kind_calls(&mut self, kind: &mut Kind, out: &mut Vec<Kind>) {
        match kind {
            Kind::Term(Term::Call(_, args, _)) => args.iter_mut().for_each(|a| self.calls(a, out)),
            Kind::Term(term) => self.calls(term, out),
            Kind::Unify(a, b) | Kind::Assign(a, b) => {
                self.calls(a, out);
                self.calls(b, out);
            }
            Kind::Every { domain, .. } => {
                self.calls(domain, out);
                self.take(domain, out);
            }
            Kind::NotExpr(inner) => self.kind_calls(&mut inner.kind, out),
            Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) | Kind::Print(_) => {}
        }
    }

    /// Replaces a term with a new variable, and adds a statement that gives the variable
    /// the term's value.
    pub(super) fn take(&mut self, term: &mut Term, out: &mut Vec<Kind>) {
        let var = Term::Var(self.between());
        let taken = std::mem::replace(term, var.clone());
        out.push(Kind::Unify(var, taken));
    }

    /// Moves the calls in a term, including the term itself, to statements of their own.
    /// Calls in the arguments of a call come before that call.
    pub(super) fn calls(&mut self, term: &mut Term, out: &mut Vec<Kind>) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Call(_, args, _) => {
                args.iter_mut().for_each(|arg| self.calls(arg, out));
                self.take(term, out);
            }
            // In OPA, a template string is a call with its parts as arguments.
            Term::Template(_) => self.take(term, out),
            Term::Ref(reference) => {
                let (head, keys) = &mut **reference;
                // `some x in a.b` iterates over `a.b[_]`, which here is a reference that
                // starts with the reference `a.b`. They are joined into one reference.
                if let Head::Term(Term::Ref(inner)) = head {
                    let (start, mut path) = std::mem::replace(&mut **inner, (Head::Input, vec![]));
                    path.append(keys);
                    (*head, *keys) = (start, path);
                }
                if let Head::Term(head) = head {
                    self.calls(head, out);
                }
                keys.iter_mut().for_each(|key| self.calls(key, out));
                // After this, a reference starts with `input`, `data`, or a variable.
                if let Head::Term(head) = head
                    && !matches!(head, Term::Var(_))
                {
                    self.take(head, out);
                }
            }
            Term::Array(items) | Term::Set(items) => {
                items.iter_mut().for_each(|item| self.calls(item, out));
            }
            Term::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
                self.calls(key, out);
                self.calls(value, out);
            }),
            Term::Const(_)
            | Term::Var(_)
            | Term::Wildcard
            | Term::ArrayCompr(..)
            | Term::SetCompr(..)
            | Term::ObjectCompr(..) => {}
        });
    }

    fn is_exact(&self, stmt: &Stmt) -> bool {
        // A negated expression is always split, because its nested calls are evaluated
        // outside of the `not`.
        if matches!(stmt.kind, Kind::NotExpr(_)) {
            return true;
        }
        let mut look = Look::default();
        self.look_at(stmt, &mut look);
        look.noisy || look.loops > 1 || look.loops > 0 && look.nested > 0
    }

    fn look_at(&self, stmt: &Stmt, look: &mut Look) {
        for with in &stmt.with {
            match (&with.target, &with.value) {
                (Target::Call(_), _) | (_, Replacement::Call(_)) => look.noisy = true,
                (_, Replacement::Term(value)) => self.look(value, look),
            }
        }
        match &stmt.kind {
            Kind::Term(Term::Call(callee, args, _)) => {
                look.noisy |= !silent(*callee);
                args.iter().for_each(|arg| self.look(arg, look));
            }
            Kind::Term(term) => self.look(term, look),
            Kind::Unify(a, b) | Kind::Assign(a, b) => {
                self.look(a, look);
                self.look(b, look);
            }
            Kind::Every { domain, .. } => self.look(domain, look),
            // These have bodies of their own.
            Kind::NotExpr(_) | Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) | Kind::Print(_) => {
            }
        }
    }

    fn look(&self, term: &Term, look: &mut Look) {
        if look.noisy {
            return;
        }
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Const(_) | Term::Var(_) | Term::Wildcard => {}
            Term::Ref(reference) => {
                match &reference.0 {
                    Head::Input => {}
                    Head::Data => look.noisy |= matches!(self.root(&reference.1).0, Root::Node(_)),
                    Head::Term(head) => self.look(head, look),
                }
                let several = |key: &Term| !matches!(key, Term::Const(_) | Term::Ref(_));
                look.loops += reference.1.iter().filter(|key| several(key)).count();
                reference.1.iter().for_each(|key| self.look(key, look));
            }
            Term::Call(callee, args, _) => {
                look.nested += 1;
                look.noisy |= !silent(*callee);
                args.iter().for_each(|arg| self.look(arg, look));
            }
            Term::Array(items) | Term::Set(items) => {
                items.iter().for_each(|item| self.look(item, look));
            }
            Term::Object(entries) => {
                let computed = |(key, _): &(Term, Term)| !matches!(key, Term::Const(_));
                look.noisy |= entries.len() > 1 && entries.iter().any(computed);
                entries.iter().for_each(|(key, value)| {
                    self.look(key, look);
                    self.look(value, look);
                });
            }
            Term::ArrayCompr(head, body) | Term::SetCompr(head, body) => {
                let mut inner = Look::default();
                self.look(head, &mut inner);
                self.look_in(&body.stmts, &mut inner);
                look.noisy |= inner.noisy;
            }
            Term::ObjectCompr(..) | Term::Template(_) => look.noisy = true,
        });
    }

    /// Adds the properties of the statements of a nested body to `look`.
    fn look_in(&self, stmts: &[Stmt], look: &mut Look) {
        for stmt in stmts {
            self.look_at(stmt, look);
            match &stmt.kind {
                Kind::Every { body, .. } | Kind::NotBody(body) => self.look_in(&body.stmts, look),
                Kind::And(a, b) | Kind::Or(a, b) => {
                    self.look_in(&a.stmts, look);
                    self.look_in(&b.stmts, look);
                }
                Kind::NotExpr(inner) => self.look_in(std::slice::from_ref(&**inner), look),
                // A `print` must keep its place in the order, like a statement that can
                // cause an error.
                Kind::Print(_) => look.noisy = true,
                Kind::Term(_) | Kind::Unify(..) | Kind::Assign(..) => {}
            }
        }
    }
}

fn silent(callee: Callee) -> bool {
    match callee {
        Callee::Builtin(builtin) => is_silent(builtin.name) || Op::of(builtin.name).is_some(),
        Callee::Func(_) | Callee::Custom(_) => false,
    }
}

/// Returns whether the term, after its calls were moved out, still contains something to
/// evaluate, such as a reference or a comprehension.
pub(super) fn reads(term: &Term) -> bool {
    match term {
        Term::Const(_) | Term::Var(_) | Term::Wildcard => false,
        Term::Array(items) | Term::Set(items) => items.iter().any(reads),
        Term::Object(entries) => entries
            .iter()
            .any(|(key, value)| reads(key) || reads(value)),
        _ => true,
    }
}

/// Sorts the members of a set, or the entries of an object by their keys, in OPA's order.
/// If two members are the same, the first is kept. If two entries have the same key, the
/// first key is kept with the last value.
pub fn sort(term: &mut Term) {
    match term {
        Term::Set(items) => {
            items.sort_by(order);
            items.dedup_by(|later, first| same(later, first));
        }
        Term::Object(entries) => {
            entries.sort_by(|a, b| order(&a.0, &b.0));
            entries.dedup_by(|later, first| {
                let twice = same(&later.0, &first.0);
                if twice {
                    std::mem::swap(&mut later.1, &mut first.1);
                }
                twice
            });
        }
        _ => {}
    }
}

/// Returns whether two terms can be treated as duplicates. Constants compare by
/// value, so `1` and `1.0` match. Object terms, comprehensions, template strings,
/// and `_` never match.
pub(super) fn same(a: &Term, b: &Term) -> bool {
    let lists =
        |a: &[Term], b: &[Term]| a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b));
    match (a, b) {
        (Term::Const(a), Term::Const(b)) => a == b,
        (Term::Var(a), Term::Var(b)) => a == b,
        (Term::Ref(a), Term::Ref(b)) => {
            let heads = match (&a.0, &b.0) {
                (Head::Term(a), Head::Term(b)) => same(a, b),
                (Head::Data, Head::Data) | (Head::Input, Head::Input) => true,
                _ => false,
            };
            heads && lists(&a.1, &b.1)
        }
        (Term::Call(f, a, _), Term::Call(g, b, _)) => name(*f) == name(*g) && lists(a, b),
        (Term::Array(a), Term::Array(b)) | (Term::Set(a), Term::Set(b)) => lists(a, b),
        _ => false,
    }
}

/// Compares two terms in OPA's order (`Compare` in `v1/ast/compare.go`), first by kind.
fn order(a: &Term, b: &Term) -> Ordering {
    let lists = |a: &[Term], b: &[Term]| -> Ordering {
        let differ = a.iter().zip(b).map(|(a, b)| order(a, b));
        let first = differ.into_iter().find(|order| order.is_ne());
        first.unwrap_or_else(|| a.len().cmp(&b.len()))
    };
    kind(a).cmp(&kind(b)).then_with(|| match (a, b) {
        (Term::Const(a), Term::Const(b)) => a.cmp(b),
        (Term::Var(a), Term::Var(b)) => a.cmp(b),
        (Term::Ref(a), Term::Ref(b)) => {
            let head = |head: &Head| match head {
                Head::Term(_) => 0,
                Head::Data => 1,
                Head::Input => 2,
            };
            let heads = match (&a.0, &b.0) {
                (Head::Term(a), Head::Term(b)) => order(a, b),
                (a, b) => head(a).cmp(&head(b)),
            };
            heads.then_with(|| lists(&a.1, &b.1))
        }
        (Term::Call(f, a, _), Term::Call(g, b, _)) => {
            name(*f).cmp(&name(*g)).then_with(|| lists(a, b))
        }
        (Term::Array(a), Term::Array(b)) | (Term::Set(a), Term::Set(b)) => lists(a, b),
        (Term::Object(a), Term::Object(b)) => {
            let part = |a: &[(Term, Term)], b: &[(Term, Term)]| {
                let differ = a.iter().zip(b).map(|(a, b)| order(&a.0, &b.0));
                differ.into_iter().find(|order| order.is_ne())
            };
            part(a, b).unwrap_or_else(|| a.len().cmp(&b.len()))
        }
        _ => Ordering::Equal,
    })
}

/// Returns the sort key for the name of a function. A function of the policy sorts as
/// `data`, and a built-in function by its name. A function that the host adds sorts right
/// after the last of these names that comes before its own.
fn name(callee: Callee) -> (&'static str, bool, usize) {
    match callee {
        Callee::Builtin(builtin) => (builtin.name, false, 0),
        Callee::Func(id) => ("data", false, id),
        Callee::Custom(custom) => {
            let last = builtins::last_before(custom.after.into());
            (last, true, custom.id.into())
        }
    }
}

fn kind(term: &Term) -> u8 {
    match term {
        Term::Const(Value(Repr::Null)) => 0,
        Term::Const(Value(Repr::Bool(_))) => 1,
        Term::Const(Value(Repr::Number(_))) => 2,
        Term::Const(Value(Repr::String(..)) | Value(Repr::Bytes(_))) => 3,
        Term::Template(_) => 4,
        Term::Var(_) | Term::Wildcard => 5,
        Term::Ref(_) => 6,
        Term::Const(Value(Repr::Array(_))) | Term::Array(_) => 7,
        Term::Const(Value(Repr::Object(_))) | Term::Object(_) => 8,
        Term::Const(Value(Repr::Set(_))) | Term::Set(_) => 9,
        Term::ArrayCompr(..) => 10,
        Term::ObjectCompr(..) => 11,
        Term::SetCompr(..) => 12,
        Term::Call(..) => 13,
    }
}
