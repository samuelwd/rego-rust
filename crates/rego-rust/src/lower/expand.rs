//! Writes a statement out as the statements OPA makes of it, where their
//! order can be noticed.
//!
//! OPA's compiler takes every call within a statement out of it, into a
//! statement before it (`expandExpr` in `v1/ast/compile.go`), then orders
//! all of them, and then takes out the references and comprehensions
//! (`rewriteDynamics`). So in `data.t.rule >= data.list[_].n` the rule is
//! evaluated first, and its error ends the evaluation when the list is empty;
//! and in `f(input.x, count(xs))` the count is. An error that is lost here
//! can be a condition that never says no, so the order is OPA's to the letter.
//!
//! Most statements can end in no error and go through one list at most: the
//! order of what is in them is never seen, and they stay as they are.

use super::Lower;
use crate::builtins;
use crate::index::is_silent;
use crate::ir::{Callee, Head, Kind, Replacement, Stmt, Target, Term};
use crate::plan::{Op, Root};
use crate::value::{Repr, Value};
use std::cmp::Ordering;

/// A statement as OPA orders it, and the written one it is of.
pub(super) struct Piece {
    pub stmt: Stmt,
    pub of: usize,
    /// Whether its order can be noticed.
    pub exact: bool,
}

/// What a statement holds that makes its order matter.
#[derive(Default)]
struct Look {
    /// Something in it may end in an error.
    noisy: bool,
    /// How many of its references may have several values.
    loops: usize,
    /// How many calls are within others.
    nested: usize,
}

impl Lower<'_> {
    /// The statements OPA makes of these.
    pub(super) fn expand(&mut self, stmts: Vec<Stmt>) -> Vec<Piece> {
        let mut out = Vec::with_capacity(stmts.len());
        for (of, stmt) in stmts.into_iter().enumerate() {
            // What asks for the next one says so.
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
        // The values of its `with`s come first, outside of them, but for a
        // document in a function's place.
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

    /// Takes the calls out of a statement that stand within something.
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

    /// Puts a variable in a term's place, and a statement that gives it the
    /// term's value.
    pub(super) fn take(&mut self, term: &mut Term, out: &mut Vec<Kind>) {
        let var = Term::Var(self.between());
        let taken = std::mem::replace(term, var.clone());
        out.push(Kind::Unify(var, taken));
    }

    /// Takes the calls out of a term, those within a call before it.
    pub(super) fn calls(&mut self, term: &mut Term, out: &mut Vec<Kind>) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Call(_, args, _) => {
                args.iter_mut().for_each(|arg| self.calls(arg, out));
                self.take(term, out);
            }
            // A call of a function over its parts.
            Term::Template(_) => self.take(term, out),
            Term::Ref(reference) => {
                let (head, keys) = &mut **reference;
                // `some x in a.b` goes through `a.b[_]`, which is one.
                if let Head::Term(Term::Ref(inner)) = head {
                    let (start, mut path) = std::mem::replace(&mut **inner, (Head::Input, vec![]));
                    path.append(keys);
                    (*head, *keys) = (start, path);
                }
                if let Head::Term(head) = head {
                    self.calls(head, out);
                }
                keys.iter_mut().for_each(|key| self.calls(key, out));
                // A reference starts at a variable.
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
        // What `not` negates is always taken apart.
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
            // Bodies of their own.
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

    /// Whether statements of a body of their own are noisy.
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
                // What prints stays in its place, as what may end in an error does.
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

/// Whether evaluating the term, its calls taken out, reads anything.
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

/// Puts the members of a set, and an object's entries by their keys, in the
/// order OPA keeps them in. Of two members that are the same the first is left,
/// and of two entries with the same key the first key, with the last value.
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

/// Whether two terms are the same as they are written.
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

/// OPA's order of terms (`Compare` in `v1/ast/compare.go`): by kind first.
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

/// A built-in's name comes after `data.t.f` when its text does. One that the
/// host adds comes after the last of both that is before it.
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
