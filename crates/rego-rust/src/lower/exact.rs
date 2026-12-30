//! Lowers a statement whose evaluation order can affect the result, after `expand.rs` has
//! split it. Each reference and comprehension in the statement gets a step of its own, in
//! OPA's order (`rewriteDynamics` in `v1/ast/compile.go`). Afterward, `inline.rs` puts the
//! terms back into the steps that use them, where the order doesn't matter.

use super::terms::{may_give, same_keys};
use super::{Fail, Lower, Res, unsafe_error};
use crate::ir::{self, Callee, Head, Kind, Term, Var};
use crate::plan::Step;
use std::collections::BTreeSet;

impl Lower<'_> {
    pub(super) fn exact(&mut self, kind: &Kind, out: &mut Vec<Step>) -> Res<()> {
        let mut kind = kind.clone();
        match &mut kind {
            Kind::NotExpr(inner) => return self.not_expr(inner, out),
            // `expand.rs` has already moved the domain of `every` to a statement before
            // this one. The others have bodies of their own.
            Kind::Every { .. } | Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) => {}
            parts => self.parts(parts, out)?,
        }
        self.settled(&kind, out)
    }

    /// Moves the references and comprehensions of a statement to steps of their own. A
    /// reference or comprehension that is a whole side of `=` or `==`, or the whole
    /// statement, stays in place.
    pub(super) fn parts(&mut self, kind: &mut Kind, out: &mut Vec<Step>) -> Res<()> {
        match kind {
            Kind::Term(Term::Call(callee, args, _)) => {
                let equal = is_equal(*callee) && args.len() == 2;
                for arg in args {
                    match equal {
                        true => self.side(arg, out)?,
                        false => self.hoist(arg, out)?,
                    }
                }
                Ok(())
            }
            Kind::Term(term) => self.side(term, out),
            Kind::Unify(a, b) | Kind::Assign(a, b) => {
                self.side(a, out)?;
                self.side(b, out)
            }
            _ => Ok(()),
        }
    }

    /// Moves the references and comprehensions inside a term to steps of their own. The
    /// term itself stays in place, even if it is one.
    fn side(&mut self, term: &mut Term, out: &mut Vec<Step>) -> Res<()> {
        match term {
            Term::Ref(reference) => {
                let mut keys = reference.1.iter_mut();
                keys.try_for_each(|key| self.hoist(key, out))
            }
            Term::ArrayCompr(..) | Term::SetCompr(..) | Term::ObjectCompr(..) => Ok(()),
            // The call of an equation, which `expand.rs` leaves only if the call is a
            // whole side, stays in place too.
            Term::Call(_, args, _) => args.iter_mut().try_for_each(|arg| self.hoist(arg, out)),
            _ => self.hoist(term, out),
        }
    }

    /// Moves every reference and comprehension in the term, including the term itself, to
    /// steps before it, and replaces each with a variable.
    pub(super) fn hoist(&mut self, term: &mut Term, out: &mut Vec<Step>) -> Res<()> {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Ref(reference) => {
                let mut keys = reference.1.iter_mut();
                keys.try_for_each(|key| self.hoist(key, out))?;
                self.own_step(term, out)
            }
            Term::ArrayCompr(..) | Term::SetCompr(..) | Term::ObjectCompr(..) => {
                self.own_step(term, out)
            }
            Term::Array(items) | Term::Set(items) => {
                items.iter_mut().try_for_each(|item| self.hoist(item, out))
            }
            Term::Object(entries) => entries.iter_mut().try_for_each(|(key, value)| {
                self.hoist(key, out)?;
                self.hoist(value, out)
            }),
            _ => Ok(()),
        })
    }

    /// Evaluates a term in a step of its own, and replaces the term with a variable.
    fn own_step(&mut self, term: &mut Term, out: &mut Vec<Step>) -> Res<()> {
        if self.lifting {
            // `not f(xs[_])` is unsafe, because a negated expression can't give a value to
            // a variable.
            self.closed(term)?;
        }
        *term = self.place(term, out)?;
        Ok(())
    }

    /// Lowers a statement that [`Lower::parts`] has processed. Only a whole side of `=` or
    /// `==`, or the whole statement, can still be a reference or comprehension.
    fn settled(&mut self, kind: &Kind, out: &mut Vec<Step>) -> Res<()> {
        let two = |a: &Term, b: &Term| match (a, b) {
            (Term::Ref(_), Term::Ref(_)) => First::Left,
            (_, Term::Ref(_)) if is_compr(a) => First::Right,
            _ => First::Any,
        };
        match kind {
            Kind::Term(Term::Call(callee, args, at)) if is_equal(*callee) && args.len() == 2 => {
                let (mut a, mut b) = (args[0].clone(), args[1].clone());
                match two(&a, &b) {
                    First::Left => a = self.place(&a, out)?,
                    First::Right => b = self.place(&b, out)?,
                    First::Any => {}
                }
                self.kind(&Kind::Term(Term::Call(*callee, vec![a, b], *at)), out)
            }
            Kind::Unify(a, b) => match self.attempt(out, |l, out| l.sides(a, b, out)) {
                Err(Fail::Unsafe(_)) => self.unify(a, b, out),
                done => done,
            },
            kind => self.kind(kind, out),
        }
    }

    /// Lowers `a = b`. A reference is evaluated before the other side. If both sides are
    /// references, the left one is evaluated first.
    fn sides(&mut self, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        match (a, b) {
            _ if !self.may_give(a, b) => self.compared(a, b, out),
            (Term::Ref(_), Term::Ref(_)) => {
                let a = self.place(a, out)?;
                self.match_to(&a, b, out)
            }
            (Term::Ref(_), _) => self.match_to(b, a, out),
            (_, Term::Ref(_)) => self.match_to(a, b, out),
            _ if is_compr(a) => self.match_to(b, a, out),
            _ if is_compr(b) => self.match_to(a, b, out),
            _ => self.unify(a, b, out),
        }
    }

    /// Lowers a `not`. In Rego v1, `not f(a.b)` means `x = a.b; not f(x)`, so the whole
    /// statement fails if `a.b` is undefined. OPA moves every call and reference out of
    /// the `not` in this way, except for the negated term itself and the sides of `=` or
    /// `==`.
    /// <https://www.openpolicyagent.org/docs/policy-reference/keywords/not>
    fn not_expr(&mut self, inner: &mut ir::Stmt, out: &mut Vec<Step>) -> Res<()> {
        let lifting = std::mem::replace(&mut self.lifting, true);
        let parts = self.parts(&mut inner.kind, out);
        self.lifting = lifting;
        parts?;
        let before = std::mem::replace(&mut self.negated, true);
        let mut steps = Vec::new();
        let result = self.settled(&inner.kind, &mut steps);
        self.negated = before;
        result?;
        let steps = super::inline::inline(steps, &mut [], &self.between, &self.watch);
        out.push(Step::Not(super::guards::fold(steps)));
        Ok(())
    }

    /// Fails if a variable in the term, outside of its calls and comprehensions, has no
    /// value yet.
    pub(super) fn closed(&self, term: &Term) -> Res<()> {
        match term {
            Term::Var(var) if !self.is_bound(*var) => self.unsafe_var(*var),
            Term::Wildcard => Err(Fail::Unsafe("_".into())),
            Term::Ref(reference) => {
                if let Head::Term(head) = &reference.0 {
                    self.closed(head)?;
                }
                reference.1.iter().try_for_each(|t| self.closed(t))
            }
            Term::Array(items) | Term::Set(items) => items.iter().try_for_each(|t| self.closed(t)),
            Term::Object(entries) => entries
                .iter()
                .try_for_each(|(k, v)| self.closed(k).and_then(|()| self.closed(v))),
            _ => Ok(()),
        }
    }
}

impl Lower<'_> {
    /// Makes an unsafe-variable error final for `[x, y] = [x | true]` if `x` is
    /// still unbound when the statement is tried, even if a later statement could
    /// bind it. The equation would bind every variable its comprehensions still need
    /// (`early`) and at least one other variable. Otherwise, returns `done` unchanged.
    pub(super) fn not_from_itself(&self, kind: &Kind, early: &[Var], done: Res<()>) -> Res<()> {
        let (Err(Fail::Unsafe(_)), Some(var)) = (&done, early.first()) else {
            return done;
        };
        let mut given = BTreeSet::new();
        if let Kind::Unify(a, b) | Kind::Assign(a, b) = kind {
            self.gives(a, b, &mut given);
        }
        let new = |var: &&Var| (**var == ANY || !self.is_bound(**var)) && !early.contains(var);
        let others = given.iter().any(|var| new(&var));
        if others && early.iter().all(|var| given.contains(var)) {
            let name = &self.names[*var as usize];
            return Err(Fail::Hard(unsafe_error(name, &self.location)));
        }
        done
    }

    /// Returns the variables that OPA's ordering takes an equation to give a
    /// value. `:=` gives none to the variables of its right side.
    pub(super) fn given(&self, kind: &Kind) -> BTreeSet<Var> {
        let mut given = BTreeSet::new();
        if let Kind::Unify(a, b) | Kind::Assign(a, b) = kind {
            self.gives(a, b, &mut given);
        }
        if let Kind::Assign(_, b) = kind {
            let mut right = BTreeSet::new();
            all_of(b, &mut right);
            given.retain(|var| !right.contains(var));
        }
        given
    }

    /// Adds the variables that `a = b` gives a value according to OPA (`Unify` in
    /// `v1/ast/unify.go`) to `given`.
    fn gives(&self, a: &Term, b: &Term, given: &mut BTreeSet<Var>) {
        let known = |term: &Term, given: &BTreeSet<Var>| {
            let mut read = BTreeSet::new();
            all_of(term, &mut read);
            read.iter()
                .all(|v| *v != ANY && self.is_bound(*v) || given.contains(v))
        };
        match (a, b) {
            (Term::Array(xs), Term::Array(ys)) if xs.len() == ys.len() => {
                xs.iter().zip(ys).for_each(|(a, b)| self.gives(a, b, given));
            }
            (Term::Object(xs), Term::Object(ys)) => {
                for (a, b) in same_keys(xs, ys).unwrap_or_default() {
                    self.gives(a, b, given);
                }
            }
            (Term::Array(_), other) | (other, Term::Array(_)) if is_compr(other) => {
                all_of(a, given);
                all_of(b, given);
            }
            (Term::ObjectCompr(..), Term::Object(_)) => all_of(b, given),
            (Term::Var(_), other) | (other, Term::Var(_)) if known(other, given) => {
                all_of(a, given);
                all_of(b, given);
            }
            (Term::Var(var), other) | (other, Term::Var(var)) if self.is_bound(*var) => {
                all_of(other, given);
            }
            (Term::Ref(_) | Term::Call(..), other) | (other, Term::Ref(_) | Term::Call(..))
                if self.closed(a).is_ok() || self.closed(b).is_ok() =>
            {
                all_of(other, given);
            }
            _ => {}
        }
    }
}

/// Finds each part of an equation that matches a pattern with a comprehension
/// that gives the pattern no values (`may_give`), and adds the variables of the
/// pattern to `lacking`.
pub(super) fn denied(a: &Term, b: &Term, lacking: &mut BTreeSet<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match (a, b) {
        (Term::Array(xs), Term::Array(ys)) if xs.len() == ys.len() => {
            xs.iter().zip(ys).for_each(|(a, b)| denied(a, b, lacking));
        }
        (Term::Object(xs), Term::Object(ys)) => {
            let pairs = same_keys(xs, ys).unwrap_or_default();
            pairs.iter().for_each(|(a, b)| denied(a, b, lacking));
        }
        (pattern, other) | (other, pattern) if is_compr(other) && !may_give(a, b) => {
            all_of(pattern, lacking);
        }
        _ => {}
    });
}

/// Stands for every `_` in a set of variables. In OPA, each `_` is a variable of its own.
pub(super) const ANY: Var = Var::MAX;

/// Adds the variables of a term to `out`, except for those in comprehensions, at the start
/// of references, and in the keys of objects.
fn all_of(term: &Term, out: &mut BTreeSet<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
        Term::Var(var) => {
            out.insert(*var);
        }
        Term::Wildcard => {
            out.insert(ANY);
        }
        Term::Ref(reference) => reference.1.iter().for_each(|key| all_of(key, out)),
        Term::Array(items) | Term::Set(items) | Term::Call(_, items, _) => {
            items.iter().for_each(|item| all_of(item, out));
        }
        Term::Object(entries) => entries.iter().for_each(|(_, value)| all_of(value, out)),
        _ => {}
    })
}

/// Adds the variables that get a value from the result of a call to `out`. `answer` is the
/// extra argument that takes the result. Variables in a set or in the key of an object
/// don't get a value.
pub(super) fn given_by(answer: &Term, out: &mut BTreeSet<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match answer {
        Term::Set(_) => {}
        Term::Array(items) => items.iter().for_each(|item| given_by(item, out)),
        Term::Object(entries) => entries.iter().for_each(|(_, value)| given_by(value, out)),
        _ => all_of(answer, out),
    })
}

/// Which side of a comparison is evaluated first, in a step of its own.
enum First {
    Left,
    Right,
    Any,
}

pub(super) fn is_equal(callee: Callee) -> bool {
    matches!(callee, Callee::Builtin(builtin) if builtin.name == "equal")
}

fn is_compr(term: &Term) -> bool {
    matches!(
        term,
        Term::ArrayCompr(..) | Term::SetCompr(..) | Term::ObjectCompr(..)
    )
}
