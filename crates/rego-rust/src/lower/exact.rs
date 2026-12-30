//! Lowers a statement whose order can be noticed, as `expand.rs` has written
//! it out: the references and comprehensions in it one after the other, each
//! with a step of its own, in OPA's order (`rewriteDynamics` in
//! `v1/ast/compile.go`). `inline.rs` puts back what may stand within another.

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
            // The one that gives the domain its value stands before it.
            Kind::Every { .. } | Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) => {}
            parts => self.parts(parts, out)?,
        }
        self.settled(&kind, out)
    }

    /// Takes the references and comprehensions out of a statement, but for a
    /// side of a `=` or `==` that is one, and a term that is all of it.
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

    /// The parts of a term that may stay itself.
    fn side(&mut self, term: &mut Term, out: &mut Vec<Step>) -> Res<()> {
        match term {
            Term::Ref(reference) => {
                let mut keys = reference.1.iter_mut();
                keys.try_for_each(|key| self.hoist(key, out))
            }
            Term::ArrayCompr(..) | Term::SetCompr(..) | Term::ObjectCompr(..) => Ok(()),
            // An assignment's own call, which is a statement by itself.
            Term::Call(_, args, _) => args.iter_mut().try_for_each(|arg| self.hoist(arg, out)),
            _ => self.hoist(term, out),
        }
    }

    /// Leaves nothing in the term that reads: steps before it do.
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

    /// Gives a term a step of its own, and leaves a variable in its place.
    fn own_step(&mut self, term: &mut Term, out: &mut Vec<Step>) -> Res<()> {
        if self.lifting {
            // `not f(xs[_])` is unsafe: what is negated gives nothing a value.
            self.closed(term)?;
        }
        *term = self.place(term, out)?;
        Ok(())
    }

    /// Lowers a statement in which only a side of a `=` or `==`, or all of it,
    /// still reads something.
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

    /// `a = b`: a reference is evaluated before the other side, and the left
    /// one first.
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

    /// `not f(a.b)` in Rego v1 is `x = a.b; not f(x)`: when `a.b` has no value
    /// the whole statement fails. OPA takes every call and reference out in
    /// this way, but for the negated term itself and the sides of a `=` or a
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

    /// Fails when a term's part has no value yet.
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
    /// Refuses `[x, y] = [x | true]`, whatever gives `x` a value elsewhere. So does
    /// OPA. One that gives nothing else
    /// waits for another statement, as any does here.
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

    /// The variables that OPA takes an equation to give a value. `:=` gives none
    /// to its right side.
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

    /// The variables that OPA takes `a = b` to give a value (`Unify` in
    /// `v1/ast/unify.go`).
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

/// The variables in a part of an equation that is a pattern for a comprehension
/// which gives it nothing (`may_give`).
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

/// What stands for each `_`, which is a variable of its own in OPA.
pub(super) const ANY: Var = Var::MAX;

/// The variables of a term outside its comprehensions, without what a
/// reference starts with and an object's keys.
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

/// The variables that a call's answer gives a value, where an argument is for
/// it: all but those in a set.
pub(super) fn given_by(answer: &Term, out: &mut BTreeSet<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match answer {
        Term::Set(_) => {}
        Term::Array(items) => items.iter().for_each(|item| given_by(item, out)),
        Term::Object(entries) => entries.iter().for_each(|(_, value)| given_by(value, out)),
        _ => all_of(answer, out),
    })
}

/// Which side of a comparison is evaluated in a step before it.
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
