//! Statements that OPA takes although something in them never gets a value.
//!
//! A statement with a comprehension that reads a variable of the same body is
//! one (`reorderBodyForSafety` in `v1/ast/compile.go`). In `y == [1 | x]` nothing
//! gives `y` a value as far as the order goes: a statement that reads `y` is
//! refused. But the evaluation makes both sides equal, so `y` has one, which the
//! head of the rule may use.
//!
//! Such a statement is taken only when no other can give `y` its value. In
//! `not y == [1 | x]; y = input.y` the `not` waits for `y`, as every statement
//! does.

use super::exact::{ANY, denied, is_equal};
use super::expand::Piece;
use super::{Fail, Lower, Res};
use crate::ir::{Head, Kind, Term, Var};
use crate::plan::{Expr, Pattern, Step};
use crate::value::{Repr, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Where in a statement a variable stands.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// Where an equation gives it a value.
    Open,
    /// In a set or an object's key, which is equal to nothing without it.
    Fixed,
    /// In the key of a reference, which goes through every key.
    Key,
    /// At the start of a reference, or as an argument.
    Read,
    /// In a call within the statement, which OPA makes a statement before it.
    Before,
}

/// When a statement that lacks something is taken: what gives a value comes
/// before what only tests one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    /// An equation, which makes its sides equal.
    Equation,
    /// An array, an object or a set. The references in it go through their keys,
    /// as in `[input.xs[k], [1 | x]]`.
    Holds,
    /// Any other: a `not`, and a comparison that never holds.
    Test,
}

/// What a statement holds.
#[derive(Default)]
struct Seen {
    /// What its comprehensions read from around them.
    closures: BTreeSet<Var>,
    /// Its other variables, with `ANY` for each `_`.
    vars: Vec<(Var, Place)>,
}

enum Shape<'t> {
    Equation(&'t Term, &'t Term),
    /// An array, an object or a set as a statement, which always holds.
    Holds(&'t Term),
    Other,
}

impl Seen {
    fn see(&mut self, term: &Term, at: Place) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Const(_) => {}
            Term::Var(var) => self.vars.push((*var, at)),
            Term::Wildcard => self.vars.push((ANY, at)),
            Term::Ref(reference) => {
                let (inside, key) = match at {
                    Place::Before => (at, at),
                    _ => (Place::Read, Place::Key),
                };
                match &reference.0 {
                    Head::Term(head @ Term::Var(_)) => self.see(head, inside),
                    // OPA gives what else a reference starts with a statement
                    // of its own.
                    Head::Term(head) => self.see(head, Place::Before),
                    Head::Input | Head::Data => {}
                }
                reference.1.iter().for_each(|term| self.see(term, key));
            }
            Term::Call(_, args, _) => args.iter().for_each(|arg| self.see(arg, Place::Before)),
            Term::Array(items) => items.iter().for_each(|item| self.see(item, at)),
            Term::Set(items) => {
                let at = fixed(at);
                items.iter().for_each(|item| self.see(item, at));
            }
            Term::Object(entries) => entries.iter().for_each(|(key, value)| {
                self.see(key, fixed(at));
                self.see(value, at);
            }),
            Term::ArrayCompr(_, body) | Term::SetCompr(_, body) | Term::ObjectCompr(_, body) => {
                if at != Place::Before {
                    self.closures.extend(&body.outer);
                }
            }
            // A call over its parts.
            Term::Template(_) => {}
        });
    }

    /// A side of an equation. A call there is of the statement itself.
    fn side(&mut self, term: &Term) {
        match term {
            Term::Call(_, args, _) => args.iter().for_each(|arg| self.see(arg, Place::Read)),
            _ => self.see(term, Place::Open),
        }
    }
}

fn fixed(at: Place) -> Place {
    match at {
        Place::Open => Place::Fixed,
        Place::Fixed | Place::Key | Place::Read | Place::Before => at,
    }
}

impl Lower<'_> {
    /// Lowers a statement all of whose variables get a value. In
    /// `[{"name": n}] = [{k: v | some k, v in x}]`, `n` has one that no other
    /// statement may read, as OPA sees it.
    pub(super) fn strict(&mut self, piece: &Piece, out: &mut Vec<Step>) -> Res<()> {
        let mut lacking = BTreeSet::new();
        let mut seen = Seen::default();
        if let Kind::Unify(a, b) | Kind::Assign(a, b) = &piece.stmt.kind {
            denied(a, b, &mut lacking);
            if !lacking.is_empty() {
                seen.side(a);
                seen.side(b);
                let given = self.given(&piece.stmt.kind);
                // One in the key of a reference goes through every key.
                let keys = |var: &Var| seen.vars.contains(&(*var, Place::Key));
                let known = |var: &Var| *var == ANY || self.is_bound(*var) || given.contains(var);
                lacking.retain(|var| !known(var) && !keys(var));
            }
        }
        self.stmt(piece, out)?;
        let Some(first) = lacking.first() else {
            return Ok(());
        };
        if self.of_this_body(&seen.closures).is_empty() {
            return self.unsafe_var(*first);
        }
        self.hide(&lacking);
        Ok(())
    }

    /// Those of the variables that get their value in this body.
    fn of_this_body(&self, vars: &BTreeSet<Var>) -> Vec<Var> {
        let around = &self.trail[..self.around.min(self.trail.len())];
        let own = vars.iter().filter(|var| !around.contains(var));
        own.copied().collect()
    }

    /// Leaves the variables with the value that they have, which the other
    /// statements may not read.
    fn hide(&mut self, vars: &BTreeSet<Var>) {
        for var in vars {
            self.bound[*var as usize] = false;
            if !self.has_value(*var) {
                self.hidden[*var as usize] = true;
                self.hiding.push(*var);
            }
        }
        self.trail.retain(|var| !vars.contains(var));
    }

    /// Whether evaluation has a value for a variable, though the order has not.
    pub(super) fn has_value(&self, var: Var) -> bool {
        self.hidden[var as usize]
    }

    /// Lowers a statement that lacks what no other gives, if OPA takes it.
    pub(super) fn early(&mut self, piece: &Piece, turn: Turn, out: &mut Vec<Step>) -> Res<()> {
        let refused = || Err(Fail::Unsafe("_".into()));
        let (negated, kind) = match &piece.stmt.kind {
            Kind::NotExpr(inner) => (true, &inner.kind),
            kind => (false, kind),
        };
        let mut seen = Seen::default();
        let shape = match kind {
            Kind::Term(Term::Call(callee, args, _)) if is_equal(*callee) && args.len() == 2 => {
                // OPA has both sides as arguments of one call.
                args.iter().for_each(|arg| seen.see(arg, Place::Open));
                Shape::Equation(&args[0], &args[1])
            }
            Kind::Term(Term::Call(_, args, _)) => {
                args.iter().for_each(|arg| seen.see(arg, Place::Read));
                Shape::Other
            }
            Kind::Term(term) => {
                seen.see(term, Place::Open);
                match term {
                    Term::Array(_) | Term::Object(_) | Term::Set(_) => Shape::Holds(term),
                    _ => Shape::Other,
                }
            }
            Kind::Unify(a, b) | Kind::Assign(a, b) => {
                seen.side(a);
                seen.side(b);
                Shape::Equation(a, b)
            }
            Kind::Every { .. }
            | Kind::NotExpr(_)
            | Kind::NotBody(_)
            | Kind::And(..)
            | Kind::Or(..)
            | Kind::Print(_) => return refused(),
        };
        let own = self.of_this_body(&seen.closures);
        if own.is_empty() || !seen.closures.iter().all(|var| self.is_bound(*var)) {
            return refused();
        }
        if let (false, Kind::Term(term)) = (negated, kind) {
            self.keys_alone(term)?;
        }
        let lacks = |var: Var| var == ANY || !self.is_bound(var) && !self.has_value(var);
        seen.vars.retain(|(var, at)| match at {
            Place::Before => *var == ANY || !self.is_bound(*var),
            Place::Open | Place::Fixed | Place::Key | Place::Read => lacks(*var),
        });
        let any = |at: Place| seen.vars.iter().any(|(_, place)| *place == at);
        let its = match shape {
            Shape::Equation(..) if !negated && !any(Place::Fixed) => Turn::Equation,
            Shape::Holds(_) if !negated => Turn::Holds,
            Shape::Equation(..) | Shape::Holds(_) | Shape::Other => Turn::Test,
        };
        // What a function or a reference would have to do without a value is refused.
        let read = any(Place::Read) || any(Place::Before);
        if its != turn || read {
            return refused();
        }
        match shape {
            Shape::Equation(a, b) => {
                self.attempt(out, |l, out| l.equation(piece, (a, b), &seen, negated, out))
            }
            Shape::Holds(term) => self.attempt(out, |l, out| {
                l.with_changes(piece, out, |l, out| l.holds(term, negated, out))
            }),
            // All that it lacks has a value.
            Shape::Other if seen.vars.is_empty() => self.loosely(out, |l, out| l.stmt(piece, out)),
            Shape::Other => refused(),
        }
    }

    /// Runs `lower` with what has a value though the order has not.
    fn loosely(
        &mut self,
        out: &mut Vec<Step>,
        lower: impl FnOnce(&mut Self, &mut Vec<Step>) -> Res<()>,
    ) -> Res<()> {
        let loose = std::mem::replace(&mut self.loose, true);
        let done = self.attempt(out, lower);
        self.loose = loose;
        done
    }

    /// Lowers under the statement's `with`s.
    fn with_changes(
        &mut self,
        piece: &Piece,
        out: &mut Vec<Step>,
        lower: impl FnOnce(&mut Self, &mut Vec<Step>) -> Res<()>,
    ) -> Res<()> {
        if piece.stmt.with.is_empty() {
            return self.loosely(out, lower);
        }
        let mut changes = Vec::new();
        for with in &piece.stmt.with {
            changes.push(self.change(with, out)?);
        }
        let mut steps = Vec::new();
        self.loosely(&mut steps, lower)?;
        out.push(Step::With(changes, steps));
        Ok(())
    }

    fn holds(&mut self, term: &Term, negated: bool, out: &mut Vec<Step>) -> Res<()> {
        let mut term = term.clone();
        self.hoist(&mut term, out)?;
        if negated {
            out.push(Step::Fail);
        }
        Ok(())
    }

    fn equation(
        &mut self,
        piece: &Piece,
        (a, b): (&Term, &Term),
        seen: &Seen,
        negated: bool,
        out: &mut Vec<Step>,
    ) -> Res<()> {
        let mark = self.trail.len();
        let fails = seen.vars.iter().any(|(_, at)| *at == Place::Fixed);
        let mut names = BTreeMap::new();
        if negated {
            // What it gives a value ends with it.
            let mut times: BTreeMap<Var, usize> = BTreeMap::new();
            for (var, _) in seen.vars.iter().filter(|(var, _)| *var != ANY) {
                *times.entry(*var).or_default() += 1;
            }
            for (var, times) in times {
                let own = match times {
                    1 if !fails => Term::Wildcard,
                    _ => Term::Var(self.between()),
                };
                names.insert(var, own);
            }
        }
        let (a, b) = (&renamed(a, &names), &renamed(b, &names));
        self.with_changes(piece, out, |l, out| match (negated, fails) {
            (false, false) => l.equate(piece.exact, a, b, out),
            (false, true) => l.unequal(a, b, out),
            (true, _) => {
                // As in `not_expr`: what is in the sides stands before the `not`.
                let mut kind = Kind::Unify(a.clone(), b.clone());
                let lifting = std::mem::replace(&mut l.lifting, true);
                let parts = l.parts(&mut kind, out);
                l.lifting = lifting;
                parts?;
                let mut steps = Vec::new();
                if let Kind::Unify(a, b) = &kind {
                    match fails {
                        true => l.unequal(a, b, &mut steps)?,
                        false => l.equate(piece.exact, a, b, &mut steps)?,
                    }
                }
                let steps = super::inline::inline(steps, &mut [], &l.between, &l.watch);
                out.push(Step::Not(super::guards::fold(steps)));
                Ok(())
            }
        })?;
        if negated {
            self.unbind_to(mark);
            return Ok(());
        }
        // What goes through keys has a value for all.
        let keys = |var: &Var| seen.vars.contains(&(*var, Place::Key));
        let mut hide: BTreeSet<Var> = self.trail[mark..].iter().copied().collect();
        if fails {
            hide.extend(seen.vars.iter().map(|(var, _)| *var));
            hide.remove(&ANY);
        }
        hide.retain(|var| !keys(var));
        self.hide(&hide);
        Ok(())
    }

    fn equate(&mut self, exact: bool, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        let kind = Kind::Unify(a.clone(), b.clone());
        match exact {
            true => self.exact(&kind, out),
            false => self.kind(&kind, out),
        }
    }

    /// `{y} = [1 | x]`, where `y` has no value: the sides are evaluated, and
    /// are not equal.
    fn unequal(&mut self, a: &Term, b: &Term, out: &mut Vec<Step>) -> Res<()> {
        let lacks = |l: &Self, term: &Term, at: Option<Place>| {
            let mut seen = Seen::default();
            seen.side(term);
            let mut vars = seen.vars.iter();
            vars.any(|(var, place)| {
                (*var == ANY || !l.is_bound(*var)) && at.is_none_or(|at| at == *place)
            })
        };
        let sides = [(a, b), (b, a)];
        // `z == {y}` has an answer, with a value that no variable can have.
        for (one, other) in sides {
            if lacks(self, one, Some(Place::Fixed)) && lacks(self, other, None) {
                return Err(Fail::Unsafe("_".into()));
            }
        }
        let mut open = Vec::new();
        for (side, _) in sides {
            if lacks(self, side, None) {
                let mut seen = Seen::default();
                seen.side(side);
                let vars = seen.vars.iter().filter(|(var, _)| *var != ANY);
                open.extend(vars.map(|(var, _)| *var));
                // One with a value from a part beside it is known in time.
                let twice = |var: &Var| {
                    let at = |place| seen.vars.contains(&(*var, place));
                    at(Place::Fixed) && at(Place::Open)
                };
                if open.iter().any(twice) {
                    return Err(Fail::Unsafe("_".into()));
                }
                self.hoist(&mut side.clone(), out)?;
            } else {
                let value = self.term(side, out)?;
                out.push(Step::Defined(value));
            }
        }
        // They have one for the steps behind this, which are never reached.
        for var in open {
            if !self.is_bound(var) {
                self.bind(var)?;
                let null = Expr::Const(Value(Repr::Null));
                out.push(Step::Match(Pattern::Bind(var), null));
            }
        }
        out.push(Step::Fail);
        Ok(())
    }
}

/// The term with other names for variables outside its comprehensions, none of
/// which reads them.
fn renamed(term: &Term, names: &BTreeMap<Var, Term>) -> Term {
    if names.is_empty() {
        return term.clone();
    }
    let all = |terms: &[Term]| terms.iter().map(|term| renamed(term, names)).collect();
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
        Term::Var(var) => names.get(var).unwrap_or(term).clone(),
        Term::Array(items) => Term::Array(all(items)),
        Term::Set(items) => Term::Set(all(items)),
        Term::Object(entries) => {
            let pair = |(key, value): &(Term, Term)| (renamed(key, names), renamed(value, names));
            Term::Object(entries.iter().map(pair).collect())
        }
        // Those that lack something in a reference or a call are refused.
        term => term.clone(),
    })
}
