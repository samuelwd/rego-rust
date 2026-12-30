//! Lowers statements that OPA accepts although one of their variables never
//! gets a value.
//!
//! OPA accepts such a statement if it contains a comprehension that reads a
//! variable of the same body (`reorderBodyForSafety` in `v1/ast/compile.go`).
//! For example, in `x := 1; y == [1 | x]`, ordinary statement ordering gives
//! `y` no value. Evaluation binds `y` to `[1]`. The rule head and other
//! statements that qualify for early lowering can read that value.
//!
//! Such a statement is lowered early only if no other statement can give `y` a
//! value. In `not y == [1 | x]; y = input.y`, the `not` waits for the value of
//! `y`, as every statement does.

use super::exact::{ANY, denied, is_equal};
use super::expand::Piece;
use super::{Fail, Lower, Res};
use crate::ir::{Head, Kind, Term, Var};
use crate::plan::{Expr, Pattern, Step};
use crate::value::{Repr, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The kind of place in which a statement contains a variable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// A place in which an equation can give the variable a value.
    Open,
    /// In a set or an object key. An equation can't give the variable a value
    /// there, so without one the sides aren't equal.
    Fixed,
    /// In the key of a reference, which iterates over all keys.
    Key,
    /// At the start of a reference, or as an argument of the statement's own
    /// call.
    Read,
    /// In a call inside the statement. OPA moves this call to a statement of
    /// its own, before this one.
    Before,
}

/// The order in which statements with a missing variable are tried. A statement
/// that gives a variable a value comes before one that only tests a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    /// An equation that makes its two sides equal.
    Equation,
    /// An array, an object, or a set. The references in it iterate over their
    /// keys, as in `[input.xs[k], [1 | x]]`.
    Holds,
    /// Any other statement, such as a `not`, or an equation that can never be
    /// true.
    Test,
}

/// The variables that a statement contains.
#[derive(Default)]
struct Seen {
    /// The variables of the surrounding bodies that its comprehensions read.
    closures: BTreeSet<Var>,
    /// All other variables and their places, with `ANY` for each `_`.
    vars: Vec<(Var, Place)>,
}

enum Shape<'t> {
    Equation(&'t Term, &'t Term),
    /// An array, an object, or a set used as a statement. The statement holds
    /// whenever the collection is defined.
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
                    // If a reference starts with anything else, such as a call,
                    // OPA moves that to a statement of its own.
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
            // OPA treats a template string as a call with its parts as
            // arguments.
            Term::Template(_) => {}
        });
    }

    /// Adds the variables of one side of an equation. If the side is a call,
    /// OPA doesn't move it to another statement, so its arguments are
    /// `Place::Read`.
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
    /// Lowers a statement if all its variables get a value. In `[{"name": n}] =
    /// [{k: v | some k, v in x}]`, evaluation gives `n` a value, but OPA's
    /// ordering doesn't. OPA accepts this statement only if the comprehension
    /// reads a variable of this body. `n` is then hidden from the other
    /// statements.
    pub(super) fn strict(&mut self, piece: &Piece, out: &mut Vec<Step>) -> Res<()> {
        let mut lacking = BTreeSet::new();
        let mut seen = Seen::default();
        if let Kind::Unify(a, b) | Kind::Assign(a, b) = &piece.stmt.kind {
            denied(a, b, &mut lacking);
            if !lacking.is_empty() {
                seen.side(a);
                seen.side(b);
                let given = self.given(&piece.stmt.kind);
                // A variable in the key of a reference gets its value from the
                // iteration over the keys.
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

    /// Returns the variables that get their value in this body, and not in a
    /// surrounding one.
    fn of_this_body(&self, vars: &BTreeSet<Var>) -> Vec<Var> {
        let around = &self.trail[..self.around.min(self.trail.len())];
        let own = vars.iter().filter(|var| !around.contains(var));
        own.copied().collect()
    }

    /// Hides the variables from the other statements. Evaluation still has
    /// their values.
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

    /// Whether the variable is hidden: evaluation has a value for it, but OPA's
    /// ordering doesn't.
    pub(super) fn has_value(&self, var: Var) -> bool {
        self.hidden[var as usize]
    }

    /// Tries to lower a statement with a variable that ordinary ordering left
    /// unbound. Returns `Fail::Unsafe` if the statement must wait or doesn't
    /// belong to `turn`. Propagates final errors as `Fail::Hard`.
    pub(super) fn early(&mut self, piece: &Piece, turn: Turn, out: &mut Vec<Step>) -> Res<()> {
        let refused = || Err(Fail::Unsafe("_".into()));
        let (negated, kind) = match &piece.stmt.kind {
            Kind::NotExpr(inner) => (true, &inner.kind),
            kind => (false, kind),
        };
        let mut seen = Seen::default();
        let shape = match kind {
            Kind::Term(Term::Call(callee, args, _)) if is_equal(*callee) && args.len() == 2 => {
                // In OPA, `==` is a call with both sides as its arguments. A
                // call in one of them is therefore moved before the statement,
                // unlike in `Seen::side`.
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
        // A function or a reference can't be evaluated without the values that
        // it reads.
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
            // Every variable that the statement reads has a value, although
            // some are hidden.
            Shape::Other if seen.vars.is_empty() => self.loosely(out, |l, out| l.stmt(piece, out)),
            Shape::Other => refused(),
        }
    }

    /// Runs `lower` with `loose` set, so that the statement can read hidden
    /// variables.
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

    /// Lowers a statement with its `with` modifiers.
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
            // Values that a negated statement gives to variables exist only
            // inside the `not`, so these variables get names of their own.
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
                // As in `not_expr`, the calls and references in the sides are
                // evaluated before the `not`.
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
        // A variable in the key of a reference gets a value that all statements
        // can read, so it isn't hidden.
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

    /// Lowers an equation such as `{y} = [1 | x]`, where `y` has no value and
    /// is in a set or an object key. Both sides are evaluated, and then the
    /// statement fails, because the sides aren't equal.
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
        // `z == {y}` is true in OPA, with a value for `z` that a `Value` can't
        // represent.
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
                // If such a variable is also in an open place of the same side,
                // it can get its value there first, and the sides could be
                // equal.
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
        // The steps after `Step::Fail` never run, but the variables in them
        // need a value.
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

/// Returns the term with its variables replaced as in `names`. Comprehensions
/// stay as they are, because none of them reads these variables.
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
        // References, calls, and comprehensions stay as they are. `early` has
        // already refused a missing variable in a call or at the start of a
        // reference. A missing variable in the key of a reference gets its
        // value from the iteration over the keys.
        term => term.clone(),
    })
}
