//! Speeds up iterations that are followed by comparisons.
//!
//! [`fold`] moves eligible comparisons immediately after an iteration into the
//! iteration as guards. Most members of a search fail a guard and need no copy.
//! [`find`] collects equality tests for a lookup table (`lookup.rs`), which can
//! skip many failing members. Candidates still have to pass the comparisons.
//!
//! OPA's evaluator goes through every member instead (`evalTree.enumerate` in
//! `v1/topdown/eval.go`), and the results here must be the same. `find` only reads the
//! steps after an iteration and leaves them in place, so each member that a lookup
//! returns still goes through all of them. A lookup is therefore correct if each member
//! that it leaves out would have failed without any visible effect:
//!
//! - **Steps that are read.** `find` only considers steps that read existing values. They
//!   evaluate no call, rule, or iteration, so they can't cause an error other than an
//!   exceeded budget: comparing long values counts steps (see **Steps** below). `find` stops
//!   at the first other step, except for the late comparison described below. A built-in
//!   function that can fail in strict mode is therefore still evaluated as in a loop.
//! - **Comparisons.** One side is a part of the member, or its key. The other side is a
//!   constant, a variable, or a path (`Expr::is_plain`), and doesn't use a variable that
//!   gets its value in the iteration or in a step after it.
//! - **Order.** A lookup returns the members in their original order, with their own keys
//!   and with duplicates.
//! - **Undefined.** A member that doesn't have the path has no table entry. If the other
//!   side is undefined, no member passes, because `==` never holds for an undefined side.
//!   `null` and `false` are values like any other.
//! - **Equality.** Equality is that of `Value`, for all types. The table only narrows
//!   down the members, and each member that it returns is compared again.
//! - **The value of a rule** (`Late`). Evaluating a rule for the first time takes steps
//!   and can end the evaluation with an error. A rule's value is therefore looked up only
//!   if its comparison is the first step after the iteration. As in a loop, the rule is
//!   evaluated when the first member reaches the comparison, and never if no member does.
//!   Afterward, its value is kept and costs nothing.
//! - **Steps.** The steps of the whole loop are counted, with or without a table. Whether
//!   an evaluation exceeds its budget therefore doesn't depend on earlier evaluations.
//!   There is one exception: if a comparison of a long value comes before the equality,
//!   the loop counts its steps for each member, and a lookup only for the members that it
//!   returns.

use crate::lookup::{Find, Late, Path};
use crate::plan::{Expr, Guard, Iter, Key, Op, Pattern, Root, Slot, Step};
use crate::value::{Repr, Value, reads_as_text};

/// `MOST_STEPS` is the maximum number of steps after an iteration that [`find`] reads.
/// `MOST_PATHS` is the maximum number of paths that one lookup uses, not counting the
/// member's key and a late comparison. A body can have a great many steps, and more tests
/// would hardly narrow down the members further.
const MOST_STEPS: usize = 64;
const MOST_PATHS: usize = 8;

/// Moves comparisons into the iterations before them, and sets [`Iter::find`] of each
/// iteration. Returns the new steps.
pub fn fold(steps: Vec<Step>) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::with_capacity(steps.len());
    for step in steps {
        if let Some(Step::Iter(iter)) = out.last_mut()
            && let Some(guard) = guard(iter, &step)
        {
            iter.guards.push(guard);
            continue;
        }
        out.push(match step {
            // The steps of a `with` are a body of their own, so an iteration in it is
            // combined with comparisons of the same `with`.
            Step::With(changes, steps) => Step::With(changes, fold(steps)),
            step => step,
        });
    }
    let finds: Vec<Option<Find>> = (0..out.len())
        .map(|at| match &out[at] {
            Step::Iter(iter) => find(iter, &out[at + 1..]),
            _ => None,
        })
        .collect();
    for (step, find) in out.iter_mut().zip(finds) {
        if let Step::Iter(iter) = step {
            iter.find = find;
        }
    }
    out
}

/// Returns the equality tests that an iteration's members must pass, in the iteration or
/// in the steps after it (`behind`). Returns `None` if there are none to look up.
fn find(iter: &Iter, behind: &[Step]) -> Option<Find> {
    let level = iter
        .path
        .iter()
        .rposition(|key| matches!(key, Key::Each(_)))?;
    let Key::Each(pattern) = &iter.path[level] else {
        return None;
    };
    // The keys that lead from a member to the value that the iteration gives.
    let below = iter.path[level + 1..].iter().map(|key| match key {
        Key::At(Expr::Const(key)) => Some(key.clone()),
        _ => None,
    });
    let below: Path = below.collect::<Option<_>>()?;
    let mut given = Vec::new();
    for key in &iter.path {
        if let Key::Each(pattern) = key {
            pattern.binds(&mut given);
        }
    }
    let mut search = Search {
        key: match pattern {
            Pattern::Bind(slot) => Some(*slot),
            _ => None,
        },
        places: Vec::new(),
        given,
        find: Find {
            level,
            key: None,
            paths: Vec::new(),
            values: Vec::new(),
            late: None,
            given: match iter.root {
                Root::Data | Root::Node(_) if below.iter().any(reads_as_text) => below.len(),
                _ => 0,
            },
        },
    };
    if !only_reads(pattern) || !only_reads(&iter.out) {
        return None;
    }
    for guard in iter.guards.iter().filter(|guard| guard.op == Op::Eq) {
        let path = below.iter().chain(&guard.path).cloned().collect();
        search.must_be(path, &guard.other);
    }
    search.pattern(&iter.out, &below);
    // The late comparison is allowed only if every member passes the iteration's
    // patterns. A pattern that can fail would keep some members from the comparison.
    let mut late = matches!(pattern, Pattern::Any | Pattern::Bind(_))
        && matches!(iter.out, Pattern::Any | Pattern::Bind(_));
    for step in behind.iter().take(MOST_STEPS) {
        let sides = match step {
            Step::Test(Expr::Compare(Op::Eq, sides)) => Some((&sides.0, &sides.1)),
            Step::Match(Pattern::Eq(left), right) => Some((left, right)),
            _ => None,
        };
        if let Some((left, right)) = sides {
            if left.is_plain() && right.is_plain() {
                search.equal(left, right);
                search.equal(right, left);
            } else if late {
                search.late(left, right, false);
                search.late(right, left, true);
            }
        }
        match step {
            Step::Test(Expr::Compare(_, sides)) if sides.0.is_plain() && sides.1.is_plain() => {}
            Step::Test(expr) | Step::Defined(expr) if expr.is_plain() => {}
            Step::Match(pattern, expr) if only_reads(pattern) && expr.is_plain() => {
                match search.place(expr) {
                    Some(path) => search.pattern(pattern, &path),
                    None => pattern.binds(&mut search.given),
                }
            }
            _ => break,
        }
        late = false;
    }
    let find = search.find;
    (find.key.is_some() || !find.paths.is_empty()).then_some(find)
}

struct Search {
    /// The variable whose value is the member's key.
    key: Option<Slot>,
    /// The variables whose value is a part of the member, with the path to that part.
    places: Vec<(Slot, Path)>,
    /// The variables that get their value in the iteration or in a step after it.
    given: Vec<Slot>,
    find: Find,
}

impl Search {
    /// Returns the path from the member to the part of it that the expression reads, or
    /// `None` if the expression doesn't read the member or has a key that isn't a
    /// constant.
    fn place(&self, expr: &Expr) -> Option<Path> {
        let (slot, keys) = match expr {
            Expr::Slot(slot) => (*slot, &[][..]),
            Expr::Ref(reference) => match reference.0 {
                Root::Slot(slot) => (slot, reference.1.as_slice()),
                _ => return None,
            },
            _ => return None,
        };
        let (_, start) = self.places.iter().find(|(own, _)| *own == slot)?;
        let mut path = start.clone();
        for key in keys {
            let Expr::Const(key) = key else {
                return None;
            };
            path.push(key.clone());
        }
        Some(path)
    }

    /// Records the variables and equality tests of a pattern that is matched against the
    /// part of the member at `path`.
    fn pattern(&mut self, pattern: &Pattern, path: &Path) {
        let below = |key: Value| {
            let mut path = path.clone();
            path.push(key);
            path
        };
        match pattern {
            Pattern::Any => {}
            Pattern::Bind(slot) => {
                self.given.push(*slot);
                self.places.push((*slot, path.clone()));
            }
            Pattern::Eq(other) => self.must_be(path.clone(), other),
            Pattern::Array(items) => {
                for (at, item) in items.iter().enumerate() {
                    self.pattern(item, &below(Value(Repr::Number(at.into()))));
                }
            }
            Pattern::Object(entries) => {
                for (key, value) in entries {
                    match key {
                        Expr::Const(key) => self.pattern(value, &below(key.clone())),
                        _ => value.binds(&mut self.given),
                    }
                }
            }
        }
    }

    fn must_be(&mut self, path: Path, other: &Expr) {
        // The late comparison must stay the last path, so nothing is added after it.
        let room = self.find.paths.len() < MOST_PATHS;
        let known = self.known_before(other) && self.find.late.is_none();
        if room && known && is_one_place(&path) {
            self.find.paths.push(path);
            self.find.values.push(other.clone());
        }
    }

    fn equal(&mut self, side: &Expr, other: &Expr) {
        if let Some(path) = self.place(side) {
            self.must_be(path, other);
        } else if matches!(side, Expr::Slot(slot) if Some(*slot) == self.key)
            && self.known_before(other)
        {
            self.find.key.get_or_insert_with(|| other.clone());
        }
    }

    fn late(&mut self, side: &Expr, other: &Expr, left: bool) {
        let Expr::Ref(reference) = other else {
            return;
        };
        let reads = matches!(reference.0, Root::Node(_))
            && reference.1.iter().all(|key| self.known_before(key));
        if let (true, Some(path)) = (reads, self.place(side).filter(is_one_place)) {
            self.find.paths.push(path);
            self.find.late = Some(Late {
                value: other.clone(),
                left,
            });
        }
    }

    fn known_before(&self, other: &Expr) -> bool {
        let mut read = Vec::new();
        other.slots(&mut read);
        other.is_plain() && !read.iter().any(|slot| self.given.contains(slot))
    }
}

/// Returns whether every path that is equal to this one leads to the same value. A
/// value's tables are found by these paths and shared by all policies that read the
/// value, so equal paths must be interchangeable.
fn is_one_place(path: &Path) -> bool {
    path.iter().all(Value::names_one_place)
}

fn only_reads(pattern: &Pattern) -> bool {
    match pattern {
        // Matching this pattern counts steps for each member. A lookup would skip members
        // and count fewer steps than the loop.
        _ if pattern.steps() > 0 => false,
        Pattern::Any | Pattern::Bind(_) => true,
        Pattern::Eq(expr) => expr.is_plain(),
        Pattern::Array(items) => items.iter().all(only_reads),
        Pattern::Object(entries) => {
            !pattern.may_repeat_a_key()
                && entries
                    .iter()
                    .all(|(key, value)| key.is_plain() && only_reads(value))
        }
    }
}

/// Returns the step as a guard of the iteration, or `None` if the step isn't a comparison
/// of the iteration's value with something known before the iteration.
fn guard(iter: &Iter, step: &Step) -> Option<Guard> {
    let Pattern::Bind(value) = iter.out else {
        return None;
    };
    let (op, left, right) = match step {
        Step::Test(Expr::Compare(op, sides)) => (*op, &sides.0, &sides.1),
        Step::Match(Pattern::Eq(left), right) => (Op::Eq, left, right),
        _ => return None,
    };
    let given = given_slots(iter, value);
    let fits = |side: &Expr, other: &Expr, op: Op| {
        let path = below(side, value)?;
        let mut read = Vec::new();
        other.slots(&mut read);
        let known = other.is_plain() && !read.iter().any(|slot| given.contains(slot));
        known.then(|| Guard {
            path,
            op,
            other: other.clone(),
        })
    };
    fits(left, right, op).or_else(|| fits(right, left, op.mirrored()))
}

/// Returns the slots that the iteration itself writes.
fn given_slots(iter: &Iter, value: Slot) -> Vec<Slot> {
    let mut out = vec![value];
    for key in &iter.path {
        if let Key::Each(p) = key {
            p.binds(&mut out);
        }
    }
    out
}

/// Returns the constant keys of the part of `value` that the expression reads, or `None`
/// if the expression reads something else.
fn below(expr: &Expr, value: Slot) -> Option<Vec<Value>> {
    match expr {
        Expr::Slot(slot) if *slot == value => Some(Vec::new()),
        Expr::Ref(reference) => {
            if !matches!(reference.0, Root::Slot(slot) if slot == value) {
                return None;
            }
            reference
                .1
                .iter()
                .map(|key| match key {
                    Expr::Const(key) => Some(key.clone()),
                    _ => None,
                })
                .collect()
        }
        _ => None,
    }
}
