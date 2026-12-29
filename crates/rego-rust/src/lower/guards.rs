//! Moves the comparisons that follow an iteration into it, so that a value
//! which fails one is never copied: most of a search's values do. Those with
//! `==` may be looked up, so that such a value is not even read.
//!
//! OPA has neither: its evaluator goes through every member, and answers what
//! ours must (`evalTree.enumerate` in `v1/topdown/eval.go`). `find` reads the
//! steps behind an iteration for equalities a member has to pass, and leaves
//! every step where it is: the ones a lookup gives still go through them all.
//! So a lookup is right when each member it leaves out would have come to
//! nothing, and shown nothing on its way:
//!
//! - **What is read.** Only steps that read are looked at: no call, no rule,
//!   no iteration, and so no error, no step counted and nothing made. At the
//!   first other one `find` stops, but for the late comparison below. A
//!   built-in that can fail in strict mode keeps its place in this way.
//! - **What is compared.** One side is in the member, or is its key. The other
//!   is a constant, a variable or a path (`Expr::is_plain`) that neither the
//!   iteration nor a step behind it gives a value.
//! - **Order.** The members come in their own order, with their own keys, as
//!   often as they are there.
//! - **Undefined.** A member without the path has no table entry, and an
//!   other side without a value lets no member through: `==` on nothing never
//!   holds. `null` and `false` are values like others.
//! - **Equality** is `Value`'s, of any type: the table only narrows the
//!   members down, and each it gives is compared again.
//! - **A rule's value** (`Late`) may end the evaluation with an error, and
//!   takes steps, when it is first asked for. It is looked up only as the
//!   first thing behind the iteration, and asked for when the first member
//!   comes to it, as in a loop: never, when none does. After that it is kept,
//!   and costs nothing.
//! - **Steps** are counted as for the whole loop, table or none, so whether
//!   an evaluation ends at its budget does not hang on the ones before it.
//!   The exception is a comparison of a long value in front of the equality:
//!   the loop counts it for each member, a lookup for those it gives.

use crate::lookup::{Find, Late, Path};
use crate::plan::{Expr, Guard, Iter, Key, Op, Pattern, Root, Slot, Step};
use crate::value::{Repr, Value, reads_as_text};

/// How many steps behind an iteration are read, and how many equalities of
/// them are looked up. More narrow the members no further, and a body may hold
/// very many.
const MOST_STEPS: usize = 64;
const MOST_PATHS: usize = 8;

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
            // An iteration with a `with` of its own is one body there.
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

/// What an iteration's members must equal to come through the steps behind it.
fn find(iter: &Iter, behind: &[Step]) -> Option<Find> {
    let level = iter
        .path
        .iter()
        .rposition(|key| matches!(key, Key::Each(_)))?;
    let Key::Each(pattern) = &iter.path[level] else {
        return None;
    };
    // The keys from there to the value the iteration gives.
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
    // A key's pattern that says no keeps a member from the late comparison.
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
    /// The variable that holds the member's key.
    key: Option<Slot>,
    /// Variables that hold a part of the member, with the way there.
    places: Vec<(Slot, Path)>,
    /// Every variable with no value before the iteration.
    given: Vec<Slot>,
    find: Find,
}

impl Search {
    /// The way from the member to what the expression reads, when it does.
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

    /// Notes what a pattern that is matched against a part of the member says.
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
        // The late one is the last there is.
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

/// Whether an equal path always leads to the same value: a list's tables are
/// kept by these paths, for every policy that reads the list.
fn is_one_place(path: &Path) -> bool {
    path.iter().all(Value::names_one_place)
}

fn only_reads(pattern: &Pattern) -> bool {
    match pattern {
        // The members that a lookup passes over would have cost steps.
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

/// The step as a test on each of the iteration's values, when it is one.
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

/// The slots the iteration itself writes.
fn given_slots(iter: &Iter, value: Slot) -> Vec<Slot> {
    let mut out = vec![value];
    for key in &iter.path {
        if let Key::Each(p) = key {
            p.binds(&mut out);
        }
    }
    out
}

/// The constant keys the expression reads below the value, when it does.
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
