//! Finds the conditions that the input or a function's arguments must meet for a rule's
//! body to hold. The conditions come from the steps that every path through the body
//! takes.
//!
//! In the following list, `c` is a constant. `x` is a path of constant keys below `input`
//! or an argument, a variable with the value of such a path, or each member of the
//! value there (`x[_]`, `some v in x`). These statements give a condition:
//!
//! - `x == c`, `x = c`, and a constant argument or constant part of a pattern
//! - `x in c`, where `c` is a constant array, set, or object
//! - `c in x`
//! - `startswith(x, c)`, `endswith(x, c)`, and `contains(x, c)`
//! - `glob.match(c, d, x)` if `*` is the only special character in `c`. The condition
//!   is the text before the first `*` or after the last.
//!
//! These never give a condition: `not`, `!=`, `<` and the other order comparisons,
//! `every`, `or`, a statement with `with`, `data`, a key that isn't a constant, regular
//! expressions, a function of `x` (`lower(x) == c`), and anything after a call of `print`
//! or after a statement that could end the evaluation with an error in both modes. After
//! a statement that could do so only in strict mode, a condition is used only outside
//! strict mode.

use super::noise::{Listener, Noise};
use super::{Origin, Place, Want};
use crate::ir::Callee;
use crate::plan::{Call, Expr, Iter, Key, Op, Pattern, Root, Rule, Slot, Step};
use crate::value::{Repr, Value};
use std::collections::HashMap;

/// `MOST_BRANCHES` limits the number of branches, including the body and its `else`s.
/// A rule with more branches is always tried. `MOST_WANTS` limits the tests in one
/// condition. Other conditions of the same rule can still be indexed. Both limits
/// keep the index small.
const MOST_BRANCHES: usize = 32;
const MOST_WANTS: usize = 100;
/// The maximum number of keys in a place's path. The limit keeps the paths small if a
/// policy assigns parts of the input to variables, parts of those to others, and so on.
const LONGEST_PATH: usize = 32;
/// The maximum length, in bytes, of an indexed glob pattern, and of the text that an
/// indexed `contains` searches for.
const LONGEST_GLOB: usize = 256;
const LONGEST_INNER: usize = 4096;

/// A condition of a rule: the rule can hold only if the value at `place`, or one of the
/// members if the place has `each`, passes one of the tests in `wants`.
#[derive(Clone, Debug)]
pub struct Condition {
    pub place: Place,
    pub wants: Vec<Want>,
    /// Whether the value is passed to a string function, which fails if the value isn't
    /// a string.
    pub text: bool,
    /// Whether something before the condition can fail with an error in strict mode.
    pub strict: bool,
}

/// Returns the conditions of a rule, at most one for each place.
pub fn conditions(rule: &Rule, listener: &mut Listener) -> Vec<Condition> {
    if rule.branches.len() > MOST_BRANCHES {
        return Vec::new();
    }
    let mut reader = Reader {
        listener,
        slots: HashMap::new(),
        found: Vec::new(),
        noise: Noise::None,
    };
    for (at, arg) in rule.args.iter().enumerate() {
        let place = Place {
            root: Origin::Arg(at),
            path: Vec::new(),
            each: None,
        };
        reader.pattern(place, arg);
    }
    let (args, slots) = (reader.found, reader.slots);
    let mut all: Option<Vec<Condition>> = None;
    for branch in &rule.branches {
        let mut reader = Reader {
            listener,
            slots: slots.clone(),
            found: Vec::new(),
            noise: Noise::None,
        };
        for step in &branch.steps {
            reader.step(step);
            if reader.noise == Noise::Any {
                break;
            }
        }
        let here = best(reader.found);
        // The rule fails only if its body and every `else` fail, so only conditions
        // that all branches have at the same place are kept.
        all = Some(match all {
            None => here,
            Some(before) => both(before, &here),
        });
        if all.as_ref().is_some_and(Vec::is_empty) {
            break;
        }
    }
    let mut found = args;
    found.extend(all.unwrap_or_default());
    best(found)
}

/// Keeps one condition for each place: the one with the lowest [`rank`].
fn best(found: Vec<Condition>) -> Vec<Condition> {
    let mut places: HashMap<Place, usize> = HashMap::new();
    let mut out: Vec<Condition> = Vec::new();
    for one in found {
        match places.get(&one.place) {
            Some(at) if rank(&one) < rank(&out[*at]) => out[*at] = one,
            Some(_) => {}
            None => {
                places.insert(one.place.clone(), out.len());
                out.push(one);
            }
        }
    }
    out
}

/// Orders the conditions at one place from more to less useful. Conditions that work in
/// strict mode come first, then those with only equality tests, then those with fewer
/// tests.
fn rank(condition: &Condition) -> (bool, bool, usize) {
    let loose = |want: &Want| !matches!(want, Want::Equal(_));
    (
        condition.strict,
        condition.wants.iter().any(loose),
        condition.wants.len(),
    )
}

/// Combines the conditions of two branches, of which either can hold. A place that both
/// branches test gets a condition with the tests of both. Other places are dropped.
fn both(before: Vec<Condition>, here: &[Condition]) -> Vec<Condition> {
    let here: HashMap<&Place, &Condition> = here.iter().map(|c| (&c.place, c)).collect();
    let join = |mut one: Condition| {
        let other = here.get(&one.place)?;
        one.wants.extend_from_slice(&other.wants);
        one.text |= other.text;
        one.strict |= other.strict;
        (one.wants.len() <= MOST_WANTS).then_some(one)
    };
    before.into_iter().filter_map(join).collect()
}

struct Reader<'l, 'p> {
    listener: &'l mut Listener<'p>,
    /// The variables whose value is the value at a place, or one of its members.
    slots: HashMap<Slot, Place>,
    found: Vec<Condition>,
    /// How the steps read so far can end the evaluation.
    noise: Noise,
}

impl Place {
    fn below(mut self, keys: impl IntoIterator<Item = Option<Value>>) -> Option<Place> {
        let path = self.each.as_mut().unwrap_or(&mut self.path);
        for key in keys {
            path.push(key.filter(Value::names_one_place)?);
            if path.len() > LONGEST_PATH {
                return None;
            }
        }
        Some(self)
    }

    fn members(self) -> Option<Place> {
        self.each.is_none().then(|| Place {
            each: Some(Vec::new()),
            ..self
        })
    }
}

fn known(expr: &Expr) -> Option<Value> {
    match expr {
        Expr::Const(value) => Some(value.clone()),
        _ => None,
    }
}

impl Reader<'_, '_> {
    fn step(&mut self, step: &Step) {
        let own = self.listener.step(step);
        // The failure of the string function itself isn't counted for its own
        // condition: `Table::one` handles it when the index is used.
        let before = self.noise;
        if self.text(step) {
            self.noise = before.max(own);
            return;
        }
        self.noise = before.max(own);
        if self.noise == Noise::Any {
            return;
        }
        match step {
            Step::Test(Expr::Compare(Op::Eq, sides)) => {
                self.equal(&sides.0, &sides.1);
                self.equal(&sides.1, &sides.0);
            }
            Step::Test(Expr::Call(call)) => self.member(call),
            Step::Match(pattern, expr) => {
                if let Some(place) = self.place(expr) {
                    self.pattern(place, pattern);
                } else if let (Pattern::Eq(place), Some(value)) = (pattern, known(expr)) {
                    self.equal(place, &Expr::Const(value));
                }
            }
            Step::Iter(iter) => self.iter(iter),
            _ => {}
        }
    }

    fn found(&mut self, place: Option<Place>, wants: Vec<Want>, text: bool) {
        if let Some(place) = place
            && !wants.is_empty()
            && wants.len() <= MOST_WANTS
        {
            self.found.push(Condition {
                place,
                wants,
                text,
                strict: self.noise != Noise::None,
            });
        }
    }

    fn place(&self, expr: &Expr) -> Option<Place> {
        match expr {
            Expr::Slot(slot) => self.slots.get(slot).cloned(),
            Expr::Ref(reference) => self
                .root(&reference.0)?
                .below(reference.1.iter().map(known)),
            _ => None,
        }
    }

    fn root(&self, root: &Root) -> Option<Place> {
        match root {
            Root::Input => Some(Place {
                root: Origin::Input,
                path: Vec::new(),
                each: None,
            }),
            Root::Slot(slot) => self.slots.get(slot).cloned(),
            Root::Expr(expr) => self.place(expr),
            Root::Data | Root::Node(_) => None,
        }
    }

    fn equal(&mut self, place: &Expr, value: &Expr) {
        if let Some(value) = known(value) {
            self.found(self.place(place), vec![Want::Equal(value)], false);
        }
    }

    /// Adds the conditions under which the value at the place matches the pattern, and
    /// records the variables that the pattern gives a value.
    fn pattern(&mut self, place: Place, pattern: &Pattern) {
        match pattern {
            Pattern::Any => {}
            Pattern::Bind(slot) => {
                self.slots.insert(*slot, place);
            }
            Pattern::Eq(expr) => {
                if let Some(value) = known(expr) {
                    self.found(Some(place), vec![Want::Equal(value)], false);
                }
            }
            Pattern::Array(items) => {
                for (at, item) in items.iter().enumerate() {
                    if let Some(place) = place.clone().below([Some(Value(Repr::Number(at.into())))])
                    {
                        self.pattern(place, item);
                    }
                }
            }
            Pattern::Object(entries) => {
                for (key, item) in entries {
                    if let Some(place) = place.clone().below([known(key)]) {
                        self.pattern(place, item);
                    }
                }
            }
        }
    }

    /// Reads a membership test, such as `x in ["read", "list"]` or `"admin" in x`.
    fn member(&mut self, call: &Call) {
        let (Callee::Builtin(builtin), [value, among]) = (call.callee, &*call.args) else {
            return;
        };
        if builtin.name != "internal.member_2" {
            return;
        }
        match (known(value), known(among)) {
            (None, Some(among)) => {
                let items = among.items().unwrap_or_default().iter();
                let entries = among.pairs().unwrap_or_default().iter();
                let all = items.chain(entries.map(|(_, value)| value));
                if among.items().map_or(0, <[Value]>::len) <= MOST_WANTS {
                    let wants = all.cloned().map(Want::Equal).collect();
                    self.found(self.place(value), wants, false);
                }
            }
            (Some(value), None) => {
                let place = self.place(among).and_then(Place::members);
                self.found(place, vec![Want::Equal(value)], false);
            }
            _ => {}
        }
    }

    fn iter(&mut self, iter: &Iter) {
        let Some(mut place) = self.root(&iter.root) else {
            return;
        };
        for key in &iter.path {
            let next = match key {
                Key::At(key) => place.below([known(key)]),
                Key::Each(_) => place.members(),
            };
            let Some(next) = next else {
                return;
            };
            place = next;
        }
        for guard in &iter.guards {
            if guard.op == Op::Eq
                && let Some(value) = known(&guard.other)
            {
                let below = guard.path.iter().cloned().map(Some);
                self.found(place.clone().below(below), vec![Want::Equal(value)], false);
            }
        }
        self.pattern(place, &iter.out);
    }

    /// Reads a call of a string function with a constant. Returns `true` if the step is
    /// such a call and its condition can be used.
    fn text(&mut self, step: &Step) -> bool {
        let Step::Test(Expr::Call(call)) = step else {
            return false;
        };
        let Callee::Builtin(builtin) = call.callee else {
            return false;
        };
        let (value, want) = match (builtin.name, &*call.args) {
            ("startswith", [value, Expr::Const(Value(Repr::String(text, _)))]) => {
                (value, Some(Want::Starts((**text).into())))
            }
            ("endswith", [value, Expr::Const(Value(Repr::String(text, _)))]) => {
                (value, Some(Want::Ends((**text).into())))
            }
            ("contains", [value, Expr::Const(Value(Repr::String(text, _)))]) => {
                let want = match text.len() {
                    // Every string contains the empty string and starts with it.
                    0 => Some(Want::Starts("".into())),
                    1..=LONGEST_INNER => Some(Want::Holds((**text).into())),
                    _ => None,
                };
                (value, want)
            }
            (
                "glob.match",
                [
                    Expr::Const(Value(Repr::String(pattern, _))),
                    Expr::Const(delimiters),
                    value,
                ],
            ) => (value, glob(pattern, delimiters)),
            _ => return false,
        };
        let Some(want) = want else {
            return false;
        };
        let place = self.place(value);
        if place.is_none() {
            return false;
        }
        self.found(place, vec![want], true);
        true
    }
}

/// Returns what a string must start with, end with, or be equal to, to match the glob.
/// Returns `None` if the glob has a special character other than `*`, is too long, or
/// has delimiters that `glob.match` doesn't accept.
fn glob(pattern: &str, delimiters: &Value) -> Option<Want> {
    let single = |item: &Value| item.as_str().is_some_and(|d| d.chars().count() == 1);
    let good = match delimiters {
        Value(Repr::Null) => true,
        Value(Repr::Array(_)) => delimiters.items()?.iter().all(single),
        _ => false,
    };
    let signs = ['?', '[', ']', '{', '}', '\\'];
    if !good || pattern.len() > LONGEST_GLOB || pattern.contains(signs) {
        return None;
    }
    let Some((before, rest)) = pattern.split_once('*') else {
        return Some(Want::Equal(pattern.into()));
    };
    let after = rest.rsplit_once('*').map_or(rest, |(_, after)| after);
    Some(if before.len() >= after.len() {
        Want::Starts(before.into())
    } else {
        Want::Ends(after.into())
    })
}
