//! Runs the steps of a program, top down.
//!
//! A step with several solutions runs the steps after it once for each solution,
//! until the search stops. A body is therefore searched depth first, and only the
//! finished results and the values of the current solution are in memory. A rule is
//! evaluated when it is first read, and its value is kept until the evaluation ends
//! or, inside a statement with a `with`, until that statement ends.

mod custom;
mod env;
mod iterate;
mod kept;
mod memo;
mod print;
mod rules;
mod terms;

use crate::builtins::Context;
use crate::error::{EvalCode, Fault};
use crate::plan::{Every, Op, Pattern, Slot, Step};
use crate::program::{Program, Query};
use crate::stack::with_room;
use crate::value::{Repr, Value};
use crate::{Bindings, Options};
use env::Env;

pub type Res<T> = Result<T, Fault>;

/// How deep the arrays, sets, and objects of a value may nest. Comparing,
/// printing, and dropping a value recurse as deep as the value nests.
pub const MAX_VALUE_DEPTH: u16 = 1000;

/// Runs after the last step of a body. Returns `true` to end the search.
type Then<'t, 'p> = &'t mut dyn FnMut(&mut Machine<'p>) -> Res<bool>;

pub struct Machine<'p> {
    program: &'p Program,
    /// The variables of every rule that is being evaluated. Those of the
    /// current rule start at `base`.
    stack: Vec<Option<Value>>,
    base: usize,
    env: Env<'p>,
    /// How many more nested evaluations of rules and functions are allowed.
    depth: u32,
    strict: bool,
    /// The size limit of the evaluation, which also applies to each single
    /// value.
    largest: u64,
    /// Whether loops visit every member instead of looking members up.
    plain: bool,
    /// The limits, and what the built-in functions keep during an evaluation.
    context: Context,
    /// The results of the host's functions. Most evaluations don't call any.
    answers: Option<Box<custom::Answers>>,
}

pub fn run(
    program: &Program,
    query: &Query,
    data: &Value,
    input: Option<&Value>,
    options: &Options,
) -> Res<Vec<Bindings>> {
    if query.program != program.id {
        let message = "the query was prepared by another engine";
        return Err(Fault::new(EvalCode::WrongEngine, message));
    }
    if data.depth().max(input.map_or(0, Value::depth)) > MAX_VALUE_DEPTH {
        return Err(too_deep());
    }
    if !options.lets_data_over_rules()
        && let Some(rule) = program.in_data(data)
    {
        return Err(Fault::new(
            EvalCode::DataConflict,
            program.in_data_text(rule),
        ));
    }
    let mut machine = Machine {
        program,
        stack: {
            // Room for the variables of a few rules, so that the first rules
            // don't reallocate the stack.
            let mut stack = Vec::with_capacity(query.slots + 32);
            stack.resize(query.slots, None);
            stack
        },
        base: 0,
        env: Env::new(input.cloned(), data.clone()),
        depth: options.limits.depth,
        strict: options.strict,
        largest: options.limits.size,
        plain: options.is_plain(),
        context: Context::new(options, program.cache.clone()),
        answers: None,
    };
    machine.context.check()?;
    let mut results = Vec::new();
    // Each result is a map of its own that includes the names.
    let names = query.names.iter().map(|(name, _)| TEXT + name.len() as u64);
    let maps = query.names.len().div_ceil(IN_NODE).max(1) as u64;
    let answer = maps * node::<String, Value>() + names.sum::<u64>();
    machine.run(&query.steps, &mut |m| {
        m.context.grow(answer)?;
        let mut bindings = Bindings::new();
        for (name, slot) in &query.names {
            bindings.insert(name.to_string(), m.slot(*slot)?.clone());
        }
        results.push(bindings);
        Ok(false)
    })?;
    // Checks again whether the evaluation was stopped. If it was, all results are
    // discarded, including those found before the stop.
    machine.context.check()?;
    Ok(results)
}

fn too_deep() -> Fault {
    Fault::new(EvalCode::Depth, "a value nests too deep")
}

impl<'p> Machine<'p> {
    fn slot(&self, slot: Slot) -> Res<&Value> {
        self.stack[self.base + slot as usize]
            .as_ref()
            .ok_or_else(|| {
                // The order of the steps makes this impossible. If that order
                // were wrong, the evaluation must end with an error.
                Fault::new(
                    EvalCode::Internal,
                    "a variable was read before it had a value",
                )
            })
    }

    fn set(&mut self, slot: Slot, value: Value) {
        let at = self.base + slot as usize;
        self.stack[at] = Some(value);
    }

    /// Runs `body` with its own variables.
    fn frame<T>(&mut self, slots: usize, body: impl FnOnce(&mut Self) -> Res<T>) -> Res<T> {
        if self.depth == 0 {
            return Err(Fault::new(
                EvalCode::Depth,
                "rules wait on one another too deep",
            ));
        }
        self.depth -= 1;
        let before = self.base;
        self.base = self.stack.len();
        self.stack.resize(self.base + slots, None);
        let result = with_room(|| body(self));
        self.stack.truncate(self.base);
        self.base = before;
        self.depth += 1;
        result
    }

    /// Returns whether the steps have a solution.
    fn holds(&mut self, steps: &'p [Step]) -> Res<bool> {
        self.run(steps, &mut |_| Ok(true))
    }

    /// Runs the steps, and calls `then` for each solution until `then` returns
    /// `true`. Returns whether it did.
    fn run(&mut self, steps: &'p [Step], then: Then<'_, 'p>) -> Res<bool> {
        for (at, step) in steps.iter().enumerate() {
            let rest = &steps[at + 1..];
            let holds = match step {
                Step::Test(expr) => self.test(expr)?,
                Step::Defined(expr) => self.expr(expr)?.is_some(),
                Step::Match(Pattern::Eq(left), right) => {
                    self.compared(Op::Eq, left, right)? == Some(true)
                }
                Step::Match(pattern, expr) => match self.expr(expr)? {
                    Some(value) => self.matches(pattern, &value)?,
                    None => false,
                },
                Step::Iter(iter) => {
                    return self.iterate(iter, &mut |m| m.run(rest, then));
                }
                Step::Walk(expr, pattern) => {
                    let Some(value) = self.expr(expr)? else {
                        return Ok(false);
                    };
                    return self.walk(&value, pattern, &mut |m| m.run(rest, then));
                }
                Step::Every(every) => self.every(every)?,
                Step::Not(steps) => !self.holds(steps)?,
                Step::Once(steps) => self.holds(steps)?,
                Step::Or(a, b) => self.holds(a)? || self.holds(b)?,
                Step::With(changes, inner) => {
                    let Some(changed) = self.changed(changes)? else {
                        return Ok(false);
                    };
                    // The steps after the statement run in the environment outside of it.
                    let mut other = std::mem::replace(&mut self.env, changed);
                    let result = self.run(inner, &mut |m| {
                        std::mem::swap(&mut m.env, &mut other);
                        let result = m.run(rest, then);
                        std::mem::swap(&mut m.env, &mut other);
                        result
                    });
                    self.env = other;
                    return result;
                }
                Step::Print(print) => {
                    self.print(print)?;
                    true
                }
                Step::Fail => false,
            };
            if !holds {
                return Ok(false);
            }
        }
        then(self)
    }

    fn every(&mut self, every: &'p Every) -> Res<bool> {
        let Some(domain) = self.expr(&every.domain)? else {
            return Ok(false);
        };
        let one = |m: &mut Self, key: Value, value: &Value| {
            m.context.tick(1)?;
            if let Some(slot) = every.key {
                m.set(slot, key);
            }
            if let Some(slot) = every.value {
                m.set(slot, value.clone());
            }
            m.holds(&every.steps)
        };
        match &domain {
            Value(Repr::Array(_)) => {
                for (at, value) in domain.items().unwrap_or_default().iter().enumerate() {
                    if !one(self, Value(Repr::Number(at.into())), value)? {
                        return Ok(false);
                    }
                }
            }
            Value(Repr::Set(_)) => {
                for value in domain.items().unwrap_or_default() {
                    if !one(self, value.clone(), value)? {
                        return Ok(false);
                    }
                }
            }
            Value(Repr::Object(_)) => {
                for (key, value) in domain.pairs().unwrap_or_default() {
                    if !one(self, key.clone(), value)? {
                        return Ok(false);
                    }
                }
            }
            // `every` fails for a value that isn't an array, a set, or an
            // object, although it succeeds for an empty one of these.
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Returns whether the value matches, and sets the pattern's variables on
    /// the way.
    fn matches(&mut self, pattern: &'p Pattern, value: &Value) -> Res<bool> {
        Ok(match pattern {
            Pattern::Any => true,
            Pattern::Bind(slot) => {
                self.set(*slot, value.clone());
                true
            }
            Pattern::Eq(expr) => match self.peek(expr) {
                terms::Peek::Value(own) if own.equating(value) == 0 => own == value,
                terms::Peek::Nothing => false,
                _ => match self.expr(expr)? {
                    Some(own) => {
                        self.context.tick(own.equating(value))?;
                        own == *value
                    }
                    None => false,
                },
            },
            Pattern::Array(patterns) => {
                let Value(Repr::Array(_)) = value else {
                    return Ok(false);
                };
                let items = value.items().unwrap_or_default();
                if items.len() != patterns.len() {
                    return Ok(false);
                }
                self.context.tick(pattern.steps())?;
                for (pattern, item) in patterns.iter().zip(items) {
                    if !self.matches(pattern, item)? {
                        return Ok(false);
                    }
                }
                true
            }
            Pattern::Object(patterns) => {
                if value.pairs().is_none_or(|e| e.len() != patterns.len()) {
                    return Ok(false);
                }
                self.context.tick(pattern.steps())?;
                let mut found = Vec::with_capacity(patterns.len());
                for (key, _) in patterns {
                    let Some(key) = self.expr(key)? else {
                        return Ok(false);
                    };
                    self.context.tick(key.finding(patterns.len()))?;
                    let Some(item) = value.get(&key) else {
                        return Ok(false);
                    };
                    found.push(item);
                }
                // If two of the pattern's keys are equal, they find the same entry, and
                // another entry of the object stays unnoticed. This must be an error: if
                // the pattern just didn't match, `not` would turn that into `true`.
                if pattern.may_repeat_a_key() {
                    let mut places: Vec<_> = found.iter().map(|v| std::ptr::from_ref(*v)).collect();
                    places.sort_unstable();
                    if places.windows(2).any(|two| two[0] == two[1]) {
                        return Err(rules::not_unique());
                    }
                }
                for ((_, pattern), item) in patterns.iter().zip(found) {
                    if !self.matches(pattern, item)? {
                        return Ok(false);
                    }
                }
                true
            }
        })
    }

    /// Checks the value's depth and full size, then charges for the value itself
    /// without its nested values. Returns the value unless a check fails or the
    /// charge exceeds the remaining memory budget.
    fn made(&mut self, value: Value) -> Res<Value> {
        if value.depth() > MAX_VALUE_DEPTH {
            return Err(too_deep());
        }
        if value.size() > self.largest {
            return Err(Fault::new(EvalCode::Size, "a value is too large"));
        }
        self.context.grow(held(&value))?;
        Ok(value)
    }
}

/// The memory that a string takes in addition to its bytes, including the
/// allocator's overhead.
const TEXT: u64 = 32;

/// The same for a number that isn't a 64-bit integer.
const NUMBER: u64 = 96;

/// The same for an array, a set, or an object, in addition to its members.
const LIST: u64 = 128;

/// The number of entries in a full node of a `BTreeMap`.
const IN_NODE: usize = 11;

/// Returns the size of a map with a single entry. The map's first node already
/// has room for all the entries of a full node.
const fn node<K, V>() -> u64 {
    (IN_NODE * size_of::<(K, V)>() + 32) as u64
}

/// Returns the memory that a value itself takes, without the values in it.
fn held(value: &Value) -> u64 {
    let beside = match value {
        Value(Repr::Null) | Value(Repr::Bool(_)) => 0,
        Value(Repr::Number(n)) if n.weight() == 0 => 0,
        Value(Repr::Number(_)) => NUMBER,
        Value(Repr::String(..)) | Value(Repr::Bytes(_)) => TEXT,
        Value(Repr::Array(_)) | Value(Repr::Set(_)) | Value(Repr::Object(_)) => LIST,
    };
    beside + weight(value)
}

/// Returns the size of a value's own content, without the values in it.
fn weight(value: &Value) -> u64 {
    let size = match value {
        Value(Repr::Null) | Value(Repr::Bool(_)) => 0,
        Value(Repr::Number(n)) => n.weight(),
        Value(Repr::String(s, _)) => s.len(),
        Value(Repr::Bytes(bytes)) => bytes.len(),
        Value(Repr::Array(_)) | Value(Repr::Set(_)) => value.items().map_or(0, <[Value]>::len) * 24,
        Value(Repr::Object(_)) => value.pairs().map_or(0, <[_]>::len) * 48,
    };
    size as u64
}
