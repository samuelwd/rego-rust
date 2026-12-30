//! An index of a group's rules. For an input, the index finds rules that might hold
//! without evaluating each rule. The evaluator still checks each candidate it tries.
//!
//! OPA has such an index too (`v1/ast/index.go` at v1.22.2).
//! <https://www.openpolicyagent.org/docs/policy-performance#use-indexed-statements>
//!
//! The index skips a rule only if the rule is certainly undefined for the input, and if
//! skipping it doesn't change the result of the evaluation:
//!
//! - **No value.** The index skips a rule because a condition that its body needs is
//!   false: see `conditions.rs`. A rule without such a condition is always tried.
//! - **Errors.** Nothing that comes before the condition in the body can end the
//!   evaluation: see `noise.rs`. In strict mode, a string function whose argument isn't
//!   a string is such an error, so the rule is then tried.
//! - **Order.** The remaining rules are tried in the order in which they are written, as
//!   in OPA (`gather`). The order decides which of two conflicts is found first, where
//!   the search ends if every rule has the same value, and whether a set keeps `1` or
//!   `1.0`.
//! - **`else`.** A rule is skipped only if its body and every `else` fail, never because
//!   its body alone fails.
//! - **Conflicts.** A rule without a value can't conflict with another rule.
//! - **`with`.** The index reads the input as changed by `with`. While a function is
//!   replaced, the index isn't used, because a condition may call that function.
//! - **`print`.** If the host receives the messages of `print`, a condition after a call
//!   of `print` can't be used to skip a rule: see `noise.rs`. A condition before the
//!   call can, because the message isn't written if the condition fails. `trace` writes
//!   nothing in this engine.
//!
//! The limits count the work that is done. A skipped rule takes no steps. Each table
//! lookup costs one step, plus one per member visited by `each` and additional steps
//! for long string searches. An evaluation can therefore succeed that would exceed
//! the step or depth limit without the index.

mod build;
mod conditions;
mod noise;
mod texts;

pub use build::prepare;
pub use noise::{Noise, is_silent};

use crate::builtins::Context;
use crate::error::Fault;
use crate::number::Number;
use crate::value::{Repr, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use texts::{Affixes, Inner};

/// The positions of rules in their group, in ascending order.
type Rules = Vec<u32>;

/// A place in the input, or in a function's arguments, whose value a rule tests.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Place {
    pub root: Origin,
    /// Constant keys below the root.
    pub path: Vec<Value>,
    /// If set, the place is every member of the value at `path`, and in each member the
    /// value at these constant keys.
    pub each: Option<Vec<Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    Input,
    Arg(usize),
}

/// A test that the value at a place must pass for a rule to hold.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Want {
    Equal(Value),
    Starts(Box<str>),
    Ends(Box<str>),
    Holds(Box<str>),
}

#[derive(Debug)]
pub struct Index {
    tables: Vec<Table>,
    /// The rules to try for every input.
    always: Rules,
    /// The rules to try for every input in strict mode, if they differ from `always`.
    /// They include the rules of the tables in which something before the condition can
    /// fail with an error in strict mode. Skipping such a rule would hide the error.
    always_strict: Option<Rules>,
}

/// The rules that have a condition on the value at one place.
#[derive(Debug)]
struct Table {
    place: Place,
    equal: Equal,
    starts: Affixes,
    ends: Affixes,
    holds: Option<Inner>,
    /// Whether some of the rules pass the value to a string function.
    text: bool,
    /// Every rule of this table. They are all tried if a more exact lookup would cost
    /// more.
    all: Rules,
}

/// Rules by the constant that they compare the value with. Arrays, objects, and sets
/// are distinguished only by their type, because hashing one takes time in proportion
/// to its size.
#[derive(Debug, Default)]
struct Equal {
    texts: HashMap<Box<str>, Rules>,
    /// The length of the longest key of `texts`, in bytes. A longer string isn't looked
    /// up.
    longest: usize,
    numbers: HashMap<Number, Rules>,
    null: Rules,
    no: Rules,
    yes: Rules,
    /// Rules that compare with a string that isn't UTF-8. No policy can contain such a
    /// constant, so this list is empty. If it had rules, they would all be tried for
    /// every such string.
    raw: Rules,
    arrays: Rules,
    objects: Rules,
    sets: Rules,
}

impl Equal {
    /// Returns the list of the rules that compare with this value, to add a rule to it.
    fn entry(&mut self, value: &Value) -> &mut Rules {
        match value {
            Value(Repr::Null) => &mut self.null,
            Value(Repr::Bool(false)) => &mut self.no,
            Value(Repr::Bool(true)) => &mut self.yes,
            Value(Repr::Number(number)) => self.numbers.entry(number.clone()).or_default(),
            Value(Repr::String(text, _)) => {
                self.longest = self.longest.max(text.len());
                self.texts.entry((**text).into()).or_default()
            }
            Value(Repr::Bytes(_)) => &mut self.raw,
            Value(Repr::Array(_)) => &mut self.arrays,
            Value(Repr::Object(_)) => &mut self.objects,
            Value(Repr::Set(_)) => &mut self.sets,
        }
    }

    fn get(&self, value: &Value) -> &[u32] {
        match value {
            Value(Repr::Null) => &self.null,
            Value(Repr::Bool(false)) => &self.no,
            Value(Repr::Bool(true)) => &self.yes,
            Value(Repr::Number(_)) if self.numbers.is_empty() => &[],
            Value(Repr::Number(number)) => self.numbers.get(number).map_or(&[], Vec::as_slice),
            Value(Repr::String(text, _)) if self.texts.is_empty() || text.len() > self.longest => {
                &[]
            }
            Value(Repr::String(text, _)) => self.texts.get(&**text).map_or(&[], Vec::as_slice),
            Value(Repr::Bytes(_)) => &self.raw,
            Value(Repr::Array(_)) => &self.arrays,
            Value(Repr::Object(_)) => &self.objects,
            Value(Repr::Set(_)) => &self.sets,
        }
    }
}

/// The rules that a lookup has found so far. Most lookups find only one list, which
/// `first` borrows. `more` is used from the second list on, and then has all of them.
struct Hits<'i> {
    first: &'i [u32],
    more: Vec<u32>,
    /// How many more rules can be added before the lookup ends with [`Stop::Full`].
    room: usize,
}

/// The reason why a table's lookup ends early.
enum Stop {
    /// Every rule of the table has to be tried: the lookup found too many rules
    /// (counting repeated ones), would take too long, or can't tell which rules hold.
    Full,
    Error(Fault),
}

impl From<Fault> for Stop {
    fn from(error: Fault) -> Stop {
        Stop::Error(error)
    }
}

impl<'i> Hits<'i> {
    fn add(&mut self, rules: &'i [u32]) -> Result<(), Stop> {
        if rules.is_empty() {
            return Ok(());
        }
        self.room = self.room.checked_sub(rules.len()).ok_or(Stop::Full)?;
        if self.first.is_empty() {
            self.first = rules;
            return Ok(());
        }
        if self.more.is_empty() {
            self.more.extend_from_slice(self.first);
        }
        self.more.extend_from_slice(rules);
        Ok(())
    }
}

impl Place {
    /// Returns the value at `path`, without following `each`.
    fn value<'v>(&self, input: Option<&'v Value>, args: &'v [Value]) -> Option<&'v Value> {
        let start = match self.root {
            Origin::Input => input,
            Origin::Arg(at) => args.get(at),
        }?;
        follow(start, &self.path)
    }
}

fn follow<'v>(value: &'v Value, path: &[Value]) -> Option<&'v Value> {
    path.iter().try_fold(value, |value, key| value.get(key))
}

impl Table {
    /// Adds candidate rules for this value. Arrays, objects, and sets are matched
    /// by type alone.
    fn one<'i>(
        &'i self,
        value: &Value,
        strict: bool,
        hits: &mut Hits<'i>,
        context: &mut Context,
    ) -> Result<(), Stop> {
        hits.add(self.equal.get(value))?;
        if !self.text {
            return Ok(());
        }
        let Some(text) = value.as_str() else {
            // A string function fails if its argument isn't a string, which is an error
            // in strict mode. A string that isn't UTF-8 may contain any of the texts.
            let any = strict || value.holds_raw();
            return if any { Err(Stop::Full) } else { Ok(()) };
        };
        for affixes in [&self.starts, &self.ends] {
            if !affixes.is_empty() {
                context.tick(affixes.cost(text))?;
                affixes.find(text, hits)?;
            }
        }
        if let Some(inner) = &self.holds {
            if !inner.pays(text) {
                return Err(Stop::Full);
            }
            context.tick(text.len() as u64 / 16)?;
            inner.find(text, hits)?;
        }
        Ok(())
    }

    /// Adds candidate rules for the value at the place. If the place has `each`, does so
    /// for the value below each member.
    fn find<'i>(
        &'i self,
        value: &Value,
        strict: bool,
        hits: &mut Hits<'i>,
        context: &mut Context,
    ) -> Result<(), Stop> {
        let Some(below) = &self.place.each else {
            return self.one(value, strict, hits, context);
        };
        let items = value.items().unwrap_or_default().iter();
        let entries = value.pairs().unwrap_or_default().iter();
        for item in items.chain(entries.map(|(_, value)| value)) {
            context.tick(1)?;
            if let Some(value) = follow(item, below) {
                self.one(value, strict, hits, context)?;
            }
        }
        Ok(())
    }
}

impl Index {
    /// Returns the rules to try for this input or these arguments.
    pub fn tried<'i>(
        &'i self,
        input: Option<&Value>,
        args: &[Value],
        strict: bool,
        context: &mut Context,
    ) -> Result<Tried<'i>, Fault> {
        let mut found: Cow<'i, [u32]> = Cow::Borrowed(&[]);
        for table in &self.tables {
            context.tick(1)?;
            // The place is undefined, and each rule of this table needs a value there.
            let Some(value) = table.place.value(input, args) else {
                continue;
            };
            let mut hits = Hits {
                first: &[],
                more: Vec::new(),
                room: 64 + 2 * table.all.len(),
            };
            let here = match table.find(value, strict, &mut hits, context) {
                Err(Stop::Error(error)) => return Err(error),
                Err(Stop::Full) => Cow::Borrowed(table.all.as_slice()),
                Ok(()) if hits.more.is_empty() => Cow::Borrowed(hits.first),
                Ok(()) => {
                    hits.more.sort_unstable();
                    hits.more.dedup();
                    Cow::Owned(hits.more)
                }
            };
            if found.is_empty() {
                found = here;
            } else if !here.is_empty() {
                // No duplicates are possible, because a rule is in only one table.
                found.to_mut().extend_from_slice(&here);
                found.to_mut().sort_unstable();
            }
        }
        let always = match &self.always_strict {
            Some(more) if strict => more,
            _ => &self.always,
        };
        Ok(Tried {
            all: 0..0,
            found,
            at: 0,
            always,
        })
    }
}

/// Iterates over the rules to try, in the order in which they are written.
pub struct Tried<'i> {
    all: std::ops::Range<usize>,
    found: Cow<'i, [u32]>,
    at: usize,
    always: &'i [u32],
}

impl Tried<'_> {
    pub fn all(rules: usize) -> Tried<'static> {
        Tried {
            all: 0..rules,
            found: Cow::Borrowed(&[]),
            at: 0,
            always: &[],
        }
    }
}

impl Iterator for Tried<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let found = self.found.get(self.at);
        let next = match (found, self.always.split_first()) {
            (Some(found), always) if always.is_none_or(|(first, _)| found < first) => {
                self.at += 1;
                found
            }
            (found, Some((first, rest))) => {
                // In strict mode, a rule can be in both lists. It is returned once.
                if found == Some(first) {
                    self.at += 1;
                }
                self.always = rest;
                first
            }
            _ => return self.all.next(),
        };
        Some(*next as usize)
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.root {
            Origin::Input => f.write_str("input")?,
            Origin::Arg(at) => write!(f, "argument {at}")?,
        }
        self.path.iter().try_for_each(|key| write!(f, "[{key}]"))?;
        if let Some(below) = &self.each {
            f.write_str("[_]")?;
            below.iter().try_for_each(|key| write!(f, "[{key}]"))?;
        }
        Ok(())
    }
}

impl fmt::Display for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for table in &self.tables {
            write!(f, "{} by {}; ", table.all.len(), table.place)?;
        }
        write!(f, "{} always", self.always.len())
    }
}
