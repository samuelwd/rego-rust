//! An index of a group's rules: which of them can hold, found without trying
//! each one. It answers one question, "may this rule hold?", and a rule it
//! names is still evaluated in full.
//!
//! OPA does the same (`v1/ast/index.go` at v1.22.2).
//! <https://www.openpolicyagent.org/docs/policy-performance#use-indexed-statements>
//!
//! A rule is passed over only when evaluating it would certainly give nothing
//! and nobody could tell that it was not evaluated:
//!
//! - **No value.** What decides is something the body needs, and which fails:
//!   see `conditions.rs`. Where that is not certain, the rule is always tried.
//! - **Errors.** Nothing that comes before it in the body can end the
//!   evaluation: see `noise.rs`. In strict mode a text function given something
//!   else than a text is such an error, so the rule is tried then.
//! - **Order.** The rules left are tried in the order written, as in OPA
//!   (`gather`): which of two conflicts is met first, where the search ends when
//!   every rule has one value, and whether a set keeps `1` or `1.0` hang on it.
//! - **`else`.** A rule is passed over only when its body and each `else` fail,
//!   and never because its body alone does.
//! - **Conflicts.** A rule without a value conflicts with none.
//! - **`with`.** The input is read as the evaluation sees it. While a function
//!   is replaced there is no index at all: a condition may be that function.
//! - **`print`.** With a host that takes the messages, no condition behind a call of
//!   `print` is one to pass a rule over by: see `noise.rs`. One before the call is:
//!   the message isn't written when it fails. `trace` writes nothing here.
//!
//! The limits count the work done, as before: a rule passed over takes no
//! steps, and a lookup takes one, and more for a long list or text. So an
//! evaluation may end well where it would have run out of steps or depth
//! without the index.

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

/// Rules of a group by their place in it, in order.
type Rules = Vec<u32>;

/// Where in the input, or in a function's arguments, a rule looks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Place {
    pub root: Origin,
    /// Constant keys below the root.
    pub path: Vec<Value>,
    /// Every member of the value there, each followed down these keys.
    pub each: Option<Vec<Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    Input,
    Arg(usize),
}

/// What the value at a place may be for a rule to hold.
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
    /// Rules to try whatever the input is.
    always: Rules,
    /// The same in strict mode, with those of the tables whose condition stands
    /// behind something that can fail then: passing one over would hide the error.
    always_strict: Option<Rules>,
}

/// The rules that need something of the value at one place.
#[derive(Debug)]
struct Table {
    place: Place,
    equal: Equal,
    starts: Affixes,
    ends: Affixes,
    holds: Option<Inner>,
    /// Whether some of the rules give the value to a text function.
    text: bool,
    /// Every rule of this table, for when looking further would cost more.
    all: Rules,
}

/// Rules by the constant they compare the value with. A container is found by
/// its type alone: to hash one takes as long as it is large.
#[derive(Debug, Default)]
struct Equal {
    texts: HashMap<Box<str>, Rules>,
    /// The longest of those texts: a longer one is none of them.
    longest: usize,
    numbers: HashMap<Number, Rules>,
    null: Rules,
    no: Rules,
    yes: Rules,
    /// Those that compare with a string that is not UTF-8. No policy can write
    /// one, so there are none: were there any, they would all be tried.
    raw: Rules,
    arrays: Rules,
    objects: Rules,
    sets: Rules,
}

impl Equal {
    /// The list of the rules that compare with this value.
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

/// The rules found so far. Most lookups find one list, which needs no copy.
struct Hits<'i> {
    first: &'i [u32],
    more: Vec<u32>,
    /// How many may be found before it is as well to try them all.
    room: usize,
}

/// Why a table's lookup ends early.
enum Stop {
    /// So many were found, some of them again and again, or so much is left to
    /// look at, that it is as well to try every rule of the table.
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
    /// What is there, before its members are gone through.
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
    /// Finds the rules one value allows.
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
            // A text function fails on what is no string, which strict mode
            // tells of. A string that is not UTF-8 may hold any of the texts.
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

    /// Finds the rules the value at the place allows.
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
    /// The rules to try for this input or these arguments.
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
            // Undefined: each of these rules needs a value here.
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
                // A rule is in one table only.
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

/// The rules to try, in the order they are written.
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
                // In strict mode a rule can be in both, and is tried once.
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
