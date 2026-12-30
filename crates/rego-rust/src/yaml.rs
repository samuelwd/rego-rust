//! Reads and writes YAML, for the `yaml.*` functions and for data files.
//! `saphyr-parser` parses the text, and this module decides what a plain scalar
//! means.

mod held;
mod scalar;
mod write;

use crate::error::{EvalCode, Fault, ParseError};
use crate::json::Refused;
use crate::runes;
use crate::stack::with_room;
use crate::value::{Repr, Value};
use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use std::collections::HashMap;

pub(crate) use held::held;
use scalar::Scalar;
pub use write::{can_write, write};

/// How deep a document may be nested. The reader is recursive.
const MAX_DEPTH: usize = 200;
/// The largest value of a document, in bytes, if the caller sets no limit. Each
/// alias counts as the value it stands for.
pub(crate) const MAX_SIZE: u64 = 1 << 30;
/// The approximate bytes that a value takes in addition to its text. A map
/// entry counts twice.
const EACH: u64 = 48;
/// The bytes that a list or a map takes in addition.
const LIST: u64 = 64;

struct Reader<'t> {
    events: Parser<'t, saphyr_parser::StrInput<'t>>,
    /// The value of each anchor, and the number of values that OPA counts for
    /// it.
    anchors: HashMap<usize, (Value, u64)>,
    /// How many values OPA has counted so far, and how many of them came from
    /// aliases.
    made: u64,
    again: u64,
    /// How many more bytes the values may take. Each alias counts as the value
    /// it stands for.
    left: u64,
    lines: Vec<&'t str>,
    /// The most recent line that `check_tab` looked at outside of brackets.
    line: Line<'t>,
    /// How many `[` and `{` are open.
    flow: usize,
}

/// A line, with facts about its start that are computed only once.
#[derive(Default)]
struct Line<'t> {
    number: usize,
    text: &'t str,
    /// How many spaces and tabs the line starts with, and the position of the
    /// first tab.
    blanks: usize,
    tab: Option<usize>,
    /// A column and its byte offset, where the next search starts.
    place: (usize, usize),
}

impl<'t> Line<'t> {
    fn new(number: usize, text: &'t str) -> Line<'t> {
        // A byte order mark doesn't count as a column.
        let text = text.trim_start_matches('\u{feff}');
        let blanks = text.bytes().take_while(|b| matches!(b, b' ' | b'\t'));
        Line {
            number,
            text,
            blanks: blanks.count(),
            tab: text.find('\t'),
            place: (0, 0),
        }
    }

    /// Whether a tab comes before the column, with only blanks up to there.
    fn starts_with_tab(&self, column: usize) -> bool {
        column <= self.blanks && self.tab.is_some_and(|tab| tab < column)
    }

    /// Returns the character at a column. Searches from the column that was
    /// found last.
    fn at(&mut self, column: usize) -> Option<char> {
        if column < self.place.0 {
            self.place = (0, 0);
        }
        let (from, byte) = self.place;
        let (offset, found) = self.text[byte..].char_indices().nth(column - from)?;
        self.place = (column, byte + offset);
        Some(found)
    }
}

/// Splits a text into lines as `saphyr-parser` counts them. A `\r` alone also
/// ends a line.
fn lines(text: &str) -> Vec<&str> {
    let ends = |line: &'_ str| line.strip_suffix('\r').map_or(line.len(), str::len);
    text.split('\n')
        .flat_map(|line| line[..ends(line)].split('\r'))
        .collect()
}

/// Parses a YAML text and returns its first document.
///
/// Returns `null` if the text is empty. Later documents are parsed but not
/// returned.
///
/// # Errors
///
/// Returns a [`ParseError`] if any document isn't valid YAML, has an array,
/// object, or null as a key, has a scalar with a `!!timestamp` tag, or is
/// nested deeper than 200 levels, or if the values of all documents together
/// would take more than 1 GiB of memory.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    let (value, _) = read(text, MAX_SIZE)?;
    Ok(value)
}

/// Parses a YAML text whose value takes at most `most` bytes. Returns the value
/// of the first document and the approximate bytes that all values took.
pub(crate) fn read(text: &str, most: u64) -> Result<(Value, u64), Refused> {
    let start = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !start.chars().all(scalar::is_allowed) {
        return Err("yaml: control characters are not allowed".into());
    }
    let mut reader = Reader {
        events: Parser::new_from_str(text),
        anchors: HashMap::new(),
        made: 1,
        again: 0,
        left: most,
        lines: lines(text),
        line: Line::default(),
        flow: 0,
    };
    let mut first = None;
    loop {
        match reader.next()? {
            Event::StreamEnd => {
                return Ok((first.unwrap_or(Value(Repr::Null)), most - reader.left));
            }
            Event::StreamStart | Event::DocumentStart(_) | Event::DocumentEnd | Event::Nothing => {}
            event => {
                let value = reader.value(event, 0)?;
                first.get_or_insert(value);
                // OPA only reads the first document. With this count, `alias`
                // never rejects a later document.
                (reader.made, reader.again) = (1 << 60, 0);
            }
        }
    }
}

type Read<T> = Result<T, Refused>;

impl From<String> for Refused {
    fn from(why: String) -> Refused {
        Refused::Invalid(why)
    }
}

impl From<&str> for Refused {
    fn from(why: &str) -> Refused {
        Refused::Invalid(why.into())
    }
}

fn too_deep() -> Refused {
    let why = "a YAML text nests too deep";
    Refused::Limit(Fault::new(EvalCode::Depth, why))
}

impl<'t> Reader<'t> {
    fn next(&mut self) -> Read<Event<'t>> {
        match self.events.next() {
            Some(Ok((event, span))) => {
                self.check_tab(&event, span.start.line(), span.start.col())?;
                Ok(event)
            }
            // The parser has its own limit on nested brackets.
            Some(Err(error)) if error.info() == "recursion limit exceeded" => Err(too_deep()),
            Some(Err(error)) => Err(format!("yaml: {error}").into()),
            None => Ok(Event::StreamEnd),
        }
    }

    /// Rejects a tab before the first token on a line outside of brackets.
    /// OPA's parser rejects it, and `saphyr-parser` doesn't.
    fn check_tab(&mut self, event: &Event, line: usize, column: usize) -> Result<(), String> {
        let container = matches!(event, Event::SequenceStart(..) | Event::MappingStart(..));
        if self.flow > 0 {
            match event {
                Event::SequenceEnd | Event::MappingEnd => self.flow -= 1,
                _ => self.flow += usize::from(container),
            }
            return Ok(());
        }
        if !container && !matches!(event, Event::Scalar(..) | Event::Alias(_)) {
            return Ok(());
        }
        if self.line.number != line {
            let text = line.checked_sub(1).and_then(|l| self.lines.get(l));
            self.line = Line::new(line, text.copied().unwrap_or(""));
        }
        if self.line.starts_with_tab(column) {
            return Err("yaml: found a tab that cannot start any token".into());
        }
        if container && matches!(self.line.at(column), Some('[' | '{')) {
            self.flow = 1;
        }
        Ok(())
    }

    /// Counts the values of an alias. Like `goyaml.v2`, returns an error if too
    /// many of all values come from aliases: more than 99% of up to 400,000
    /// values, falling to 10% of 4,000,000 values or more. Up to 1,000 values,
    /// or up to 100 from aliases, are always allowed.
    /// <https://github.com/kubernetes-sigs/yaml/blob/v1.6.0/goyaml.v2/decode.go>
    #[allow(clippy::cast_precision_loss)]
    fn alias(&mut self, values: u64) -> Read<()> {
        const LOW: f64 = 400_000.0;
        const HIGH: f64 = 4_000_000.0;
        self.made += values;
        self.again += values;
        let made = self.made as f64;
        let most = 0.99 - 0.89 * ((made.clamp(LOW, HIGH) - LOW) / (HIGH - LOW));
        if self.again > 100 && self.made > 1000 && self.again as f64 / made > most {
            return Err("yaml: document contains excessive aliasing".into());
        }
        Ok(())
    }

    fn spend(&mut self, bytes: u64) -> Read<()> {
        let left = self.left.checked_sub(bytes).ok_or_else(|| {
            let why = "the values in a YAML text are too large";
            Refused::Limit(Fault::new(EvalCode::Size, why))
        });
        self.left = left?;
        Ok(())
    }

    fn value(&mut self, event: Event<'t>, depth: usize) -> Read<Value> {
        if depth > MAX_DEPTH {
            return Err(too_deep());
        }
        self.spend(EACH)?;
        let before = self.made;
        self.made += 1;
        let (value, anchor) = match event {
            Event::Scalar(text, style, anchor, tag) => {
                self.spend(text.len() as u64)?;
                (scalar(&text, style, tag.as_deref())?.value()?, anchor)
            }
            Event::Alias(id) => {
                let known = self.anchors.get(&id).ok_or("yaml: unknown anchor")?;
                let (value, values) = known.clone();
                self.spend(value.size())?;
                self.alias(values)?;
                (value, 0)
            }
            Event::SequenceStart(anchor, _) => {
                self.spend(LIST)?;
                let mut items = Vec::new();
                loop {
                    match self.next()? {
                        Event::SequenceEnd => break,
                        event => items.push(self.value(event, depth + 1)?),
                    }
                }
                // A new list allocates space for four items, and a document can
                // have many lists with one item.
                items.shrink_to_fit();
                (Value::array(items), anchor)
            }
            Event::MappingStart(anchor, _) => {
                self.spend(LIST)?;
                (self.mapping(depth)?, anchor)
            }
            _ => return Err("yaml: the document ends too early".into()),
        };
        if anchor != 0 {
            let values = self.made - before;
            self.anchors.insert(anchor, (value.clone(), values));
        }
        Ok(value)
    }

    fn mapping(&mut self, depth: usize) -> Read<Value> {
        let mut entries: Vec<(Value, Value)> = Vec::new();
        let mut merged: Vec<(Value, Value)> = Vec::new();
        loop {
            let key = match self.next()? {
                Event::MappingEnd => break,
                Event::Scalar(text, style, anchor, tag)
                    if is_merge(&text, style, tag.as_deref()) =>
                {
                    if anchor != 0 {
                        self.anchors.insert(anchor, ((&*text).into(), 1));
                    }
                    let event = self.next()?;
                    // OPA counts the maps in the list, but not the list itself.
                    self.made -= u64::from(matches!(event, Event::SequenceStart(..)));
                    let value = self.value(event, depth + 1)?;
                    let all = match &value {
                        Value(Repr::Array(_)) => value.items().unwrap_or_default().to_vec(),
                        _ => vec![value],
                    };
                    for one in all.iter().rev() {
                        let entries = one.pairs().ok_or("yaml: map merge requires map")?;
                        self.spend(2 * EACH * entries.len() as u64)?;
                        merged.extend_from_slice(entries);
                    }
                    continue;
                }
                Event::Scalar(text, style, anchor, tag) => {
                    self.spend(EACH + text.len() as u64)?;
                    self.made += 1;
                    let key = || scalar(&text, style, tag.as_deref());
                    if anchor != 0
                        && let Ok(value) = key()?.value()
                    {
                        self.anchors.insert(anchor, (value, 1));
                    }
                    Value::from(key()?.key()?)
                }
                event => match self.value(event, depth + 1)? {
                    Value(Repr::Array(_)) | Value(Repr::Object(_)) | Value(Repr::Set(_)) => {
                        return Err("yaml: a key must not be a list or a map".into());
                    }
                    Value(Repr::Null) => return Err("yaml: a key must not be null".into()),
                    key @ Value(Repr::String(..)) => key,
                    other => crate::json::to_json(&other).into(),
                },
            };
            let event = self.next()?;
            let value = self.value(event, depth + 1)?;
            entries.push((key, value));
        }
        // The map's own entries replace entries that it merges.
        merged.append(&mut entries);
        merged.shrink_to_fit();
        Ok(Value::object(merged))
    }
}

const CORE: &str = "tag:yaml.org,2002:";

/// Returns the full name of a tag, such as `tag:yaml.org,2002:int` for `!!int`.
/// Returns `None` for no tag and for `!` alone.
fn whole(tag: Option<&Tag>) -> Option<String> {
    let tag = tag.map(|tag| format!("{}{}", tag.handle, tag.suffix));
    tag.filter(|tag| tag != "!")
}

/// Whether a key is a merge key (`<<`), whose value is a map or a list of maps
/// to merge.
fn is_merge(text: &str, style: ScalarStyle, tag: Option<&Tag>) -> bool {
    text == "<<"
        && match whole(tag) {
            None => style == ScalarStyle::Plain,
            Some(tag) => tag.strip_prefix(CORE) == Some("merge"),
        }
}

fn scalar(text: &str, style: ScalarStyle, tag: Option<&Tag>) -> Read<Scalar> {
    match whole(tag) {
        Some(tag) => scalar::read(text, tag.strip_prefix(CORE).or(Some(""))),
        None if style == ScalarStyle::Plain => scalar::read(text, None),
        None => Ok(Scalar::Text(text.into())),
    }
}

/// Returns the value with every string that isn't valid UTF-8 replaced by its
/// text in JSON. A set that holds such a string becomes an array in the set's
/// order, as in JSON. Returns `None` if two keys of an object would become
/// equal.
pub(crate) fn as_text(value: &Value) -> Option<Value> {
    if !value.holds_raw() {
        return Some(value.clone());
    }
    if let Some(bytes) = value.as_bytes() {
        return Some((&*runes::shown(bytes)).into());
    }
    let below = |value: &Value| with_room(|| as_text(value));
    if let Some(items) = value.items() {
        let items = items.iter().map(below).collect::<Option<_>>()?;
        return Some(Value::array(items));
    }
    let entries = value.pairs().unwrap_or_default().iter();
    let entries = entries.map(|(key, item)| Some((below(key)?, below(item)?)));
    let out = Value::object(entries.collect::<Option<_>>()?);
    (out.count() == value.count()).then_some(out)
}
