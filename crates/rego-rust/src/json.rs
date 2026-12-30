//! Parses and serializes JSON.
//!
//! Numbers keep the text that they were written with. Strings are escaped like
//! Go's `encoding/json`, which also escapes `<`, `>`, and `&`.

// `serde_json` reads it.

use crate::buffer::Buffer;
use crate::error::{EvalCode, EvalError, Fault, ParseCode, ParseError};
use crate::eval::MAX_VALUE_DEPTH;
use crate::number::{NoNumber, Number};
use crate::runes;
use crate::stack::with_room;
use crate::value::{Repr, Value};
use serde_core::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

/// The key under which `serde_json` hands a number's text on.
const NUMBER: &str = "$serde_json::private::Number";

/// Why a text gives no value.
#[derive(Debug)]
pub(crate) enum Refused {
    /// It is no JSON.
    Invalid(String),
    /// It is JSON with a number that OPA refuses for its size.
    Range(String),
    /// It is past a limit of this engine's own.
    Limit(Fault),
}

impl From<Refused> for ParseError {
    fn from(refused: Refused) -> ParseError {
        let (code, message) = match refused {
            Refused::Invalid(why) | Refused::Range(why) => (ParseCode::Invalid, why),
            Refused::Limit(Fault { code, message, .. }) => match code {
                EvalCode::Depth => (ParseCode::Depth, message),
                _ => (ParseCode::Size, message),
            },
        };
        ParseError { code, message }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Invalid(why) | Refused::Range(why) => f.write_str(why),
            Refused::Limit(error) => f.write_str(&error.message),
        }
    }
}

/// Which numbers a document may hold.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Numbers {
    /// Those within OPA's range: `json.unmarshal` refuses others.
    Held,
    /// Each, as it is written: only for what OPA never makes a value of.
    Any,
    /// Each, and what they are is not looked at.
    Skipped,
}

/// Parses a JSON document.
///
/// # Errors
///
/// Returns a [`ParseError`] if the text isn't valid JSON, has a number outside
/// OPA's range, or is nested deeper than 1,000 levels.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    // There is no limit, and to count takes a good part of the time that a small
    // text takes. A text that is refused is read again, to say why.
    let source = Source::<false>::of(text, u64::MAX);
    let mut reader = source.reader();
    let value = source.document().deserialize(&mut reader);
    match value.and_then(|value| reader.end().map(|()| value)) {
        Ok(value) => Ok(value),
        Err(_) => Ok(read(text, u64::MAX, Numbers::Held).map(|(value, _)| value)?),
    }
}

/// Reads one JSON document whose values take at most so many bytes, and tells
/// about how many they take.
pub(crate) fn read(text: &str, most: u64, numbers: Numbers) -> Result<(Value, u64), Refused> {
    let read = first(text, most, numbers)?;
    if !read.alone {
        return Err(Refused::Invalid("trailing characters".into()));
    }
    Ok((read.value, read.taken))
}

/// Reads the document that the text begins with, as [`read`] does.
#[cfg(feature = "network")]
pub(crate) fn read_first(text: &str, most: u64) -> Result<(Value, u64), Refused> {
    first(text, most, Numbers::Held).map(|read| (read.value, read.taken))
}

/// What a text begins with.
struct First {
    value: Value,
    /// Whether nothing but space follows.
    alone: bool,
    /// About how many bytes the value takes.
    taken: u64,
}

fn first(text: &str, most: u64, numbers: Numbers) -> Result<First, Refused> {
    let text = paired(text);
    let mut source = Source::<true>::of(&text, most);
    source.numbers = numbers;
    let mut reader = source.reader();
    match source.document().deserialize(&mut reader) {
        Ok(value) => Ok(First {
            value,
            alone: reader.end().is_ok(),
            taken: most - source.left.get(),
        }),
        Err(error) => Err(match source.why.take() {
            Some(why) => why,
            None => Refused::Invalid(error.to_string()),
        }),
    }
}

/// The text without halves of surrogate pairs, which `serde_json` refuses and
/// Go reads as U+FFFD.
fn paired(text: &str) -> Cow<'_, str> {
    // Most texts have no escape at all, and this looks at many bytes at once.
    if !text.contains('\\') {
        return text.into();
    }
    let bytes = text.as_bytes();
    let unit = |at: usize| -> Option<u32> {
        let digits = text.get(at..at + 6)?.strip_prefix("\\u")?;
        let whole = digits.bytes().all(|b| b.is_ascii_hexdigit());
        u32::from_str_radix(digits, 16).ok().filter(|_| whole)
    };
    let mut out = String::new();
    let (mut at, mut copied) = (0, 0);
    while let Some(next) = bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|b| *b == b'\\'))
    {
        at += next;
        at += match (unit(at), unit(at + 6)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                out.push_str(&text[copied..at]);
                out.push_str("\\ufffd");
                copied = at + 6;
                6
            }
            _ => 2,
        };
    }
    if copied == 0 {
        return text.into();
    }
    out.push_str(&text[copied..]);
    out.into()
}

/// The text that is read, and what is known while it is. What its values take
/// is counted, and can end the reading, only when it is `COUNTED`.
struct Source<'t, const COUNTED: bool> {
    text: &'t str,
    /// Where to look for the next number that has an exponent.
    at: Cell<usize>,
    /// How many bytes the values may still take.
    left: Cell<u64>,
    numbers: Numbers,
    /// What ended the reading, when it was not the grammar.
    why: Cell<Option<Refused>>,
}

impl<'t, const COUNTED: bool> Source<'t, COUNTED> {
    fn of(text: &'t str, most: u64) -> Self {
        Source {
            text,
            at: Cell::new(0),
            left: Cell::new(most),
            numbers: Numbers::Held,
            why: Cell::new(None),
        }
    }

    fn reader(&self) -> serde_json::Deserializer<serde_json::de::StrRead<'t>> {
        let mut reader = serde_json::Deserializer::from_str(self.text);
        // `Document` counts the levels, and gives them stack.
        reader.disable_recursion_limit();
        reader
    }

    fn document(&self) -> Document<'_, COUNTED> {
        Document {
            source: self,
            depth: 0,
        }
    }

    fn stop<T, E: Error>(&self, code: EvalCode, why: &str) -> Result<T, E> {
        self.why.set(Some(Refused::Limit(Fault::new(code, why))));
        Err(E::custom(why))
    }

    /// Reads a number of JSON's grammar, which the text's reader has checked.
    fn number<E: Error>(&self, text: &str) -> Result<Value, E> {
        let read = match self.numbers {
            Numbers::Held => Number::read(text),
            Numbers::Any => Number::any(text),
            Numbers::Skipped => return Ok(Value(Repr::Null)),
        };
        match read {
            Ok(number) => Ok(Value(Repr::Number(number))),
            Err(why) if why == NoNumber::Unknown || self.numbers == Numbers::Any => {
                self.stop(EvalCode::Size, NoNumber::UNKNOWN)
            }
            Err(_) => {
                let why = format!("number out of range: {text}");
                self.why.set(Some(Refused::Range(why.clone())));
                Err(E::custom(why))
            }
        }
    }

    #[inline]
    fn spend<E: Error>(&self, bytes: usize) -> Result<(), E> {
        if !COUNTED {
            return Ok(());
        }
        match self.left.get().checked_sub(bytes as u64) {
            Some(left) => {
                self.left.set(left);
                Ok(())
            }
            None => self.stop(EvalCode::Size, "the values in a JSON text are too large"),
        }
    }

    /// The next number with an exponent, as it stands in the text: `serde_json`
    /// writes `1E2` anew as `1e+2`. Numbers are asked for in their order.
    fn exponent(&self) -> &str {
        let bytes = self.text.as_bytes();
        let mut at = self.at.get();
        while at < bytes.len() {
            match bytes[at] {
                b'"' => {
                    at += 1;
                    while bytes.get(at).is_some_and(|b| *b != b'"') {
                        at += 1 + usize::from(bytes[at] == b'\\');
                    }
                    at += 1;
                }
                b'-' | b'0'..=b'9' => {
                    let inside =
                        |b: &&u8| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9');
                    let length = bytes[at..].iter().take_while(inside).count();
                    let number = &self.text[at..at + length];
                    at += length;
                    if number.contains(['e', 'E']) {
                        self.at.set(at);
                        return number;
                    }
                }
                _ => at += 1,
            }
        }
        ""
    }
}

/// Makes a value straight from what is read of this text.
#[derive(Clone, Copy)]
struct Document<'t, const COUNTED: bool> {
    source: &'t Source<'t, COUNTED>,
    depth: u16,
}

impl<const COUNTED: bool> Document<'_, COUNTED> {
    /// For what is in a list or an object. The place it takes is counted.
    fn below<E: Error>(self) -> Result<Self, E> {
        if self.depth == MAX_VALUE_DEPTH {
            let why = "a JSON text nests too deep";
            return self.source.stop(EvalCode::Depth, why);
        }
        self.source.spend(64)?;
        Ok(Document {
            depth: self.depth + 1,
            ..self
        })
    }
}

/// How many levels one look at the stack is enough for: to look at each level
/// takes time, which a small text notices. The first few need none.
const LEVELS: u16 = 8;

/// Runs what reads so many levels, on more stack when there is little left.
#[cold]
#[inline(never)]
fn far_below<T>(read: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(128 * 1024, 1024 * 1024, read)
}

impl<'de, const COUNTED: bool> DeserializeSeed<'de> for Document<'_, COUNTED> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Value, D::Error> {
        if self.depth % LEVELS == LEVELS - 1 {
            far_below(|| from.deserialize_any(self))
        } else {
            from.deserialize_any(self)
        }
    }
}

impl<'de, const COUNTED: bool> Visitor<'de> for Document<'_, COUNTED> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value(Repr::Null))
    }
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value(Repr::Bool(value)))
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        match i64::try_from(value) {
            Ok(value) => self.visit_i64(value),
            Err(_) => self.source.number(&value.to_string()),
        }
    }
    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::int(value))
    }
    fn visit_str<E: Error>(self, text: &str) -> Result<Value, E> {
        self.source.spend(16 + text.len())?;
        Ok(Value::string(text))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let below = self.below()?;
        let mut out = Vec::new();
        while let Some(item) = items.next_element_seed(below)? {
            self.source.spend(size_of::<Value>())?;
            out.push(item);
        }
        Ok(Value::array(out))
    }

    /// An object, or a number past 64 bits or with a fraction: that comes as an
    /// object of one key, with its text (`arbitrary_precision`).
    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        // Only known not to be a number once its first key is read.
        let mut below = self;
        while let Some(key) = entries.next_key_seed(Key(self.source))? {
            let Some(key) = key else {
                let text: String = entries.next_value()?;
                self.source.spend(64 + 2 * text.len())?;
                return self.source.number(if text.contains(['e', 'E']) {
                    self.source.exponent()
                } else {
                    &text
                });
            };
            if out.is_empty() {
                below = self.below()?;
            }
            self.source.spend(size_of::<(Value, Value)>())?;
            out.push((key, entries.next_value_seed(below)?));
        }
        if out.is_empty() {
            self.below::<A::Error>()?;
        }
        Ok(Value::object(out))
    }
}

/// An object's key; `None` is the one of a number.
struct Key<'t, const COUNTED: bool>(&'t Source<'t, COUNTED>);

impl<'de, const COUNTED: bool> DeserializeSeed<'de> for Key<'_, COUNTED> {
    type Value = Option<Value>;
    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_str(self)
    }
}

impl<'de, const COUNTED: bool> Visitor<'de> for Key<'_, COUNTED> {
    type Value = Option<Value>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a key")
    }
    fn visit_str<E: Error>(self, key: &str) -> Result<Self::Value, E> {
        self.0.spend(16 + key.len())?;
        Ok(Some(Value::string(key)))
    }
    fn visit_borrowed_str<E: Error>(self, key: &'de str) -> Result<Self::Value, E> {
        // A document may have that very key: its own then lies in the text,
        // and the one `serde_json` makes does not.
        if key == NUMBER
            && !self
                .0
                .text
                .as_bytes()
                .as_ptr_range()
                .contains(&key.as_ptr())
        {
            return Ok(None);
        }
        self.visit_str(key)
    }
}

/// How `write` lays the text out.
#[derive(Default)]
pub(crate) struct Layout {
    pub pretty: bool,
    pub prefix: String,
    pub indent: String,
}

/// Serializes a value as JSON.
///
/// A set becomes an array. An object key that isn't a string becomes a string
/// with the JSON text of the key. Bytes that aren't valid UTF-8 become U+FFFD.
///
/// The length of the text isn't limited. Each level of nested object keys
/// doubles the escape characters, so a small value from an untrusted policy can
/// produce gigabytes. Use [`to_json_within`] to serialize evaluation results.
pub fn to_json(value: &Value) -> String {
    let mut out = Buffer::new(u64::MAX);
    // Only the limit can fail, and there is none.
    let _ = with_room(|| write_value(value, &Layout::default(), 0, &mut out));
    out.done()
}

/// Serializes a value as JSON, like [`to_json`], in at most `most` bytes.
///
/// # Errors
///
/// Returns [`EvalCode::Size`] if the text would be longer.
///
/// # Examples
///
/// ```
/// use rego_rust::{EvalCode, json};
///
/// let value = json::parse(r#"{"allow": true}"#)?;
/// assert_eq!(json::to_json_within(&value, 1024)?, r#"{"allow":true}"#);
/// let error = json::to_json_within(&value, 10).unwrap_err();
/// assert_eq!(error.code, EvalCode::Size);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn to_json_within(value: &Value, most: u64) -> Result<String, EvalError> {
    with_room(|| write(value, &Layout::default(), Buffer::new(most))).map_err(EvalError::from)
}

/// Writes the value where another text goes on.
pub(crate) fn write_to(value: &Value, out: &mut Buffer) -> Result<(), Fault> {
    write_value(value, &Layout::default(), 0, out)
}

/// The same laid out, and no longer than what the buffer takes.
pub(crate) fn write(value: &Value, layout: &Layout, mut out: Buffer) -> Result<String, Fault> {
    if layout.pretty {
        out.push_str(&layout.prefix)?;
    }
    write_value(value, layout, 0, &mut out)?;
    Ok(out.done())
}

type Written = Result<(), Fault>;

fn new_line(layout: &Layout, depth: usize, out: &mut Buffer) -> Written {
    if layout.pretty {
        out.push('\n')?;
        out.push_str(&layout.prefix)?;
        // An empty indent would cost time and no size.
        for _ in 0..depth * usize::from(!layout.indent.is_empty()) {
            out.push_str(&layout.indent)?;
        }
    }
    Ok(())
}

fn write_value(value: &Value, layout: &Layout, depth: usize, out: &mut Buffer) -> Written {
    match value {
        Value(Repr::Null) => out.push_str("null"),
        Value(Repr::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
        Value(Repr::Number(n)) => out.push_str(&n.to_string()),
        Value(Repr::String(s, _)) => quote(s, out),
        Value(Repr::Bytes(bytes)) => quote(&runes::shown(bytes), out),
        Value(Repr::Array(_)) | Value(Repr::Set(_)) => {
            let items = value.items().unwrap_or_default();
            out.push('[')?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',')?;
                }
                new_line(layout, depth + 1, out)?;
                write_value(item, layout, depth + 1, out)?;
            }
            if !items.is_empty() {
                new_line(layout, depth, out)?;
            }
            out.push(']')
        }
        Value(Repr::Object(_)) => write_object(value, layout, depth, out),
    }
}

/// An object's members by their keys' texts, which together may take what
/// is left in the buffer. A key that is no string is written as text, and Go sorts by that
/// text. Of two that come to one text, the later in Rego's order counts.
///
/// A string that is not UTF-8 has its place by its bytes, and is only then made
/// text. So two of them can come to one key, and Go writes both.
pub(crate) fn keyed<'v>(
    value: &'v Value,
    out: &Buffer,
) -> Result<Vec<(Cow<'v, str>, &'v Value)>, Fault> {
    let entries = value.pairs().unwrap_or_default();
    let mut left = out.left();
    let mut keyed: Vec<(Cow<str>, &Value, &Value)> = Vec::with_capacity(entries.len());
    let mut all_strings = true;
    for (key, item) in entries {
        let text = match key {
            Value(Repr::String(text, _)) => Cow::Borrowed(&**text),
            other => {
                all_strings &= matches!(other, Value(Repr::Bytes(_)));
                let mut text = out.beside(left);
                match other {
                    Value(Repr::Bytes(bytes)) => text.push_str(&runes::shown(bytes))?,
                    // A key in a key takes more of the stack than a value in a value.
                    _ => with_room(|| write_value(other, &Layout::default(), 0, &mut text))?,
                }
                left -= text.len();
                Cow::Owned(text.done())
            }
        };
        keyed.push((text, item, key));
    }
    if !all_strings {
        fn own<'k>(of: &'k (Cow<str>, &Value, &'k Value)) -> &'k [u8] {
            of.2.as_bytes().unwrap_or(of.0.as_bytes())
        }
        keyed.reverse();
        keyed.sort_by(|a, b| own(a).cmp(own(b)));
        keyed.dedup_by(|earlier, later| own(earlier) == own(later));
    }
    Ok(keyed
        .into_iter()
        .map(|(key, item, _)| (key, item))
        .collect())
}

fn write_object(value: &Value, layout: &Layout, depth: usize, out: &mut Buffer) -> Written {
    let keyed = keyed(value, out)?;
    out.push('{')?;
    for (i, (key, item)) in keyed.iter().enumerate() {
        if i > 0 {
            out.push(',')?;
        }
        new_line(layout, depth + 1, out)?;
        quote(key, out)?;
        out.push(':')?;
        if layout.pretty {
            out.push(' ')?;
        }
        write_value(item, layout, depth + 1, out)?;
    }
    if !keyed.is_empty() {
        new_line(layout, depth, out)?;
    }
    out.push('}')
}

/// An object key as the text JSON needs, if the buffer takes it.
pub(crate) fn key_text(key: &Value, mut out: Buffer) -> Result<String, Fault> {
    match key {
        Value(Repr::String(s, _)) => out.push_str(s)?,
        Value(Repr::Bytes(bytes)) => out.push_str(&runes::shown(bytes))?,
        other => with_room(|| write_to(other, &mut out))?,
    }
    Ok(out.done())
}

/// A string as Go writes it in JSON, which also escapes `<`, `>`, `&` and the
/// two line separators.
fn quote(text: &str, out: &mut Buffer) -> Written {
    out.push('"')?;
    // What needs no escape is copied as one piece.
    let mut copied = 0;
    for (at, c) in text.char_indices() {
        let escape = match c {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\u{8}' => "\\b",
            '\u{c}' => "\\f",
            '\0'..='\x1f' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => "",
            _ => continue,
        };
        out.push_str(&text[copied..at])?;
        if escape.is_empty() {
            out.push_str(&format!("\\u{:04x}", u32::from(c)))?;
        } else {
            out.push_str(escape)?;
        }
        copied = at + c.len_utf8();
    }
    out.push_str(&text[copied..])?;
    out.push('"')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_keeps_its_text_and_an_object_its_only_key() {
        let shown = |text: &str| parse(text).map(|v| v.to_term());
        for number in [
            "7",
            "-7",
            "9223372036854775807",
            "9223372036854775808",
            "18446744073709551616",
            "-9223372036854775809",
            "0",
            "-0",
            "1.50",
            "1e+400",
            "123456789012345678901234567890",
        ] {
            assert_eq!(shown(number).as_deref(), Ok(number));
        }
        // How `serde_json` hands a number on must not make one of an object.
        for text in [
            r#"{"$serde_json::private::Number": "1"}"#,
            r#"{"$serde_json::private::Number": "x"}"#,
            r#"[{"$serde_json::private::Number": 1}]"#,
        ] {
            assert_eq!(shown(text).as_deref(), Ok(text));
        }
        let escaped = r#"{"\u0024serde_json::private::Number": "1"}"#;
        let plain = r#"{"$serde_json::private::Number": "1"}"#;
        assert_eq!(shown(escaped).as_deref(), Ok(plain));
    }

    #[test]
    fn what_is_no_document_is_refused() {
        let deep = "[".repeat(1001) + &"]".repeat(1001);
        for text in [
            "",
            "[1,]",
            "{\"a\"}",
            "1 2",
            "01",
            "nul",
            "'a'",
            "1e999999",
            "[1e999999]",
            "\"\\x\"",
            "{1: 2}",
            &deep,
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert_eq!(
            parse(r#"{"a": 1, "a": 2}"#).map(|v| v.to_term()).as_deref(),
            Ok(r#"{"a": 2}"#)
        );
        assert_eq!(
            parse("\"\\ud83d\\ude00\"").as_ref().map(Value::as_str),
            Ok(Some("\u{1f600}"))
        );
    }
}
