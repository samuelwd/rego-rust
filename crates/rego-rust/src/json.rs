//! Parses and serializes JSON.
//!
//! Numbers keep the text that they were written with. Strings are escaped like
//! Go's `encoding/json`, which also escapes `<`, `>`, and `&`.

// `serde_json` does the parsing. This module turns what it reads into values.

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

/// The key that `serde_json` uses to pass on the text of a number.
const NUMBER: &str = "$serde_json::private::Number";

/// The reason why a text can't be parsed.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The text isn't valid JSON.
    Invalid(String),
    /// The text has a number outside OPA's range. The text after the number wasn't
    /// checked.
    Range(String),
    /// The text exceeds a limit of this engine.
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

/// Which numbers a document can contain.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Numbers {
    /// Only numbers in OPA's range, as in `json.unmarshal`.
    Held,
    /// Preserves number text without checking OPA's range. The engine's exponent
    /// limits still apply. Used only for documents that OPA doesn't turn into Rego
    /// values.
    Any,
    /// All numbers, for documents whose numbers aren't used. An integer that fits in an
    /// `i64` keeps its value, and any other number becomes `null`.
    Skipped,
}

/// Parses a JSON document.
///
/// # Errors
///
/// Returns a [`ParseError`] if the text isn't valid JSON, has a number outside
/// OPA's range, or is nested deeper than 1,000 levels.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    // The size has no limit here, so the reader doesn't count it: counting takes a good
    // part of the time for a small text. If the text is refused, `read` parses it again
    // to get the reason.
    let source = Source::<false>::of(text, u64::MAX);
    let mut reader = source.reader();
    let value = source.document().deserialize(&mut reader);
    match value.and_then(|value| reader.end().map(|()| value)) {
        Ok(value) => Ok(value),
        Err(_) => Ok(read(text, u64::MAX, Numbers::Held).map(|(value, _)| value)?),
    }
}

/// Parses a text that is one JSON document. Returns the value and its estimated size in
/// bytes. Fails if the size would exceed `most`.
pub(crate) fn read(text: &str, most: u64, numbers: Numbers) -> Result<(Value, u64), Refused> {
    let read = first(text, most, numbers)?;
    if !read.alone {
        return Err(Refused::Invalid("trailing characters".into()));
    }
    Ok((read.value, read.taken))
}

/// Parses the JSON document at the start of the text, like [`read`], and ignores the
/// rest of the text.
#[cfg(feature = "network")]
pub(crate) fn read_first(text: &str, most: u64) -> Result<(Value, u64), Refused> {
    first(text, most, Numbers::Held).map(|read| (read.value, read.taken))
}

/// The JSON document at the start of a text.
struct First {
    value: Value,
    /// Whether only white space follows the document.
    alone: bool,
    /// The estimated size of the value, in bytes.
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

/// Replaces each escape of an unpaired surrogate with `\ufffd`. `serde_json` refuses
/// such an escape, and Go reads it as U+FFFD.
fn paired(text: &str) -> Cow<'_, str> {
    // Fast path: most texts have no escapes, and `contains` checks many bytes at once.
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

/// The text that is being parsed, with the state of the parsing. The size of the values
/// is counted and limited only if `COUNTED` is true.
struct Source<'t, const COUNTED: bool> {
    text: &'t str,
    /// The byte position from which [`Source::exponent`] continues its search.
    at: Cell<usize>,
    /// The number of bytes that the values can still take.
    left: Cell<u64>,
    numbers: Numbers,
    /// The reason why the parsing ended, unless it was a syntax error.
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
        // `Document` limits the nesting depth, and grows the stack for deep texts.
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

    /// Converts the text of a number to a value. `serde_json` has already checked its
    /// syntax.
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

    /// Returns the next number with an exponent as it is written in the text, because
    /// `serde_json` changes the text of such a number, for example from `1E2` to `1e+2`.
    /// The caller must ask for these numbers in the order of the text.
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

/// Builds a [`Value`] directly from the parser's events, at one nesting depth.
#[derive(Clone, Copy)]
struct Document<'t, const COUNTED: bool> {
    source: &'t Source<'t, COUNTED>,
    depth: u16,
}

impl<const COUNTED: bool> Document<'_, COUNTED> {
    /// Returns the `Document` for the members of an array or object, one level deeper,
    /// and counts the size of the array or object itself.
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

/// The stack is checked once in this many nesting levels. A check at each level would
/// measurably slow down small texts. The first check is at depth 7.
const LEVELS: u16 = 8;

/// Runs `read`, which reads up to [`LEVELS`] levels, and first allocates more stack if
/// little is left.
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

    /// Reads an object or a number passed as text. With `arbitrary_precision`,
    /// `serde_json` uses a one-key object for `-0`, numbers with a fraction or an
    /// exponent, and integers outside the `i64` and `u64` ranges.
    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        // The first key shows whether this is an object or a number, so an object's own
        // size and depth are counted only after its first key.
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

/// Reads an object's key. Returns `None` for the key that `serde_json` uses for a
/// number.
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
        // A document can contain the same key. That key is a slice of the document's
        // text, and the key that `serde_json` makes isn't.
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

/// The layout of the text that [`write()`] produces.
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
    // The only possible error is an exceeded size limit, and the buffer has none.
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

/// Appends the value's JSON text to `out`.
pub(crate) fn write_to(value: &Value, out: &mut Buffer) -> Result<(), Fault> {
    write_value(value, &Layout::default(), 0, out)
}

/// Returns the value's JSON text in the given layout. Fails if the text is larger than
/// the buffer's limit.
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
        // With an empty indent, the loop would take time without growing the buffer, so
        // the size limit wouldn't end it.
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

/// Returns an object's members with their keys as text, in the order in which Go writes
/// them. A key that isn't a string is converted to its JSON text, and Go sorts by that
/// text. If two keys have the same text, only the later one in Rego's order is kept. The
/// converted keys together can take as many bytes as are left in the buffer.
///
/// A string that isn't UTF-8 keeps its original bytes for sorting and comparison,
/// even after conversion to display text. Two distinct byte strings can therefore
/// have the same display text, and Go writes both.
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
                    // Writing a key inside a key takes more of the stack than
                    // writing a value inside a value.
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

/// Returns an object key as the text that JSON needs. Fails if the text is larger than
/// the buffer's limit.
pub(crate) fn key_text(key: &Value, mut out: Buffer) -> Result<String, Fault> {
    match key {
        Value(Repr::String(s, _)) => out.push_str(s)?,
        Value(Repr::Bytes(bytes)) => out.push_str(&runes::shown(bytes))?,
        other => with_room(|| write_to(other, &mut out))?,
    }
    Ok(out.done())
}

/// Writes a string as Go does in JSON: it also escapes `<`, `>`, `&`, U+2028, and
/// U+2029.
fn quote(text: &str, out: &mut Buffer) -> Written {
    out.push('"')?;
    // Text without characters to escape is copied in one piece.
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
        // An object that has the key that `serde_json` uses for numbers must stay an
        // object.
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
