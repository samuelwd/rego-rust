//! Reads JSON and base64 that contain a private key. The memory of a `Value`
//! can't be cleared, so nothing read here is converted to one.

use super::{Context, Failure, MAX_TEXT, failed, too_large, unable};
use crate::error::{EvalCode, Fault};
use crate::eval::MAX_VALUE_DEPTH;
use crate::json;
use crate::value::{Repr, Value};
use base64::Engine as _;
use base64::engine::GeneralPurpose;
use serde_core::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::cell::Cell;
use std::fmt;
use zeroize::Zeroizing;

/// Bytes that are cleared when dropped.
pub type Secret = Zeroizing<Vec<u8>>;

/// The parts of a JSON document that a key needs. Strings are cleared when
/// dropped. Member names aren't secret, so they aren't cleared.
pub enum Json {
    Null,
    /// A number or a boolean, which no part of a key uses.
    Other,
    Text(Zeroizing<String>),
    List(Vec<Json>),
    /// All members in the order of the text, including repeated ones.
    Object(Vec<(String, Json)>),
}

/// The JSON document at the start of a text.
pub struct First {
    pub json: Json,
    /// Whether only whitespace follows the document.
    pub alone: bool,
    /// The number of lists and objects around the deepest value.
    pub depth: u16,
    /// Whether a number is outside the range of Go's `float64`.
    pub huge: bool,
}

#[derive(Default)]
struct Seen {
    depth: Cell<u16>,
    huge: Cell<bool>,
}

impl Seen {
    fn number(&self, number: f64) {
        self.huge.set(self.huge.get() || !number.is_finite());
    }
    fn first(&self, json: Json, alone: bool) -> First {
        First {
            json,
            alone,
            depth: self.depth.get(),
            huge: self.huge.get(),
        }
    }
}

fn too_deep<T>() -> Result<T, Failure> {
    Err(Fault::new(EvalCode::Depth, "a JSON text nests too deep").into())
}

/// Runs a function that reads a list or an object, and makes sure that the
/// stack is large enough.
fn deeper<T>(read: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, read)
}

impl First {
    /// Reads the JSON value at the start of the text, and notes whether
    /// anything but whitespace follows. If the text isn't JSON, the error
    /// message is `what`. The evaluation ends if the text nests too deep, or if
    /// it can't be read and contains an escape that may be half of a surrogate
    /// pair.
    pub fn parse(context: &mut Context, text: &str, what: &str) -> Result<First, Failure> {
        context.tick(text.len() as u64)?;
        let seen = Seen::default();
        let mut reader = serde_json::Deserializer::from_str(text);
        reader.disable_recursion_limit();
        let document = Reader {
            seen: &seen,
            depth: 0,
        };
        match document.deserialize(&mut reader) {
            Ok(json) => Ok(seen.first(json, reader.end().is_ok())),
            Err(_) if seen.depth.get() > MAX_VALUE_DEPTH => too_deep(),
            // Go reads U+FFFD in place of half of a surrogate pair. Correcting
            // the text would require another copy of the key.
            Err(_) if text.contains("\\ud") || text.contains("\\uD") => {
                unable("read half of a surrogate pair in a key or a header")
            }
            Err(_) => failed(what),
        }
    }

    /// Returns what `parse` would return for the JSON text of this value,
    /// without creating that text.
    pub fn of(context: &mut Context, value: &Value) -> Result<First, Failure> {
        let (mut left, seen) = (MAX_TEXT, Seen::default());
        let json = Json::part(context, value, 0, &mut left, &seen)?;
        Ok(seen.first(json, true))
    }
}

impl Json {
    fn part(
        context: &mut Context,
        value: &Value,
        depth: u16,
        left: &mut usize,
        seen: &Seen,
    ) -> Result<Json, Failure> {
        let mut room = |length: usize| {
            context.tick(1 + length as u64 / 16)?;
            // The memory for the part itself, its slot in a list, and the
            // overhead of the allocator.
            context.grow(64 + length as u64)?;
            match left.checked_sub(length + 1) {
                Some(rest) => *left = rest,
                None => return too_large("the key"),
            }
            Ok(())
        };
        room(value.as_str().map_or(0, str::len))?;
        seen.depth.set(depth.max(seen.depth.get()));
        if depth > MAX_VALUE_DEPTH {
            return too_deep();
        }
        let below = depth + 1;
        deeper(|| {
            if let Some(entries) = value.pairs() {
                let mut out = Vec::with_capacity(entries.len());
                for (key, item) in entries {
                    let key = json::key_text(key, context.buffer_within(*left as u64))?;
                    context.tick(1 + key.len() as u64 / 16)?;
                    match left.checked_sub(key.len() + 1) {
                        Some(rest) => *left = rest,
                        None => return too_large("the key"),
                    }
                    out.push((key, Json::part(context, item, below, left, seen)?));
                }
                return Ok(Json::Object(out));
            }
            if let Some(items) = value.items() {
                let items = items.iter();
                let items: Result<_, _> = items
                    .map(|item| Json::part(context, item, below, left, seen))
                    .collect();
                return Ok(Json::List(items?));
            }
            Ok(match value {
                Value(Repr::Null) => Json::Null,
                Value(Repr::String(text, _)) => Json::Text(Zeroizing::new(text.to_string())),
                Value(Repr::Number(number)) => {
                    seen.number(number.to_f64());
                    Json::Other
                }
                _ => Json::Other,
            })
        })
    }

    pub fn entries(&self) -> &[(String, Json)] {
        match self {
            Json::Object(entries) => entries,
            _ => &[],
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Reader<'s> {
    seen: &'s Seen,
    depth: u16,
}

impl Reader<'_> {
    fn below(self) -> Self {
        Reader {
            depth: self.depth + 1,
            ..self
        }
    }
}

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Json;
    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Json, D::Error> {
        let seen = &self.seen.depth;
        seen.set(self.depth.max(seen.get()));
        if self.depth > MAX_VALUE_DEPTH {
            return Err(Error::custom("too deep"));
        }
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Json, E> {
        Ok(Json::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Json, E> {
        Ok(Json::Other)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Json, E> {
        Ok(Json::Other)
    }
    fn visit_str<E>(self, text: &str) -> Result<Json, E> {
        Ok(Json::Text(Zeroizing::new(text.to_owned())))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
        deeper(|| {
            let mut out = Vec::new();
            while let Some(item) = items.next_element_seed(self.below())? {
                out.push(item);
            }
            Ok(Json::List(out))
        })
    }

    /// Reads an object or a number. `serde_json` passes a number that has a
    /// fraction or an exponent, or that doesn't fit 64 bits, as an object with
    /// a single member, which contains the number's text. An object in the
    /// document whose first member has the same name is also read this way.
    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Json, A::Error> {
        deeper(|| {
            let mut out = Vec::new();
            while let Some(key) = entries.next_key::<String>()? {
                if out.is_empty() && key == "$serde_json::private::Number" {
                    let text: String = entries.next_value()?;
                    self.seen.number(text.parse().unwrap_or(f64::INFINITY));
                    return Ok(Json::Other);
                }
                out.push((key, entries.next_value_seed(self.below())?));
            }
            Ok(Json::Object(out))
        })
    }
}

/// Returns the text without the bytes in `skip`, such as line ends, which Go
/// ignores in base64. The buffer has room for the padding too, so it never
/// moves. If it moved, the old memory wouldn't be cleared.
pub fn joined(text: &[u8], skip: &[u8]) -> Secret {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() + 2));
    for byte in text {
        if !skip.contains(byte) {
            out.push(*byte);
        }
    }
    out
}

/// Decodes base64 with `engine`. The buffer is allocated here, because the
/// library wouldn't clear its own buffer after an invalid byte.
pub fn decode(engine: &GeneralPurpose, digits: &[u8]) -> Option<Secret> {
    let mut out = Zeroizing::new(vec![0; base64::decoded_len_estimate(digits.len())]);
    let length = engine.decode_slice(digits, &mut out).ok()?;
    out.truncate(length);
    Some(out)
}
