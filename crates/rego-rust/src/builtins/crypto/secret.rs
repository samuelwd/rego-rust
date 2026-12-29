//! JSON that holds a private key, and base64 of one. A `Value` cannot be
//! cleared, so what is read here never becomes one.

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

/// Bytes that are cleared when they go.
pub type Secret = Zeroizing<Vec<u8>>;

/// As much of a JSON document as a key needs. Its texts are cleared when they
/// go, and the names in it are no secret.
pub enum Json {
    Null,
    /// A number or a truth value, which no part of a key is.
    Other,
    Text(Zeroizing<String>),
    List(Vec<Json>),
    /// Every entry as written, those of one name too.
    Object(Vec<(String, Json)>),
}

/// What a text begins with.
pub struct First {
    pub json: Json,
    /// Whether nothing but space follows.
    pub alone: bool,
    /// How many lists and objects the deepest value lies in.
    pub depth: u16,
    /// Whether a number is past what Go reads as a `float64`.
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

/// Runs what reads a list or an object, with stack enough for it.
fn deeper<T>(read: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, read)
}

impl First {
    /// Reads the document that the text begins with. `what` says of a text that
    /// is none what it should have been.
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
            // Go reads U+FFFD for it. To mend the text takes a copy of the key.
            Err(_) if text.contains("\\ud") || text.contains("\\uD") => {
                unable("read half of a surrogate pair in a key or a header")
            }
            Err(_) => failed(what),
        }
    }

    /// What is read of the JSON that a value is written as, without writing it.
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
            // The part, its place in a list, and the allocator's share.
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

    /// An object, or a number past 64 bits or with a fraction: `serde_json`
    /// hands that on as an object of one entry, with its text. A document that
    /// writes such an object itself is no key.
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

/// Text without its line ends, which Go passes over in base64, in a buffer
/// that never moves: the one it moved from would not be cleared. It has room
/// for the padding too.
pub fn joined(text: &[u8], skip: &[u8]) -> Secret {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() + 2));
    for byte in text {
        if !skip.contains(byte) {
            out.push(*byte);
        }
    }
    out
}

/// What `engine` reads of base64. The library's own buffer is not cleared when
/// it meets a byte that is no base64.
pub fn decode(engine: &GeneralPurpose, digits: &[u8]) -> Option<Secret> {
    let mut out = Zeroizing::new(vec![0; base64::decoded_len_estimate(digits.len())]);
    let length = engine.decode_slice(digits, &mut out).ok()?;
    out.truncate(length);
    Some(out)
}
