//! Decides what a scalar means, by the rules of the library that OPA uses
//! (`resolve` in `go.yaml.in/yaml/v3`). They differ from both YAML 1.1 and YAML
//! 1.2.

use crate::error::{EvalCode, Fault};
use crate::json::Refused;
use crate::number::Number;
use crate::value::{Repr, Value};
use base64::Engine as _;
use std::fmt::{Display, LowerExp};

#[derive(Debug, PartialEq)]
pub enum Scalar {
    Null,
    Bool(bool),
    Int(i128),
    /// Can be infinite or NaN. JSON has no such numbers, but a key can be one.
    Float(f64),
    Text(String),
}

/// Reads a scalar with the given tag, such as `int` for `!!int`. `None` means a
/// plain scalar without a tag.
pub fn read(text: &str, tag: Option<&str>) -> Result<Scalar, Refused> {
    let wrong = |kind: &str| Err(format!("yaml: cannot read {text:?} as !!{kind}").into());
    match (tag, tag.map_or(Scalar::Null, |_| plain(text))) {
        (None, _) => Ok(plain(text)),
        (Some("null"), found @ Scalar::Null)
        | (Some("bool"), found @ Scalar::Bool(_))
        | (Some("int"), found @ Scalar::Int(_))
        | (Some("float"), found @ Scalar::Float(_)) => Ok(found),
        (Some("float"), Scalar::Int(n)) if i64::try_from(n).is_ok() => Ok(Scalar::Float(n as f64)),
        (Some(kind @ ("null" | "bool" | "int" | "float")), _) => wrong(kind),
        // OPA accepts timestamps, so this is reported as a limit of this
        // engine, not as invalid YAML.
        (Some("timestamp"), _) => {
            let why = "a !!timestamp in a YAML text, which this engine cannot read";
            Err(Refused::Limit(Fault::new(EvalCode::Internal, why)))
        }
        (Some("binary"), _) => match binary(text) {
            Some(text) => Ok(Scalar::Text(text)),
            None => wrong("binary"),
        },
        _ => Ok(Scalar::Text(text.into())),
    }
}

/// Decodes Base64. Each byte that isn't part of valid UTF-8 becomes U+FFFD, as
/// when Go writes JSON.
fn binary(text: &str) -> Option<String> {
    let text = text.replace(['\r', '\n'], "");
    let bytes = base64::engine::general_purpose::STANDARD.decode(text);
    let mut out = String::new();
    for chunk in bytes.ok()?.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().map(|_| '\u{fffd}'));
    }
    Some(out)
}

/// Whether OPA's YAML library accepts the character in a text.
/// <https://yaml.org/spec/1.2.2/#51-character-set>
pub fn is_allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='~' | '\u{85}' | '\u{a0}'..='\u{fffd}' | '\u{10000}'..)
}

/// Returns the meaning of a plain scalar without a tag.
pub fn plain(text: &str) -> Scalar {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Scalar::Null,
        "true" | "True" | "TRUE" => return Scalar::Bool(true),
        "false" | "False" | "FALSE" => return Scalar::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Scalar::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Scalar::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Scalar::Float(f64::NAN),
        _ => {}
    }
    let found = match text.as_bytes()[0] {
        // In a number that starts with a point, an underscore must be between
        // digits.
        b'.' if text
            .split('_')
            .skip(1)
            .all(|part| part.starts_with(|c: char| c.is_ascii_digit()))
            && text
                .rsplit('_')
                .skip(1)
                .all(|part| part.ends_with(|c: char| c.is_ascii_digit())) =>
        {
            float(&text.replace('_', ""))
        }
        b'0'..=b'9' | b'+' | b'-' => {
            let text = text.replace('_', "");
            let marked = || {
                let base = |mark, base| signed(text.strip_prefix(mark)?, base);
                base("0b", 2).or_else(|| base("0o", 8))
            };
            let int = int(&text).map(Scalar::Int);
            int.or_else(|| float(&text))
                .or_else(|| marked().map(|n| Scalar::Int(n.into())))
        }
        _ => None,
    };
    found.unwrap_or_else(|| Scalar::Text(text.into()))
}

fn unsigned(digits: &str, base: u32) -> Option<u64> {
    // `from_str_radix` would also accept a sign.
    let is_digit = digits.starts_with(|c: char| c.is_digit(base));
    is_digit.then(|| u64::from_str_radix(digits, base).ok())?
}

/// Parses an integer like Go's `strconv.ParseInt` with the given base.
fn signed(text: &str, base: u32) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let n = i128::from(unsigned(digits, base)?);
    i64::try_from(if text.starts_with('-') { -n } else { n }).ok()
}

/// Parses an integer like Go's `strconv.ParseInt` with the base that the prefix
/// names, or like `ParseUint` if there is no sign. A leading zero means octal,
/// as in YAML 1.1: `010` is 8.
fn int(text: &str) -> Option<i128> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (base, digits) = match digits.as_bytes() {
        [b'0', b'x' | b'X', _, ..] => (16, &digits[2..]),
        [b'0', b'o' | b'O', _, ..] => (8, &digits[2..]),
        [b'0', b'b' | b'B', _, ..] => (2, &digits[2..]),
        [b'0', _, ..] => (8, &digits[1..]),
        _ => (10, digits),
    };
    let n = i128::from(unsigned(digits, base)?);
    let n = if text.starts_with('-') { -n } else { n };
    let is_plain = !text.starts_with(['+', '-']);
    (is_plain || i64::try_from(n).is_ok()).then_some(n)
}

/// Parses `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`. Returns `None`
/// if the number is too large for a `float64`.
fn float(text: &str) -> Option<Scalar> {
    let all_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let rest = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (digits, power) = match rest.split_once(['e', 'E']) {
        Some((digits, power)) => (digits, power.strip_prefix(['+', '-']).unwrap_or(power)),
        None => (rest, "0"),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let is_number = (!whole.is_empty() || !fraction.is_empty())
        && all_digits(whole)
        && all_digits(fraction)
        && !power.is_empty()
        && all_digits(power);
    let value: f64 = is_number.then(|| text.parse().ok())??;
    value.is_finite().then_some(Scalar::Float(value))
}

impl Scalar {
    pub fn value(self) -> Result<Value, String> {
        Ok(match self {
            Scalar::Null => Value(Repr::Null),
            Scalar::Bool(on) => on.into(),
            Scalar::Text(text) => text.into(),
            Scalar::Int(n) => number(&n.to_string())?,
            Scalar::Float(n) if n.is_finite() => number(&json(n))?,
            Scalar::Float(_) => return Err("yaml: JSON has no such number".into()),
        })
    }

    /// Returns the scalar as an object key. JSON only has string keys.
    pub fn key(self) -> Result<String, String> {
        Ok(match self {
            Scalar::Null => return Err("yaml: a key must not be null".into()),
            Scalar::Bool(on) => on.to_string(),
            Scalar::Text(text) => text,
            Scalar::Int(n) => n.to_string(),
            // OPA rounds such a key to a `float32`.
            Scalar::Float(n) => match n as f32 {
                n if n.is_nan() => ".nan".into(),
                f32::INFINITY => ".inf".into(),
                f32::NEG_INFINITY => "-.inf".into(),
                n => shortest(n),
            },
        })
    }
}

fn number(text: &str) -> Result<Value, String> {
    let number = Number::parse(text).ok_or("yaml: a number is out of range")?;
    Ok(Value(Repr::Number(number)))
}

/// Formats a `float64` as Go's JSON does: `2.50` becomes `2.5`.
fn json(value: f64) -> String {
    let size = value.abs();
    if size != 0.0 && !(1e-6..1e21).contains(&size) {
        return format!("{value:e}").replace('e', if size < 1.0 { "e" } else { "e+" });
    }
    value.to_string()
}

/// Formats a number as Go's `%g` does, such as `1e+06`.
pub fn shortest(value: impl Display + LowerExp) -> String {
    // `{:e}` gives `d.ddde12`, with the fewest digits that parse back to the
    // same number.
    let shortest = format!("{value:e}");
    let (digits, exponent) = shortest.split_once('e').unwrap_or((&shortest, "0"));
    let power: i32 = exponent.parse().unwrap_or(0);
    if (-4..6).contains(&power) {
        return value.to_string();
    }
    let sign = if power < 0 { '-' } else { '+' };
    format!("{digits}e{sign}{:02}", power.abs())
}
