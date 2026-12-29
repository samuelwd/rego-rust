//! What a scalar means, by the rules of the library OPA uses
//! (`go.yaml.in/yaml/v3`, `resolve`), which are neither YAML 1.1's nor 1.2's.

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
    /// Infinite or no number too: JSON has neither, but a key may be one.
    Float(f64),
    Text(String),
}

/// The scalar with the tag it is given, `int` for `!!int`. None is a plain one
/// without a tag.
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
        // OPA reads these.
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

/// The bytes as Go's JSON writes them: each that is no UTF-8 is U+FFFD.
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

/// Whether the library's reader lets the character stand in a text.
/// <https://yaml.org/spec/1.2.2/#51-character-set>
pub fn is_allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='~' | '\u{85}' | '\u{a0}'..='\u{fffd}' | '\u{10000}'..)
}

/// What a plain scalar without a tag is.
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
        // Here an underscore must stand between digits.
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
    // Rust would take a sign.
    let is_digit = digits.starts_with(|c: char| c.is_digit(base));
    is_digit.then(|| u64::from_str_radix(digits, base).ok())?
}

/// `strconv.ParseInt`, in a base.
fn signed(text: &str, base: u32) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let n = i128::from(unsigned(digits, base)?);
    i64::try_from(if text.starts_with('-') { -n } else { n }).ok()
}

/// `strconv.ParseInt` in the base that the text names, or `ParseUint`: 010 is
/// 8, as in YAML 1.1.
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

/// `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`, within a `float64`.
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

    /// The scalar as a key: JSON has only strings.
    pub fn key(self) -> Result<String, String> {
        Ok(match self {
            Scalar::Null => return Err("yaml: a key must not be null".into()),
            Scalar::Bool(on) => on.to_string(),
            Scalar::Text(text) => text,
            Scalar::Int(n) => n.to_string(),
            // OPA cuts it to 32 bits.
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

/// A `float64` as Go's JSON writes it: `2.50` becomes 2.5.
fn json(value: f64) -> String {
    let size = value.abs();
    if size != 0.0 && !(1e-6..1e21).contains(&size) {
        return format!("{value:e}").replace('e', if size < 1.0 { "e" } else { "e+" });
    }
    value.to_string()
}

/// A number as Go's `%g` writes it: `1e+06`.
pub fn shortest(value: impl Display + LowerExp) -> String {
    // `d.ddde12`: the shortest digits that read back as the same number.
    let shortest = format!("{value:e}");
    let (digits, exponent) = shortest.split_once('e').unwrap_or((&shortest, "0"));
    let power: i32 = exponent.parse().unwrap_or(0);
    if (-4..6).contains(&power) {
        return value.to_string();
    }
    let sign = if power < 0 { '-' } else { '+' };
    format!("{digits}e{sign}{:02}", power.abs())
}
