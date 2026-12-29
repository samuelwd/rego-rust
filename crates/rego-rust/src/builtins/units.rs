//! Amounts with a unit: `10Ki`, `1.5GB`.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/units>

use super::{Context, Failure, Out, failed, text};
use crate::error::{EvalCode, Fault};
use crate::number::{self, Number};
use crate::value::{Repr, Value};
use num_bigint::BigInt;
use num_traits::{Pow, Signed, Zero};

/// OPA's own limit on an exponent.
const MAX_EXPONENT_DIGITS: usize = 6;
/// Past this the evaluation ends before any large power is made.
const MAX_EXPONENT: i64 = 1000;
/// How many digits an amount may have.
const MAX_DIGITS: usize = 10_000;

/// Exactly `top / bottom`.
struct Amount {
    top: BigInt,
    bottom: BigInt,
}

/// The number and the unit after it. An `e` belongs to the number when an
/// exponent follows it, and otherwise is a unit.
fn cut(text: &str) -> (&str, &str) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'0'..=b'9' | b'.' | b'+' | b'-' => {}
            b'e' | b'E' => match bytes.get(at + 1) {
                Some(b'0'..=b'9') => {}
                Some(b'+' | b'-') => at += 1,
                _ => break,
            },
            _ => break,
        }
        at += 1;
    }
    text.split_at(at)
}

fn too_large<T>(message: &str) -> Result<T, Failure> {
    Err(Fault::new(EvalCode::Size, message).into())
}

fn amount(context: &mut Context, text: &str, scale: (u64, u32)) -> Result<Amount, Failure> {
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let bad = || Failure::Failed("could not parse amount to a number".into());
    let (digits, exponent) = match rest.find(['e', 'E']) {
        Some(at) => {
            let exponent = &rest[at + 1..];
            let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            if digits.len() > MAX_EXPONENT_DIGITS {
                return failed("exponent too large");
            }
            let exponent = exponent.parse::<i64>().map_err(|_| bad())?;
            (&rest[..at], exponent)
        }
        None => (rest, 0),
    };
    if exponent.abs() > MAX_EXPONENT {
        return too_large("the exponent of an amount is too large");
    }
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let all = format!("{whole}{fraction}");
    if all.is_empty() || !all.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    if all.len() > MAX_DIGITS {
        return too_large("an amount has too many digits");
    }
    // The amount is read, held against its power of ten and written again.
    context.tick(4 * number::writing(4 * all.len() as u64))?;
    let mut top: BigInt = all.parse().map_err(|_| bad())?;
    top *= sign;
    top *= BigInt::from(scale.0).pow(scale.1);
    let power = exponent - i64::try_from(fraction.len()).map_err(|_| bad())?;
    let ten = BigInt::from(10).pow(u32::try_from(power.abs()).map_err(|_| bad())?);
    Ok(if power < 0 {
        Amount { top, bottom: ten }
    } else {
        Amount {
            top: top * ten,
            bottom: BigInt::from(1),
        }
    })
}

/// The base and the power of a unit: `k` is 1000, `ki` 1024.
fn scale(unit: &str) -> Option<(u64, u32)> {
    let mut letters = unit.chars();
    let Some(first) = letters.next() else {
        return Some((1, 1));
    };
    let power = "kmgtpe".find(first.to_ascii_lowercase())?;
    let power = u32::try_from(power).ok()? + 1;
    match letters.as_str() {
        "" => Some((1000, power)),
        "i" => Some((1024, power)),
        _ => None,
    }
}

fn plain(args: &[Value]) -> Result<String, Failure> {
    let text = text(args, 0)?.replace('"', "");
    if text.contains(' ') {
        return failed("spaces not allowed in resource strings");
    }
    Ok(text)
}

pub fn parse(context: &mut Context, args: &[Value]) -> Out {
    let text = plain(args)?;
    let (number, unit) = cut(&text);
    if number.is_empty() {
        return failed("no amount provided");
    }
    // Only the first letter's case counts: `m` is a thousandth, `M` a million.
    let mut unit = unit.to_string();
    if let Some((at, _)) = unit.char_indices().nth(1) {
        unit = format!("{}{}", &unit[..at], unit[at..].to_lowercase());
    }
    let thousandth = unit == "m";
    let known = if thousandth {
        Some((1, 1))
    } else {
        scale(&unit)
    };
    let Some(known) = known else {
        return failed(format!("unit {unit} not recognized"));
    };
    let mut amount = amount(context, number, known)?;
    if thousandth {
        // OPA takes the thousandth that a `float64` holds, which is a little
        // more: `1000m` is `1.0000000000`, and no whole number.
        amount.top *= 4_611_686_018_427_388_u64;
        amount.bottom <<= 62_u32;
    }
    let (whole, rest) = (&amount.top / &amount.bottom, &amount.top % &amount.bottom);
    if rest.is_zero() {
        return Ok(Value(Repr::Number(Number::from_bigint(whole))));
    }
    // Ten places, the last rounded, as OPA prints it.
    let places = BigInt::from(10).pow(10u32);
    let twice = amount.top.abs() * places * 2 + &amount.bottom;
    let rounded: BigInt = twice / (&amount.bottom * 2);
    let digits = format!("{:0>11}", rounded.to_string());
    let (whole, fraction) = digits.split_at(digits.len() - 10);
    let sign = if amount.top.is_negative() { "-" } else { "" };
    super::computed(Number::parse(&format!("{sign}{whole}.{fraction}")))
}

pub fn parse_bytes(context: &mut Context, args: &[Value]) -> Out {
    let text = plain(args)?.to_lowercase();
    let (number, unit) = cut(&text);
    if number.is_empty() {
        return failed("no byte amount provided");
    }
    // A `b` alone is no unit; after another letter it may be left out.
    let known = match unit.strip_suffix('b') {
        Some("") => None,
        Some(short) => scale(short),
        None => scale(unit),
    };
    let Some(known) = known else {
        return failed(format!("byte unit {unit} not recognized"));
    };
    // Refuses what is no amount. The bytes themselves OPA counts in binary
    // floating point, and cuts: `1.0000001G` is 1000000099 of them.
    amount(context, number, known)?;
    let unit = BigInt::from(known.0).pow(known.1);
    let bytes = super::numbers::any(number)?.scaled(unit);
    Ok(Value(Repr::Number(Number::from_bigint(bytes))))
}
