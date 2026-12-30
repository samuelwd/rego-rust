//! Arithmetic, bit operations, ranges, and conversions.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/numbers>

use super::{Context, Failure, Out, computed, failed, number, raw, set, whole, wrong};
use crate::error::{EvalCode, Fault};
use crate::number::{self, NoNumber, Number};
use crate::value::{Repr, Value};
use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive};
use std::hash::{BuildHasher, RandomState};

/// Returns the two arguments as numbers, and counts the steps for arithmetic on
/// them.
fn pair<'a>(context: &mut Context, args: &'a [Value]) -> Result<(&'a Number, &'a Number), Failure> {
    let (a, b) = (number(args, 0)?, number(args, 1)?);
    context.tick(number::work([a, b]))?;
    Ok((a, b))
}

/// Returns the only argument as a number, and counts the steps for arithmetic
/// on it.
fn single<'a>(context: &mut Context, args: &'a [Value]) -> Result<&'a Number, Failure> {
    let n = number(args, 0)?;
    context.tick(number::work([n]))?;
    Ok(n)
}

pub fn plus(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = pair(context, args)?;
    Ok(Value(Repr::Number(a.add(b))))
}

/// Subtracts numbers, or returns the difference of two sets.
pub fn minus(context: &mut Context, args: &[Value]) -> Out {
    match (&args[0], &args[1]) {
        (Value(Repr::Number(_)), Value(Repr::Number(_))) => {
            let (a, b) = pair(context, args)?;
            Ok(Value(Repr::Number(a.sub(b))))
        }
        (Value(Repr::Set(_)), Value(Repr::Set(_))) => {
            let (a, b) = (set(args, 0)?, set(args, 1)?);
            context.tick(super::collections::finding(a, b.len()))?;
            let mut kept = Vec::new();
            for item in a {
                if context.find(&args[1], item)?.is_none() {
                    kept.push(item.clone());
                }
            }
            Ok(Value::set(kept))
        }
        (Value(Repr::Number(_)), other) => Err(wrong(1, "number", other)),
        (Value(Repr::Set(_)), other) => Err(wrong(1, "set", other)),
        (other, _) => Err(wrong(0, "one of {number, set}", other)),
    }
}

pub fn mul(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = pair(context, args)?;
    Ok(Value(Repr::Number(a.mul(b))))
}

pub fn div(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = pair(context, args)?;
    if b.is_zero() {
        return failed("divide by zero");
    }
    computed(a.div(b))
}

pub fn rem(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = pair(context, args)?;
    if !a.is_integer() || !b.is_integer() {
        return failed("modulo on floating-point number");
    }
    if b.is_zero() {
        return failed("modulo by zero");
    }
    computed(a.rem(b))
}

pub fn abs(context: &mut Context, args: &[Value]) -> Out {
    Ok(Value(Repr::Number(single(context, args)?.abs())))
}

pub fn round(context: &mut Context, args: &[Value]) -> Out {
    Ok(Value(Repr::Number(single(context, args)?.round())))
}

/// Rounds up as OPA does: removes the fraction, and adds one if there was a
/// fraction and the rest isn't negative. `ceil(-0.4)` is therefore 1.
pub fn ceil(context: &mut Context, args: &[Value]) -> Out {
    let n = single(context, args)?;
    let (cut, has_fraction) = n.cut();
    let up = has_fraction && !cut.is_negative();
    Ok(Value(Repr::Number(Number::from_bigint(if up {
        cut + 1
    } else {
        cut
    }))))
}

pub fn floor(context: &mut Context, args: &[Value]) -> Out {
    let n = single(context, args)?;
    let (cut, has_fraction) = n.cut();
    // As in OPA, one is subtracted only if the number without its fraction is
    // negative, so `floor(-0.5)` is 0.
    let down = has_fraction && cut.is_negative();
    Ok(Value(Repr::Number(Number::from_bigint(if down {
        cut - 1
    } else {
        cut
    }))))
}

/// Returns the integer arguments of a function on bits or ranges, and counts
/// the steps for arithmetic on each. The error names the first argument that
/// isn't an integer.
fn bits<const N: usize>(context: &mut Context, args: &[Value]) -> Result<[BigInt; N], Failure> {
    let mut out = [const { BigInt::ZERO }; N];
    for (at, out) in out.iter_mut().enumerate() {
        let n = number(args, at)?;
        context.tick(number::work([n]))?;
        *out = n.to_bigint().ok_or_else(|| {
            let message = format!(
                "operand {} must be integer number but got floating-point number",
                at + 1
            );
            Failure::Type(message)
        })?;
    }
    Ok(out)
}

/// Returns an integer as a value, and counts the steps for writing it.
fn big(context: &mut Context, value: BigInt) -> Out {
    context.tick(number::writing(value.bits()))?;
    Ok(Value(Repr::Number(Number::from_bigint(value))))
}

pub fn bits_and(context: &mut Context, args: &[Value]) -> Out {
    let [a, b] = bits(context, args)?;
    big(context, a & b)
}

pub fn bits_or(context: &mut Context, args: &[Value]) -> Out {
    let [a, b] = bits(context, args)?;
    big(context, a | b)
}

pub fn bits_xor(context: &mut Context, args: &[Value]) -> Out {
    let [a, b] = bits(context, args)?;
    big(context, a ^ b)
}

pub fn bits_negate(context: &mut Context, args: &[Value]) -> Out {
    let [a] = bits(context, args)?;
    big(context, !a)
}

/// Returns the number of bits to shift by. Like Go, uses only the lowest 64
/// bits of the argument.
fn shift(by: &BigInt) -> Result<u64, Failure> {
    if by.is_negative() {
        let message = "operand 2 must be an unsigned integer number but got a negative integer";
        return Err(Failure::Type(message.into()));
    }
    Ok(by.iter_u64_digits().next().unwrap_or(0))
}

pub fn bits_lsh(context: &mut Context, args: &[Value]) -> Out {
    let [number, by] = bits(context, args)?;
    let by = shift(&by)?;
    if number.bits() == 0 {
        return Ok(Value::int(0));
    }
    // Checked before the shift, because the result has `by` more bits.
    context.room(usize::try_from(by / 8).unwrap_or(usize::MAX))?;
    context.tick(number::writing(by))?;
    big(context, number << by)
}

pub fn bits_rsh(context: &mut Context, args: &[Value]) -> Out {
    let [number, by] = bits(context, args)?;
    let by = shift(&by)?;
    big(context, number >> by)
}

fn numbers(context: &mut Context, [from, to, step]: [BigInt; 3]) -> Out {
    let steps = ((&to - &from).abs() / &step).to_usize();
    // The first number, and one for each step.
    let count = steps.unwrap_or(usize::MAX).saturating_add(1);
    let bits = from.bits().max(to.bits());
    // An integer outside the range of an `i64` stores its text separately.
    let each = if bits > 63 { 24 + bits / 3 } else { 24 };
    context.room(count.saturating_mul(usize::try_from(each).unwrap_or(usize::MAX)))?;
    let each = number::writing(bits).saturating_add(1);
    context.tick((count as u64).saturating_mul(each))?;
    let step = if to < from { -step } else { step };
    let mut out = Vec::with_capacity(count);
    let mut at = from;
    for _ in 0..count {
        out.push(Value(Repr::Number(Number::from_bigint(at.clone()))));
        at += &step;
    }
    Ok(Value::array(out))
}

pub fn range(context: &mut Context, args: &[Value]) -> Out {
    let [from, to] = bits(context, args)?;
    numbers(context, [from, to, BigInt::one()])
}

pub fn range_step(context: &mut Context, args: &[Value]) -> Out {
    let all: [BigInt; 3] = bits(context, args)?;
    if !all[2].is_positive() {
        return failed("step must be a positive integer");
    }
    numbers(context, all)
}

/// Returns a pseudo-random integer from 0 up to but excluding `|n|`, or 0 if
/// `n` is 0. During one evaluation, the same arguments give the same number.
/// The number is for spreading load, and isn't suitable as a secret.
pub fn rand_intn(context: &mut Context, args: &[Value]) -> Out {
    raw::bytes(args, 0)?;
    let n = whole(args, 1)?.unsigned_abs();
    if n == 0 {
        return Ok(Value::int(0));
    }
    let key = Value::array(args.to_vec());
    if let Some(value) = context.drawn.get(&key) {
        return Ok(value.clone());
    }
    let drawn = RandomState::new().hash_one(&key) % n;
    let value = Value::int(i64::try_from(drawn).unwrap_or(0));
    context.grow(super::KEPT + key.size())?;
    context.drawn.insert(key, value.clone());
    Ok(value)
}

pub fn format_int(context: &mut Context, args: &[Value]) -> Out {
    let n = number(args, 0)?;
    let base = match &*number(args, 1)?.to_string() {
        "10" if n.is_plain() && !n.is_zero() => return Ok(n.to_string().into()),
        "2" => 2,
        "8" => 8,
        "10" => 10,
        "16" => 16,
        _ => {
            return Err(Failure::Type(
                "operand 2 must be one of {2, 8, 10, 16}".into(),
            ));
        }
    };
    context.tick(number::work([n]))?;
    let whole = if n.is_plain() { n.trunc() } else { n.cut().0 };
    Ok(match base {
        2 => format!("{whole:b}"),
        8 => format!("{whole:o}"),
        16 => format!("{whole:x}"),
        _ => whole.to_string(),
    }
    .into())
}

/// <https://www.openpolicyagent.org/docs/policy-reference/builtins/conversions>
pub fn to_number(context: &mut Context, args: &[Value]) -> Out {
    Ok(match &args[0] {
        Value(Repr::Null) => Value::int(0),
        Value(Repr::Bool(on)) => Value::int(i64::from(*on)),
        Value(Repr::Number(_)) => args[0].clone(),
        Value(Repr::String(text, _)) => Value(Repr::Number(read(context, text)?)),
        other => {
            let wanted = "one of {null, boolean, number, string}";
            return Err(wrong(0, wanted, other));
        }
    })
}

/// Reads a number as Go's `strconv.ParseFloat` does, including `+1`, leading
/// zeros, `.5`, `1.`, and `0x1p4`.
fn read(context: &mut Context, text: &str) -> Result<Number, Failure> {
    let bare = text.strip_prefix(['+', '-']).unwrap_or(text);
    let number = match bare.strip_prefix("0x").or(bare.strip_prefix("0X")) {
        Some(rest) => hexadecimal(context, rest, text.starts_with('-'))?,
        None => any(text)?,
    };
    if number.to_f64().is_infinite() {
        return Err(Failure::Failed("value out of range".into()));
    }
    Ok(number)
}

/// Reads hexadecimal digits with an optional point and a required binary
/// exponent.
fn hexadecimal(context: &mut Context, text: &str, negative: bool) -> Result<Number, Failure> {
    // Limit the sum of the significant hexadecimal digit count and the
    // fractional digit count after trimming zeros. Longer inputs can still
    // represent numbers that OPA accepts, so exceeding the limit stops
    // the evaluation.
    const MOST: usize = 16_384;
    context.tick(1 + text.len() as u64 / 16)?;
    let bad = || Failure::Failed("invalid syntax".into());
    let too_large = || Failure::Failed("value out of range".into());
    let unknown = || Failure::from(Fault::new(EvalCode::Size, NoNumber::UNKNOWN));
    let (digits, power) = text.split_once(['p', 'P']).ok_or_else(bad)?;
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    // A `_` may stand only between two digits or after the `0x`.
    let known = |part: &str, first: bool| {
        (first || !part.starts_with('_')) && !part.ends_with('_') && !part.contains("__")
    };
    let hex = |part: &str| part.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_');
    let count = power.strip_prefix(['+', '-']).unwrap_or(power);
    if !known(whole, true)
        || !known(fraction, false)
        || !known(count, false)
        || !hex(whole)
        || !hex(fraction)
        || whole.len() + fraction.len() == 0
        || count.is_empty()
        || !count.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return Err(bad());
    }
    let fraction = fraction.replace('_', "");
    let fraction = fraction.trim_end_matches('0');
    let digits = whole.replace('_', "") + fraction;
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(Number::from(0_i64));
    }
    if digits.len() + fraction.len() > MOST {
        return Err(unknown());
    }
    let places = i32::try_from(fraction.len() * 4).unwrap_or(i32::MAX);
    let power = power.replace('_', "").parse::<i32>().ok();
    let power = match power.map(|power| power.saturating_sub(places)) {
        Some(power) => power,
        None if text.contains("p-") || text.contains("P-") => return Err(unknown()),
        None => return Err(too_large()),
    };
    // Checks the range before building the number. For `n = power + bits`, the
    // number is at least half of 2^n.
    let first = digits.chars().next().and_then(|c| c.to_digit(16));
    let first = first.map_or(0, |digit| 32 - digit.leading_zeros());
    let bits = i32::try_from(digits.len() * 4 - 4).unwrap_or(i32::MAX) + first.cast_signed();
    if power.saturating_add(bits) > 1024 {
        return Err(too_large());
    }
    if power < -16_384 {
        return Err(unknown());
    }
    // A negative power of two is computed as a power of five, which has fewer
    // than three bits for each place, and is then written in decimal.
    let made = u64::from(bits.unsigned_abs()) + 3 * u64::from(power.unsigned_abs());
    context.tick(number::writing(made))?;
    let value = BigInt::parse_bytes(digits.as_bytes(), 16).ok_or_else(bad)?;
    let value = if negative { -value } else { value };
    Number::binary(value, power).map_err(|_| unknown())
}

/// Reads a decimal number, even one outside the range of a `float64`.
pub fn any(text: &str) -> Result<Number, Failure> {
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text.strip_prefix('+').unwrap_or(text)),
    };
    if matches!(
        rest.to_ascii_lowercase().as_str(),
        "nan" | "inf" | "infinity"
    ) {
        return Err(Failure::Type(
            "operand 1 must be valid number string but got string".into(),
        ));
    }
    let bad = || Failure::Failed("invalid syntax".into());
    let (digits, exponent) = match rest.find(['e', 'E']) {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.starts_with('_') || whole.ends_with('_') || whole.contains("__") {
        return Err(bad());
    }
    let whole = whole.replace('_', "");
    if whole.is_empty() && fraction.is_empty() {
        return Err(bad());
    }
    let short = whole.trim_start_matches('0');
    let short = if short.is_empty() { "0" } else { short };
    let mut out = format!("{sign}{short}");
    if !fraction.is_empty() {
        out.push('.');
        out.push_str(fraction);
    }
    out.push_str(exponent);
    // Checks only the whole part. `Number::read` finds invalid characters in
    // the rest.
    if whole.bytes().any(|b| !b.is_ascii_digit()) {
        return Err(bad());
    }
    Number::read(&out).map_err(|why| match why {
        NoNumber::Syntax => bad(),
        NoNumber::Range => Failure::Failed("value out of range".into()),
        NoNumber::Unknown => Fault::new(EvalCode::Size, NoNumber::UNKNOWN).into(),
    })
}
