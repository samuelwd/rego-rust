//! JSON numbers as exact decimals, for the comparisons that gojsonschema makes
//! with Go's `big.Rat`.

use crate::builtins::{Context, Failure};
use crate::error::{EvalCode, Fault};
use crate::number::{self, NoNumber, Number};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{Signed, Zero};
use std::cmp::Ordering;

/// The number `digits` × 10^`power`. The digits don't end in a zero.
#[derive(Clone, Debug)]
pub struct Decimal {
    digits: BigInt,
    power: i64,
    /// The number of digits before the decimal point. Zero or negative if the
    /// absolute value is less than 1.
    places: i64,
}

/// The maximum absolute power of ten for a nonzero number after accounting
/// for fractional digits, as in `SetString` in Go's `math/big/ratconv.go`.
const FAR: u64 = 1_000_000;

/// Splits a number's text into its digits and a power of ten: `1.50e3` is 150
/// and 1.
fn parts(text: &str) -> Option<(String, i64)> {
    let (digits, power) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let power = power.strip_prefix('+').unwrap_or(power).parse::<i64>();
    let power = power.ok()?.checked_sub(i64::try_from(part.len()).ok()?)?;
    Some((format!("{whole}{part}"), power))
}

/// Returns whether a schema treats the number as an integer. A number that
/// `big.Rat` can't parse isn't an integer.
pub fn is_integer(number: &Number) -> bool {
    if !number.is_integer() {
        return false;
    }
    let text = number.to_string();
    let is_far = |text| parts(text).is_none_or(|(_, power)| power.unsigned_abs() > FAR);
    // A zero can have any exponent.
    let may_be_far = text.contains(['e', 'E']) || text.len() as u64 > FAR;
    !may_be_far || number.to_i64() == Some(0) || !is_far(&text)
}

impl Decimal {
    /// Counts the steps for a number, and then reads it. Returns `None` if
    /// `big.Rat` refuses the number because of its exponent.
    pub fn read(context: &mut Context, number: &Number) -> Result<Option<Decimal>, Failure> {
        context.tick(number::writing(4 * number.weight() as u64))?;
        Ok(Decimal::new(number))
    }

    /// Like [`Decimal::read`], for a number in the document. A number that can't be
    /// compared ends the evaluation, because no check may be skipped for it.
    pub fn of_document(context: &mut Context, number: &Number) -> Result<Decimal, Failure> {
        Decimal::read(context, number)?.ok_or_else(too_large)
    }

    fn new(number: &Number) -> Option<Decimal> {
        let (all, power) = parts(&number.to_string())?;
        let kept = all.trim_end_matches('0');
        let cut = i64::try_from(all.len() - kept.len()).ok()?;
        let digits: BigInt = kept.parse().unwrap_or_default();
        // A zero can have any exponent.
        if digits.is_zero() {
            return Some(Decimal {
                digits,
                power: 0,
                places: 0,
            });
        }
        if power.unsigned_abs() > FAR {
            return None;
        }
        let power = power.checked_add(cut)?;
        let count = kept.trim_start_matches(['-', '0']).len();
        Some(Decimal {
            digits,
            power,
            places: power.checked_add(i64::try_from(count).ok()?)?,
        })
    }

    pub fn is_positive(&self) -> bool {
        self.digits.is_positive()
    }

    fn sign(&self) -> i8 {
        i8::from(self.digits.is_positive()) - i8::from(self.digits.is_negative())
    }

    /// Returns the digits of both numbers, scaled to the lower of the two
    /// powers.
    fn aligned(&self, other: &Decimal) -> (BigInt, BigInt) {
        let low = self.power.min(other.power);
        let raised = |n: &Decimal| {
            let by = u32::try_from(n.power - low).unwrap_or(u32::MAX);
            &n.digits * BigInt::from(10).pow(by)
        };
        (raised(self), raised(other))
    }

    /// Returns the steps for dividing the two numbers, or for comparing them if
    /// they have equally many digits before the decimal point. The steps
    /// include writing one of the numbers.
    pub fn work(&self, other: &Decimal) -> u64 {
        let bits = self.digits.bits().saturating_add(other.digits.bits());
        let apart = self.power.abs_diff(other.power).saturating_mul(4);
        let bits = bits.saturating_add(apart);
        1 + number::writing(bits)
    }

    /// Counts the steps and compares the two numbers.
    pub fn compare(&self, context: &mut Context, other: &Decimal) -> Result<Ordering, Fault> {
        let sign = self.sign();
        let size = match self.places.cmp(&other.places) {
            _ if sign != other.sign() => return Ok(sign.cmp(&other.sign())),
            _ if sign == 0 => return Ok(Ordering::Equal),
            Ordering::Equal => {
                context.tick(self.work(other))?;
                let (one, two) = self.aligned(other);
                return Ok(one.cmp(&two));
            }
            places => places,
        };
        context.tick(1)?;
        Ok(if sign < 0 { size.reverse() } else { size })
    }

    pub fn is_multiple_of(&self, other: &Decimal) -> bool {
        let (one, two) = self.aligned(other);
        !two.is_zero() && one.is_multiple_of(&two)
    }

    /// Formats the number like Go's `%v` for a `big.Float`: with an exponent if
    /// that is below -4, or 6 or more.
    pub fn text(&self) -> String {
        let all = self.digits.abs().to_string();
        let sign = if self.digits.is_negative() { "-" } else { "" };
        let count = i64::try_from(all.len()).unwrap_or(i64::MAX);
        let first = self.power + count - 1;
        if self.digits.is_zero() {
            return "0".into();
        }
        if !(-4..6).contains(&first) {
            let dot = if all.len() > 1 { "." } else { "" };
            let mark = if first < 0 { '-' } else { '+' };
            return format!(
                "{sign}{}{dot}{}e{mark}{:02}",
                &all[..1],
                &all[1..],
                first.abs()
            );
        }
        let zeros = |n: i64| "0".repeat(usize::try_from(n).unwrap_or(0));
        if self.power >= 0 {
            format!("{sign}{all}{}", zeros(self.power))
        } else if first < 0 {
            format!("{sign}0.{}{all}", zeros(-first - 1))
        } else {
            let at = usize::try_from(first + 1).unwrap_or(0);
            format!("{sign}{}.{}", &all[..at], &all[at..])
        }
    }
}

fn too_large() -> Failure {
    Fault::new(EvalCode::Size, NoNumber::UNKNOWN).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Options;
    use std::sync::Arc;

    fn decimal(text: &str) -> Decimal {
        Number::parse(text).and_then(|n| Decimal::new(&n)).unwrap()
    }

    fn compared(one: &str, two: &str) -> Ordering {
        let mut context = Context::new(&Options::default(), Arc::default());
        let order = decimal(one).compare(&mut context, &decimal(two));
        order.expect("it takes few steps")
    }

    #[test]
    fn numbers_are_written_as_go_writes_them() {
        for (from, want) in [
            ("1000000", "1e+06"),
            ("100000", "100000"),
            ("1234567", "1.234567e+06"),
            ("0.5", "0.5"),
            ("0.00001", "1e-05"),
            ("0.0001", "0.0001"),
            ("-12.50", "-12.5"),
            ("0", "0"),
            ("1.0", "1"),
        ] {
            assert_eq!(decimal(from).text(), want);
        }
        assert!(decimal("0.3").is_multiple_of(&decimal("0.1")));
        assert!(!decimal("7").is_multiple_of(&decimal("2.5")));
        for zero in ["0e9223372036854775807", "0.0e-9223372036854775807", "-0e5"] {
            assert_eq!(decimal(zero).text(), "0");
            assert_eq!(compared(zero, "0"), Ordering::Equal);
        }
        for (less, more) in [
            ("999.9", "1e3"),
            ("-1e3", "-999.9"),
            ("-1", "0"),
            ("0", "0.001"),
            ("0.09", "0.1"),
            ("1.05", "1.1"),
            ("-1e30000", "1e-30000"),
        ] {
            assert_eq!(compared(less, more), Ordering::Less, "{less} {more}");
            assert_eq!(compared(more, less), Ordering::Greater, "{less} {more}");
            assert_eq!(compared(less, less), Ordering::Equal, "{less}");
        }
    }
}
