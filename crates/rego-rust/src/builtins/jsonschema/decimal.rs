//! JSON's numbers held exactly, as Go's `big.Rat` holds them for a schema.

use crate::builtins::{Context, Failure};
use crate::error::{EvalCode, Fault};
use crate::number::{self, NoNumber, Number};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{Signed, Zero};
use std::cmp::Ordering;

/// `digits` times ten to the `power`, with no zero at the digits' end.
#[derive(Clone, Debug)]
pub struct Decimal {
    digits: BigInt,
    power: i64,
    /// How many digits stand before the decimal point.
    places: i64,
}

/// The largest power of ten that `big.Rat` reads: `SetString` in Go's
/// `math/big/ratconv.go`.
const FAR: u64 = 1_000_000;

/// The digits a number is written with, and the power of ten they are times:
/// `1.50e3` is 150 times ten.
fn parts(text: &str) -> Option<(String, i64)> {
    let (digits, power) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let power = power.strip_prefix('+').unwrap_or(power).parse::<i64>();
    let power = power.ok()?.checked_sub(i64::try_from(part.len()).ok()?)?;
    Some((format!("{whole}{part}"), power))
}

/// Whether a schema takes the number for an integer: one that `big.Rat` does
/// not read is none.
pub fn is_integer(number: &Number) -> bool {
    if !number.is_integer() {
        return false;
    }
    let text = number.to_string();
    let is_far = |text| parts(text).is_none_or(|(_, power)| power.unsigned_abs() > FAR);
    // A zero has any power.
    let may_be_far = text.contains(['e', 'E']) || text.len() as u64 > FAR;
    !may_be_far || number.to_i64() == Some(0) || !is_far(&text)
}

impl Decimal {
    /// Reads a number, and counts that before. `None` is one that `big.Rat`
    /// does not read for its size.
    pub fn read(context: &mut Context, number: &Number) -> Result<Option<Decimal>, Failure> {
        context.tick(number::writing(4 * number.weight() as u64))?;
        Ok(Decimal::new(number))
    }

    /// The same for a number of the document. One that can't be compared ends the
    /// evaluation, as no check may be passed over for it.
    pub fn of_document(context: &mut Context, number: &Number) -> Result<Decimal, Failure> {
        Decimal::read(context, number)?.ok_or_else(too_large)
    }

    fn new(number: &Number) -> Option<Decimal> {
        let (all, power) = parts(&number.to_string())?;
        let kept = all.trim_end_matches('0');
        let cut = i64::try_from(all.len() - kept.len()).ok()?;
        let digits: BigInt = kept.parse().unwrap_or_default();
        // A zero may have any exponent.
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

    /// Both numbers' digits at the lower power, and what that costs.
    fn aligned(&self, other: &Decimal) -> (BigInt, BigInt) {
        let low = self.power.min(other.power);
        let raised = |n: &Decimal| {
            let by = u32::try_from(n.power - low).unwrap_or(u32::MAX);
            &n.digits * BigInt::from(10).pow(by)
        };
        (raised(self), raised(other))
    }

    /// The steps to count before the two are divided, or compared when their
    /// first digits stand at one place. One of them is written too.
    pub fn work(&self, other: &Decimal) -> u64 {
        let bits = self.digits.bits().saturating_add(other.digits.bits());
        let apart = self.power.abs_diff(other.power).saturating_mul(4);
        let bits = bits.saturating_add(apart);
        1 + number::writing(bits)
    }

    /// The order of the two, whose steps are counted before.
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

    /// Go's `%v` of a `big.Float`: an exponent below -4 and from 6 on.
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
