//! Go's `big.Float`, as far as Rego's arithmetic shows it.

use super::{Digits, Number, PRECISION, pow10};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, Zero};
use std::cmp::Ordering;

/// A binary floating-point value, `mantissa * 2^exponent`: what Go's
/// `big.Float` is, with its rounding (to nearest, ties to even).
#[derive(Clone, Debug)]
pub struct Float {
    pub negative: bool,
    pub mantissa: BigInt,
    pub exponent: i64,
}

impl Float {
    pub fn from(number: &Number) -> Float {
        match number {
            Number(Digits::Int(i)) => Float {
                negative: *i < 0,
                mantissa: BigInt::from(*i).abs(),
                exponent: 0,
            },
            Number(Digits::Big(b)) => {
                let mut value = Float::from_decimal(&b.mantissa(), b.exponent(), PRECISION);
                // Of `-0` too.
                value.negative = b.text().starts_with('-');
                value
            }
        }
    }

    pub fn from_f64(value: f64) -> Float {
        let bits = value.to_bits();
        let raw_exponent = i64::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
        let fraction = bits & ((1 << 52) - 1);
        let (mantissa, exponent) = if raw_exponent == 0 {
            (fraction, -1074)
        } else {
            (fraction | (1 << 52), raw_exponent - 1075)
        };
        Float {
            negative: value.is_sign_negative(),
            mantissa: BigInt::from(mantissa),
            exponent,
        }
    }

    pub fn from_decimal(mantissa: &BigInt, exponent: i64, precision: u64) -> Float {
        let negative = mantissa.is_negative();
        let mantissa = mantissa.abs();
        if exponent >= 0 {
            let whole = Float {
                negative,
                mantissa: mantissa * pow10(exponent),
                exponent: 0,
            };
            return whole.round_to(precision);
        }
        Float::ratio(negative, &mantissa, &pow10(-exponent), 0, precision)
    }

    /// `(top / bottom) * 2^exponent`, rounded.
    pub fn ratio(
        negative: bool,
        top: &BigInt,
        bottom: &BigInt,
        exponent: i64,
        precision: u64,
    ) -> Float {
        // Enough bits for the quotient, and one sticky bit for what is left.
        let want = precision + 2 + bottom.bits();
        let shift = want.saturating_sub(top.bits());
        let (quotient, rest) = (top << shift).div_rem(bottom);
        let sticky = if rest.is_zero() {
            BigInt::zero()
        } else {
            BigInt::one()
        };
        Float {
            negative,
            mantissa: (quotient << 1u8) + sticky,
            exponent: exponent - i64::try_from(shift).unwrap_or(0) - 1,
        }
        .round_to(precision)
    }

    pub fn round_to(mut self, precision: u64) -> Float {
        let bits = self.mantissa.bits();
        if bits <= precision {
            return self;
        }
        let drop = bits - precision;
        let kept: BigInt = &self.mantissa >> drop;
        let rest: BigInt = &self.mantissa - (&kept << drop);
        let half: BigInt = BigInt::one() << (drop - 1);
        let up = match rest.cmp(&half) {
            Ordering::Less => false,
            Ordering::Greater => true,
            Ordering::Equal => kept.is_odd(),
        };
        self.mantissa = if up { kept + 1 } else { kept };
        self.exponent += i64::try_from(drop).unwrap_or(0);
        self
    }

    pub fn signed(&self) -> BigInt {
        if self.negative {
            -&self.mantissa
        } else {
            self.mantissa.clone()
        }
    }

    pub fn add(&self, other: &Float, precision: u64) -> Float {
        let low = self.exponent.min(other.exponent);
        let shifted = |f: &Float| f.signed() << u64::try_from(f.exponent - low).unwrap_or(0);
        let sum = shifted(self) + shifted(other);
        Float {
            negative: sum.is_negative(),
            mantissa: sum.abs(),
            exponent: low,
        }
        .round_to(precision)
    }

    pub fn mul(&self, other: &Float, precision: u64) -> Float {
        Float {
            negative: self.negative != other.negative,
            mantissa: &self.mantissa * &other.mantissa,
            exponent: self.exponent + other.exponent,
        }
        .round_to(precision)
    }

    pub fn div(&self, other: &Float, precision: u64) -> Option<Float> {
        if other.mantissa.is_zero() {
            return None;
        }
        Some(Float::ratio(
            self.negative != other.negative,
            &self.mantissa,
            &other.mantissa,
            self.exponent - other.exponent,
            precision,
        ))
    }

    pub fn has_fraction(&self) -> bool {
        let zeros = self.mantissa.trailing_zeros().unwrap_or(u64::MAX);
        self.exponent < 0 && zeros < self.exponent.unsigned_abs()
    }

    pub fn trunc(&self) -> BigInt {
        let whole = if self.exponent >= 0 {
            &self.mantissa << u64::try_from(self.exponent).unwrap_or(0)
        } else {
            &self.mantissa >> u64::try_from(-self.exponent).unwrap_or(0)
        };
        if self.negative { -whole } else { whole }
    }

    /// The number OPA makes of a `big.Float`: whole values written in full,
    /// others as Go's `%g` with the fewest digits that read back the same.
    pub fn to_number(&self, precision: u64) -> Number {
        if self.mantissa.is_zero() {
            return if self.negative {
                Number::negative_zero()
            } else {
                Number(Digits::Int(0))
            };
        }
        let (digits, point) = self.shortest(precision);
        let whole = i64::try_from(digits.len()).unwrap_or(0) <= point;
        let text = if whole {
            let zeros = usize::try_from(point).unwrap_or(0) - digits.len();
            format!("{digits}{}", "0".repeat(zeros))
        } else {
            go_g(&digits, point)
        };
        let text = if self.negative {
            format!("-{text}")
        } else {
            text
        };
        if whole {
            return Number::whole(text);
        }
        // `go_g` writes JSON.
        Number::any(&text).unwrap_or(Number(Digits::Int(0)))
    }

    /// The shortest digits that identify the value among its neighbours at
    /// this precision, and where the decimal point goes (Go's `roundShortest`).
    pub fn shortest(&self, precision: u64) -> (String, i64) {
        // Neighbours are at half a unit of the last place: work in quarters.
        let pad = precision.saturating_sub(self.mantissa.bits());
        let mantissa: BigInt = &self.mantissa << pad;
        let exponent = self.exponent - i64::try_from(pad).unwrap_or(0) - 2;
        let inclusive = mantissa.is_even();
        let value: BigInt = &mantissa << 2u8;
        let upper = &value + 2;
        // Go takes the same room below a power of two, where there is half.
        let lower = &value - 2;
        // As one ratio: everything times `scale_top / scale_bottom`.
        let (mut top_scale, mut bottom) = if exponent >= 0 {
            (
                BigInt::one() << u64::try_from(exponent).unwrap_or(0),
                BigInt::one(),
            )
        } else {
            (
                BigInt::one(),
                BigInt::one() << u64::try_from(-exponent).unwrap_or(0),
            )
        };
        // Find `point`: value = 0.d1d2d3... * 10^point.
        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        let mut point =
            ((exponent as f64 + value.bits() as f64) * std::f64::consts::LOG10_2).ceil() as i64;
        if point >= 0 {
            bottom *= pow10(point);
        } else {
            top_scale *= pow10(-point);
        }
        if &value * &top_scale >= bottom {
            bottom *= 10;
            point += 1;
        }
        let ten = BigInt::from(10u8);
        while &value * &top_scale * &ten < bottom {
            top_scale *= 10;
            point -= 1;
        }
        let (value, lower, upper) = (value * &top_scale, lower * &top_scale, upper * &top_scale);
        let mut digits = BigInt::zero();
        let mut power = BigInt::one();
        loop {
            // One more digit of the value, cut; then see which way may round.
            power *= 10;
            let (cut, rest) = (&value * &power).div_rem(&bottom);
            digits.clone_from(&cut);
            if rest.is_zero() {
                break;
            }
            let down = &cut * &bottom;
            let up = (&cut + 1) * &bottom;
            let (low, high) = (&lower * &power, &upper * &power);
            let ok_down = down > low || (inclusive && down == low);
            let ok_up = up < high || (inclusive && up == high);
            if ok_down && ok_up {
                let twice: BigInt = rest * 2;
                if twice > bottom || (twice == bottom && cut.is_odd()) {
                    digits += 1;
                }
                break;
            }
            if ok_down {
                break;
            }
            if ok_up {
                digits += 1;
                break;
            }
        }
        let written = digits.to_string();
        // Rounding 0.99 up gives 1.00: one digit more, one place further.
        let places = power.to_string().len() - 1;
        point += i64::try_from(written.len()).unwrap_or(0) - i64::try_from(places).unwrap_or(0);
        let trimmed = written.trim_end_matches('0');
        (trimmed.to_string(), point)
    }
}

/// Go's `%g` with the shortest digits: an exponent below -4 or from 21 is Go's
/// rule for `float64`; for `big.Float` the upper bound is 6 digits.
fn go_g(digits: &str, point: i64) -> String {
    let exponent = point - 1;
    if !(-4..6).contains(&exponent) {
        let (first, rest) = digits.split_at(1);
        let dot = if rest.is_empty() { "" } else { "." };
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{first}{dot}{rest}e{sign}{:02}", exponent.abs());
    }
    if point <= 0 {
        let zeros = "0".repeat(usize::try_from(-point).unwrap_or(0));
        return format!("0.{zeros}{digits}");
    }
    let at = usize::try_from(point).unwrap_or(0);
    format!("{}.{}", &digits[..at], &digits[at..])
}
