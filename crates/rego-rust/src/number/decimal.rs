//! A number as the digits it is written with. Seven bytes, `1e30000`, may
//! stand for 100,000 bits, and whoever sends an input chooses how many such
//! numbers there are. So reading, comparing and hashing a number go by its
//! text and cost its length; only arithmetic makes the value.

use super::{MAX_BINARY_EXPONENT, NoNumber, pow10};
use num_bigint::BigInt;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::ops::Range;

/// A number's text, and where in it the digits are. Its value is
/// `0.d1d2d3... * 10^point`. Neither the first digit nor the last is a zero,
/// so equal values have equal digits and points; zero has no digits.
#[derive(Debug)]
pub struct Decimal {
    text: Box<str>,
    /// The digits before the decimal point, and those after it.
    digits: [Range<usize>; 2],
    point: i64,
}

/// An exponent past this is not held at all. No text is so long
/// that its digits bring the number back into OPA's range, and with this no
/// sum of a power and a length can overflow.
const MAX_EXPONENT: u64 = 1 << 48;

/// A length as a power of ten.
fn power(length: usize) -> i64 {
    i64::try_from(length).unwrap_or(i64::MAX)
}

impl Decimal {
    /// Reads a number in JSON's grammar.
    pub fn parse(text: &str) -> Result<Decimal, NoNumber> {
        let start = usize::from(text.starts_with('-'));
        let end = text.find(['e', 'E']).unwrap_or(text.len());
        let exponent = match text.get(end + 1..) {
            Some(exponent) => Some(parse_exponent(exponent).ok_or(NoNumber::Syntax)?),
            None => None,
        };
        let number = &text[start..end];
        let (whole, fraction) = match number.find('.') {
            // Digits have to follow a point.
            Some(at) if at + 1 == number.len() => return Err(NoNumber::Syntax),
            Some(at) => (start..start + at, start + at + 1..end),
            None => (start..end, end..end),
        };
        let bytes = text.as_bytes();
        let digits = |at: &Range<usize>| bytes[at.clone()].iter().all(u8::is_ascii_digit);
        if whole.is_empty()
            || !digits(&whole)
            || !digits(&fraction)
            || (whole.len() > 1 && bytes[start] == b'0')
        {
            return Err(NoNumber::Syntax);
        }
        // Go refuses an exponent past 64 bits, also that of a zero.
        let exponent = exponent.map_or(Ok(0), |e| e.parse().map_err(|_| NoNumber::Range))?;
        Decimal::new(text.into(), whole, fraction, exponent)
    }

    /// The number of these digits before the decimal point and after it, times
    /// ten to the exponent.
    fn new(
        text: Box<str>,
        whole: Range<usize>,
        fraction: Range<usize>,
        exponent: i64,
    ) -> Result<Decimal, NoNumber> {
        let bytes = text.as_bytes();
        let is_zero = |at: &Range<usize>| bytes[at.clone()].iter().all(|b| *b == b'0');
        if is_zero(&whole) && is_zero(&fraction) {
            // Whatever its exponent.
            return Ok(Decimal {
                text,
                digits: [0..0, 0..0],
                point: 0,
            });
        }
        if exponent.unsigned_abs() > MAX_EXPONENT {
            // Which of the two decides whether the call fails or the
            // evaluation ends.
            return Err(match i64::MAX - (1 << 32) {
                last if (0..last).contains(&exponent) => NoNumber::Range,
                _ => NoNumber::Unknown,
            });
        }
        let zeros =
            |at: &Range<usize>| bytes[at.clone()].iter().take_while(|b| **b == b'0').count();
        let skipped = zeros(&whole);
        let (mut digits, point) = if skipped < whole.len() {
            let point = exponent + power(whole.len() - skipped);
            ([whole.start + skipped..whole.end, fraction], point)
        } else {
            let skipped = zeros(&fraction);
            let point = exponent - power(skipped);
            ([0..0, fraction.start + skipped..fraction.end], point)
        };
        for piece in digits.iter_mut().rev() {
            let all = &bytes[piece.clone()];
            piece.end -= all.iter().rev().take_while(|b| **b == b'0').count();
            if piece.start < piece.end {
                break;
            }
        }
        Ok(Decimal {
            text,
            digits,
            point,
        })
    }

    /// The whole number that these digits write: one or more, the first of
    /// them no zero.
    pub fn whole(text: String) -> Decimal {
        let start = usize::from(text.starts_with('-'));
        let kept = text.trim_end_matches('0').len();
        Decimal {
            point: power(text.len() - start),
            digits: [start..kept, 0..0],
            text: text.into(),
        }
    }

    pub fn negative_zero() -> Decimal {
        Decimal {
            text: "-0".into(),
            digits: [0..0, 0..0],
            point: 0,
        }
    }

    /// The number that `-` before this one's text makes.
    pub fn negated(&self) -> Decimal {
        Decimal {
            text: format!("-{}", self.text).into(),
            digits: self.digits.each_ref().map(|at| at.start + 1..at.end + 1),
            point: self.point,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The digits, in up to two pieces.
    fn pieces(&self) -> [&[u8]; 2] {
        let text = self.text.as_bytes();
        self.digits.each_ref().map(|piece| &text[piece.clone()])
    }

    /// How many digits there are.
    pub fn count(&self) -> usize {
        self.digits[0].len() + self.digits[1].len()
    }

    /// The power of ten that goes with the digits read as a whole number.
    pub fn exponent(&self) -> i64 {
        self.point - power(self.count())
    }

    pub fn is_zero(&self) -> bool {
        self.count() == 0
    }

    pub fn is_negative(&self) -> bool {
        !self.is_zero() && self.text.starts_with('-')
    }

    /// How many digits stand before the decimal point.
    pub fn places(&self) -> usize {
        usize::try_from(self.point).unwrap_or(0)
    }

    /// The digits as a whole number, with the sign.
    pub fn mantissa(&self) -> BigInt {
        self.first(self.count())
    }

    /// The first digits as a whole number, with the sign.
    fn first(&self, count: usize) -> BigInt {
        let digits = self.pieces().concat();
        let value = BigInt::parse_bytes(&digits[..count], 10).unwrap_or_default();
        if self.is_negative() { -value } else { value }
    }

    /// The number cut towards zero, for one of up to 19 places. A larger one
    /// is past 64 bits, and so is the answer.
    fn trunc_small(&self) -> i128 {
        let digits = self.pieces().into_iter().flatten().map(|d| d - b'0');
        let size = match self.places() {
            20.. => i128::from(u64::MAX),
            places => (digits.chain(std::iter::repeat(0)).take(places))
                .fold(0, |all, digit| all * 10 + i128::from(digit)),
        };
        if self.is_negative() { -size } else { size }
    }

    pub fn to_i64(&self) -> Option<i64> {
        let is_whole = self.exponent() >= 0;
        is_whole.then(|| i64::try_from(self.trunc_small()).ok())?
    }

    /// The order of this number and a small whole one.
    pub fn compare_small(&self, small: i64) -> Ordering {
        let whole = self.trunc_small().cmp(&small.into());
        whole.then(match (self.exponent() < 0, self.is_negative()) {
            (false, _) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (true, true) => Ordering::Less,
        })
    }

    /// The number cut towards zero.
    pub fn trunc(&self) -> BigInt {
        match self.exponent() {
            0.. => self.mantissa() * pow10(self.exponent()),
            _ => self.first(self.places()),
        }
    }

    /// Holds the number to OPA's range, told from the logarithm. One within a
    /// billionth of a binary place of the range's end is outside.
    pub fn in_range(self) -> Result<Decimal, NoNumber> {
        // OPA may take one so small as a zero.
        const FAR: u64 = 600_000_000;
        match self.point.unsigned_abs() {
            _ if self.is_near() => Ok(self),
            FAR.. if self.point < 0 => Err(NoNumber::Unknown),
            _ => Err(NoNumber::Range),
        }
    }

    fn is_near(&self) -> bool {
        #[allow(clippy::cast_precision_loss)]
        const TOP: f64 = MAX_BINARY_EXPONENT as f64;
        const CLOSE: f64 = 1e-9;
        // 10^30000 has fewer than 100,000 binary places.
        self.point.unsigned_abs() < 30_000
            || self.is_zero()
            || (-TOP - 1.0 + CLOSE..TOP - CLOSE).contains(&self.binary_logarithm())
    }

    /// The binary logarithm of the number without its sign, which is no zero.
    /// It is off by less than a ten-billionth within OPA's range.
    #[allow(clippy::cast_precision_loss)]
    fn binary_logarithm(&self) -> f64 {
        const KEPT: usize = 18;
        let digits = self.pieces().into_iter().flatten().take(KEPT);
        let first = digits.fold(0, |all, digit| all * 10 + u64::from(digit - b'0'));
        let rest = self.point - power(self.count().min(KEPT));
        (first as f64).log2() + rest as f64 * std::f64::consts::LOG2_10
    }

    /// The order of two numbers without their signs.
    fn compare(&self, other: &Decimal) -> Ordering {
        let points = self.point.cmp(&other.point);
        points.then_with(|| compare(self.pieces(), other.pieces()))
    }
}

/// The order of two rows of digits, each in two pieces, read as fractions. The
/// last digit is no zero, so of two rows that begin alike the longer is more.
fn compare<'t>(mut a: [&'t [u8]; 2], mut b: [&'t [u8]; 2]) -> Ordering {
    loop {
        for row in [&mut a, &mut b] {
            if row[0].is_empty() {
                *row = [row[1], &[]];
            }
        }
        let shared = a[0].len().min(b[0].len());
        if shared == 0 {
            return a[0].len().cmp(&b[0].len());
        }
        let ((one, more), (two, rest)) = (a[0].split_at(shared), b[0].split_at(shared));
        match one.cmp(two) {
            Ordering::Equal => (a[0], b[0]) = (more, rest),
            decided => return decided,
        }
    }
}

/// The digits of an exponent, with a minus sign.
fn parse_exponent(text: &str) -> Option<&str> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let is_whole = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    is_whole.then(|| text.strip_prefix('+').unwrap_or(text))
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let sign = |n: &Decimal| match (n.is_zero(), n.is_negative()) {
            (true, _) => 0,
            (_, true) => -1,
            (_, false) => 1,
        };
        sign(self).cmp(&sign(other)).then_with(|| {
            let size = self.compare(other);
            if self.is_negative() {
                size.reverse()
            } else {
                size
            }
        })
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text || self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Decimal {}

impl Hash for Decimal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.is_negative().hash(state);
        self.point.hash(state);
        self.pieces().concat().hash(state);
    }
}
