//! Rego's numbers, as OPA 1.22.2 behaves.
//!
//! OPA keeps a number as the text it was written with (`1.50` prints as
//! `1.50`), compares numbers by their exact decimal value, does whole-number
//! arithmetic exactly at any size, and does other arithmetic in binary
//! floating point with 64 bits of mantissa (Go's `big.Float`).
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/numbers>

mod decimal;
mod float;

use decimal::Decimal;
use float::Float;
use num_bigint::BigInt;
use num_traits::{One, Pow, Signed, ToPrimitive, Zero};
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// OPA refuses numbers whose binary exponent is past this.
const MAX_BINARY_EXPONENT: i64 = 100_000;
/// The mantissa OPA's arithmetic uses.
pub(crate) const PRECISION: u64 = 64;
/// The mantissa OPA's `product` uses (`big.NewFloat`).
const PRODUCT_PRECISION: u64 = 53;

/// A Rego number of any size.
///
/// Numbers compare by exact value, so `1`, `1.0`, and `1e0` are equal. `Display`
/// writes the text that the number was parsed from.
pub struct Number(pub(crate) Digits);

// Written out for the same reason as `Value`'s.
impl Clone for Number {
    #[inline]
    fn clone(&self) -> Number {
        match &self.0 {
            Digits::Int(i) => Number(Digits::Int(*i)),
            Digits::Big(big) => Number(Digits::Big(Arc::clone(big))),
        }
    }
}

/// How a number is kept: small whole ones inline, everything else on the heap.
#[derive(Debug)]
pub(crate) enum Digits {
    Int(i64),
    Big(Arc<Decimal>),
}

/// How many decimal digits a 64-bit word holds.
const DIGITS_IN_WORD: u64 = 19;

/// The steps that arithmetic on numbers of so many 64-bit words takes. Making
/// a value of decimal digits, or digits of a value, takes up to the square of
/// its length, and is the dearest part of every operation here. The numbers
/// that a policy meets as a rule have a word or two, and cost nothing.
fn steps(words: u64) -> u64 {
    words.saturating_mul(words) / 16
}

/// The steps to count before arithmetic on these numbers.
pub(crate) fn work<'a>(numbers: impl IntoIterator<Item = &'a Number>) -> u64 {
    steps(numbers.into_iter().map(Number::words).sum())
}

/// The steps to count before a whole number of so many bits is read from
/// decimal digits or written in them.
pub(crate) fn writing(bits: u64) -> u64 {
    steps(bits / 64)
}

/// Why a text gives no number. Whoever reads one has to tell the first two,
/// where OPA has none either, from the last, which must end the evaluation:
/// without a value, `not` would make a condition on it true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoNumber {
    /// It is not written as one.
    Syntax,
    /// OPA refuses it for its size.
    Range,
    /// Its exponent is past what this engine holds. OPA may take it.
    Unknown,
}

impl NoNumber {
    pub(crate) const UNKNOWN: &str = "a number's exponent is too large";
}

impl Number {
    /// Parses a JSON number.
    ///
    /// Returns `None` if the text isn't a JSON number, or if it has an exponent
    /// and is outside OPA's range.
    pub fn parse(text: &str) -> Option<Number> {
        Number::read(text).ok()
    }

    /// The same, with the reason.
    pub(crate) fn read(text: &str) -> Result<Number, NoNumber> {
        if text.contains(['e', 'E']) {
            Number::literal(text)
        } else {
            Number::any(text)
        }
    }

    /// Reads a number of a policy, where OPA holds each to its range.
    pub(crate) fn literal(text: &str) -> Result<Number, NoNumber> {
        match Number::small(text) {
            Some(small) => Ok(small),
            None => Ok(Number(Digits::Big(Arc::new(
                Decimal::parse(text)?.in_range()?,
            )))),
        }
    }

    /// Reads a number of any size.
    pub(crate) fn any(text: &str) -> Result<Number, NoNumber> {
        match Number::small(text) {
            Some(small) => Ok(small),
            None => Ok(Number(Digits::Big(Arc::new(Decimal::parse(text)?)))),
        }
    }

    fn small(text: &str) -> Option<Number> {
        if text.len() < 19
            && !text.starts_with("-0")
            && let Ok(small) = text.parse::<i64>()
            && !text.starts_with('+')
            && (text == "0" || !text.starts_with('0'))
        {
            return Some(Number(Digits::Int(small)));
        }
        None
    }

    /// The number that `-` before this one's text makes.
    pub(crate) fn negated(&self) -> Number {
        match self {
            Number(Digits::Int(0)) => Number::negative_zero(),
            Number(Digits::Int(value)) => Number(Digits::Int(-value)),
            Number(Digits::Big(big)) => Number(Digits::Big(Arc::new(big.negated()))),
        }
    }

    fn negative_zero() -> Number {
        Number(Digits::Big(Arc::new(Decimal::negative_zero())))
    }

    /// The whole number that this text writes, with no zero before it.
    fn whole(text: String) -> Number {
        if text.len() <= 20
            && let Ok(small) = text.parse()
        {
            return Number(Digits::Int(small));
        }
        Number(Digits::Big(Arc::new(Decimal::whole(text))))
    }

    /// `value * 2^power`, exactly.
    pub(crate) fn binary(value: BigInt, power: i32) -> Result<Number, NoNumber> {
        let places = power.unsigned_abs();
        if power >= 0 {
            return Ok(Number::from_bigint(value << places));
        }
        // A half is five tenths.
        let tenths = value * BigInt::from(5).pow(places);
        Number::read(&format!("{tenths}e-{places}"))
    }

    pub(crate) fn from_bigint(value: BigInt) -> Number {
        match value.to_i64() {
            Some(small) => Number(Digits::Int(small)),
            None => Number::whole(value.to_string()),
        }
    }

    /// The whole number this is, whatever its text: `1e3` and `2.0` are whole.
    pub(crate) fn to_bigint(&self) -> Option<BigInt> {
        self.is_integer().then(|| self.trunc())
    }

    /// Returns the number as an `i64` if it's an integer that fits. `1e3`
    /// returns 1000.
    pub fn to_i64(&self) -> Option<i64> {
        match self {
            Number(Digits::Int(i)) => Some(*i),
            Number(Digits::Big(b)) => b.to_i64(),
        }
    }

    /// Returns `true` if the value is an integer, including `2.0` and `1e3`.
    pub fn is_integer(&self) -> bool {
        match self {
            Number(Digits::Int(_)) => true,
            Number(Digits::Big(b)) => b.exponent() >= 0,
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        match self {
            Number(Digits::Int(i)) => *i == 0,
            Number(Digits::Big(b)) => b.is_zero(),
        }
    }

    /// Returns the nearest `f64`, which is infinite if the number is outside the
    /// range of `f64`.
    pub fn to_f64(&self) -> f64 {
        match self {
            #[allow(clippy::cast_precision_loss)]
            Number(Digits::Int(i)) => *i as f64,
            Number(Digits::Big(b)) if b.is_zero() => 0.0,
            Number(Digits::Big(b)) => b.text().parse().unwrap_or(f64::NAN),
        }
    }

    /// About how many bytes the number holds, for the size limit.
    pub(crate) fn weight(&self) -> usize {
        match self {
            Number(Digits::Int(_)) => 0,
            Number(Digits::Big(b)) => b.text().len(),
        }
    }

    /// How many 64-bit words the number's value takes: the whole number, or the
    /// two of a fraction.
    fn words(&self) -> u64 {
        match self {
            Number(Digits::Int(_)) => 0,
            Number(Digits::Big(b)) => {
                (b.count() as u64 + b.exponent().unsigned_abs()) / DIGITS_IN_WORD
            }
        }
    }

    pub(crate) fn add(&self, other: &Number) -> Number {
        if let (Number(Digits::Int(a)), Number(Digits::Int(b))) = (self, other)
            && let Some(sum) = a.checked_add(*b)
        {
            return Number(Digits::Int(sum));
        }
        if let (Some(a), Some(b)) = (self.to_bigint(), other.to_bigint()) {
            return Number::from_bigint(a + b);
        }
        let sum = Float::from(self).add(&Float::from(other), PRECISION);
        sum.to_number(PRECISION)
    }

    pub(crate) fn neg(&self) -> Number {
        Number(Digits::Int(0)).sub(self)
    }

    pub(crate) fn sub(&self, other: &Number) -> Number {
        if let (Number(Digits::Int(a)), Number(Digits::Int(b))) = (self, other)
            && let Some(difference) = a.checked_sub(*b)
        {
            return Number(Digits::Int(difference));
        }
        if let (Some(a), Some(b)) = (self.to_bigint(), other.to_bigint()) {
            return Number::from_bigint(a - b);
        }
        let mut negated = Float::from(other);
        negated.negative = !negated.negative;
        Float::from(self)
            .add(&negated, PRECISION)
            .to_number(PRECISION)
    }

    pub(crate) fn mul(&self, other: &Number) -> Number {
        if let (Number(Digits::Int(a)), Number(Digits::Int(b))) = (self, other)
            && let Some(product) = a.checked_mul(*b)
        {
            return Number(Digits::Int(product));
        }
        if let (Some(a), Some(b)) = (self.to_bigint(), other.to_bigint()) {
            return Number::from_bigint(a * b);
        }
        let product = Float::from(self).mul(&Float::from(other), PRECISION);
        product.to_number(PRECISION)
    }

    /// The quotient. The caller has refused a zero divisor.
    pub(crate) fn div(&self, other: &Number) -> Option<Number> {
        // Whole numbers too, as in OPA.
        let quotient = Float::from(self).div(&Float::from(other), PRECISION)?;
        Some(quotient.to_number(PRECISION))
    }

    /// The remainder, with the dividend's sign. Whole numbers alone.
    pub(crate) fn rem(&self, other: &Number) -> Option<Number> {
        let divisor = other.to_bigint()?;
        if divisor.is_zero() {
            return None;
        }
        Some(Number::from_bigint(self.to_bigint()? % divisor))
    }

    /// The whole part: the number cut towards zero.
    pub(crate) fn trunc(&self) -> BigInt {
        match self {
            Number(Digits::Int(i)) => BigInt::from(*i),
            Number(Digits::Big(b)) => b.trunc(),
        }
    }

    /// Whether the text is digits alone, after a sign at most.
    pub(crate) fn is_plain(&self) -> bool {
        match self {
            Number(Digits::Int(_)) => true,
            Number(Digits::Big(b)) => !b.text().contains(['.', 'e', 'E']),
        }
    }

    /// The whole part as OPA's `ceil`, `floor` and `format_int` have it, and
    /// whether that leaves a fraction out: a number past 64 bits is
    /// rounded to a `big.Float` first.
    pub(crate) fn cut(&self) -> (BigInt, bool) {
        match self {
            Number(Digits::Int(i)) => (BigInt::from(*i), false),
            Number(Digits::Big(_)) => {
                let value = Float::from(self);
                (value.trunc(), value.has_fraction())
            }
        }
    }

    /// The whole part of the number times another, as `big.Float` has it.
    pub(crate) fn scaled(&self, by: BigInt) -> BigInt {
        let by = Float::from(&Number::from_bigint(by));
        Float::from(self).mul(&by, PRECISION).trunc()
    }

    pub(crate) fn abs(&self) -> Number {
        match self {
            Number(Digits::Int(i)) => Number::from_bigint(BigInt::from(*i).abs()),
            Number(Digits::Big(_)) => {
                let mut value = Float::from(self);
                value.negative = false;
                value.to_number(PRECISION)
            }
        }
    }

    /// The number as OPA holds it to reckon with: rounded to 64 bits.
    pub(crate) fn rounded(&self) -> Number {
        Float::from(self).to_number(PRECISION)
    }

    /// Rounded half away from zero, as Go adds or takes 0.5 and cuts. That
    /// makes the next even number of a whole one with no bit left for the 0.5.
    pub(crate) fn round(&self) -> Number {
        if let Number(Digits::Int(_)) = self {
            return self.clone();
        }
        let value = Float::from(self);
        let mut half = Float::from_f64(0.5);
        half.negative = value.negative;
        let moved = value.add(&half, PRECISION);
        Number::from_bigint(moved.trunc())
    }
}

fn pow10(exponent: i64) -> BigInt {
    BigInt::from(10u8).pow(u32::try_from(exponent).unwrap_or(0))
}

impl From<i64> for Number {
    fn from(value: i64) -> Self {
        Number(Digits::Int(value))
    }
}

impl From<usize> for Number {
    fn from(value: usize) -> Self {
        match i64::try_from(value) {
            Ok(small) => Number(Digits::Int(small)),
            Err(_) => Number::from_bigint(BigInt::from(value)),
        }
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Number(Digits::Int(i)) => write!(f, "{i}"),
            Number(Digits::Big(b)) => f.write_str(b.text()),
        }
    }
}

impl Ord for Number {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Number(Digits::Int(a)), Number(Digits::Int(b))) => a.cmp(b),
            (Number(Digits::Big(a)), Number(Digits::Big(b))) => a.cmp(b),
            (Number(Digits::Big(a)), Number(Digits::Int(b))) => a.compare_small(*b),
            (Number(Digits::Int(a)), Number(Digits::Big(b))) => b.compare_small(*a).reverse(),
        }
    }
}

impl PartialOrd for Number {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Number(Digits::Int(a)), Number(Digits::Int(b))) => a == b,
            (Number(Digits::Big(a)), Number(Digits::Big(b))) => a == b,
            _ => self.to_i64() == other.to_i64(),
        }
    }
}

impl Eq for Number {}

impl Hash for Number {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Equal values hash alike whatever their text: 1, 1.0 and 1e0.
        match self {
            Number(Digits::Int(small)) => small.hash(state),
            Number(Digits::Big(big)) => match big.to_i64() {
                Some(small) => small.hash(state),
                None => big.hash(state),
            },
        }
    }
}

/// What a sum or a product has come to: whole numbers exactly, the small ones
/// apart from the others so that most lists need no large number at all.
struct Total {
    small: i64,
    big: BigInt,
}

impl Total {
    /// The steps for one more operation with a number of so many words.
    fn work(&self, words: u64) -> u64 {
        (self.big.bits() / 64).saturating_mul(words.max(1)) / 16
    }
}

/// The sum as OPA's `sum` gives it. `spend` counts the steps of each addition
/// before it is made, and ends the sum with its error.
pub(crate) fn sum<E>(
    numbers: &[&Number],
    mut spend: impl FnMut(u64) -> Result<(), E>,
) -> Result<Number, E> {
    if !numbers.iter().all(|n| n.is_integer()) {
        return in_floats(numbers, 0, PRECISION, spend, Float::add);
    }
    let mut total = Total {
        small: 0,
        big: BigInt::zero(),
    };
    for number in numbers {
        match number {
            Number(Digits::Int(i)) => match total.small.checked_add(*i) {
                Some(sum) => total.small = sum,
                None => {
                    spend(total.work(1))?;
                    total.big += std::mem::replace(&mut total.small, *i);
                }
            },
            Number(Digits::Big(big)) => {
                spend(work([*number]) + total.work(1))?;
                total.big += big.trunc();
            }
        }
    }
    total.big += total.small;
    spend(writing(total.big.bits()))?;
    Ok(Number::from_bigint(total.big))
}

/// The product as OPA's `product` gives it, its steps counted as [`sum`]'s.
pub(crate) fn product<E>(
    numbers: &[&Number],
    mut spend: impl FnMut(u64) -> Result<(), E>,
) -> Result<Number, E> {
    if !numbers.iter().all(|n| n.is_integer()) {
        return in_floats(numbers, 1, PRODUCT_PRECISION, spend, Float::mul);
    }
    let mut total = Total {
        small: 1,
        big: BigInt::one(),
    };
    for number in numbers {
        match number {
            Number(Digits::Int(i)) => match total.small.checked_mul(*i) {
                Some(product) => total.small = product,
                None => {
                    spend(total.work(1))?;
                    total.big *= std::mem::replace(&mut total.small, *i);
                }
            },
            Number(Digits::Big(big)) => {
                spend(work([*number]) + total.work(number.words()))?;
                total.big *= big.trunc();
            }
        }
    }
    total.big *= total.small;
    spend(writing(total.big.bits()))?;
    Ok(Number::from_bigint(total.big))
}

fn in_floats<E>(
    numbers: &[&Number],
    start: i64,
    precision: u64,
    mut spend: impl FnMut(u64) -> Result<(), E>,
    then: impl Fn(&Float, &Float, u64) -> Float,
) -> Result<Number, E> {
    let mut total = Float::from(&Number(Digits::Int(start)));
    for number in numbers {
        // The sum is made at the lower exponent of the two.
        spend(work([*number]) + total.exponent.unsigned_abs() / 512)?;
        total = then(&total, &Float::from(number), precision);
    }
    spend(writing(total.exponent.unsigned_abs()))?;
    Ok(total.to_number(precision))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(text: &str) -> Number {
        Number::parse(text).unwrap_or_else(|| panic!("not a number: {text}"))
    }

    fn shown(number: impl Into<Option<Number>>) -> String {
        number.into().map_or("none".into(), |n| n.to_string())
    }

    type Fold = fn(&[&Number], fn(u64) -> Result<(), ()>) -> Result<Number, ()>;

    fn all(fold: Fold, numbers: &[Number]) -> Number {
        let numbers: Vec<&Number> = numbers.iter().collect();
        fold(&numbers, |_| Ok(())).unwrap()
    }

    // Each expected text below is OPA 1.22.2's own answer.
    #[test]
    fn arithmetic_prints_as_opa_does() {
        assert_eq!(shown(n("1").div(&n("3"))), "0.33333333333333333334");
        assert_eq!(shown(n("2").div(&n("3"))), "0.6666666666666666667");
        assert_eq!(shown(n("22").div(&n("7"))), "3.1428571428571428572");
        assert_eq!(
            shown(n("1e30").div(&n("3"))),
            "333333333333333333340000000000"
        );
        assert_eq!(
            shown(n("123456789012345678").div(&n("7"))),
            "1.7636684144620811143e+16"
        );
        assert_eq!(shown(n("0.1").add(&n("0.2"))), "0.3");
        assert_eq!(shown(n("0.1").mul(&n("0.1"))), "0.010000000000000000001");
        assert_eq!(shown(n("0.3").sub(&n("0.1"))), "0.20000000000000000002");
        assert_eq!(shown(n("1234567.5").mul(&n("1"))), "1.2345675e+06");
        assert_eq!(shown(n("0.00001234").mul(&n("1"))), "1.234e-05");
        assert_eq!(shown(n("1000000").mul(&n("0.000001"))), "1");
        assert_eq!(shown(n("0").mul(&n("-1.5"))), "-0");
        assert_eq!(shown(n("1").div(&n("7e25"))), "1.4285714285714285715e-26");
        assert_eq!(
            shown(n("9223372036854775807").add(&n("1"))),
            "9223372036854775808"
        );
    }

    #[test]
    fn text_is_kept_and_equality_is_by_value() {
        assert_eq!(n("1.50").to_string(), "1.50");
        assert_eq!(n("1.0"), n("1"));
        assert_eq!(n("1e2"), n("100"));
        assert_eq!(n("-0.0"), n("0"));
        assert!(n("100000000000000000000.5") > n("100000000000000000000"));
        assert!(n("1e30000") > n("1e29999"));
        assert!(n("-1e30000") < n("-1e29999"));
        assert!(n("0.1234567890123456789012") < n("0.1234567890123456789013"));
    }

    #[test]
    fn range_and_grammar_are_opas() {
        assert!(Number::parse("1e30102").is_some());
        assert!(Number::parse("1e30103").is_none());
        // 2^100000 is 9.99002093...e30102: the last that fits, and the first not.
        assert!(Number::parse("9.9900206e30102").is_some());
        assert!(Number::parse("9.9900212e30102").is_none());
        assert!(Number::parse("1e-30103").is_some());
        assert!(Number::parse("1e-30104").is_none());
        assert!(Number::parse("1e99999999999999999999").is_none());
        // Without an exponent, data may hold any number, and a policy may not.
        let long = format!("1{}", "0".repeat(30_103));
        assert!(Number::parse(&long).is_some());
        assert_eq!(Number::literal(&long), Err(NoNumber::Range));
        assert_eq!(Number::literal(&long[1..]), Err(NoNumber::Syntax));
        assert!(Number::literal(&long[..30_000]).is_ok());
        for (text, why) in [
            ("1e-30104", NoNumber::Range),
            ("1e-2147483647", NoNumber::Unknown),
            ("1e-9223372036854775807", NoNumber::Unknown),
            ("1e-9223372036854775809", NoNumber::Range),
            ("1e2147483648", NoNumber::Range),
            ("1e9223372030000000000", NoNumber::Range),
            ("1e9223372036854775807", NoNumber::Unknown),
            ("0e99999999999999999999", NoNumber::Range),
        ] {
            assert_eq!(Number::read(text), Err(why), "{text}");
        }
        for bad in ["", "-", "01", "1.", ".5", "+1", "1e", "0x10", "1_0", "nan"] {
            assert!(Number::parse(bad).is_none(), "{bad}");
        }
    }

    /// The digits decide, however far apart two numbers are written.
    #[test]
    fn long_and_extreme_numbers_compare_by_value() {
        let nines = "9".repeat(30_000);
        let rising = [
            "-1e30000",
            "-9223372036854775809",
            "-9223372036854775808",
            "-1.5",
            "-1.0",
            "-1e-30000",
            "0.0",
            "1e-30000",
            "0.0015",
            "15.0000000000000000000000001e-4",
            "1",
            "1.5",
            "9223372036854775807",
            "9223372036854775807.5",
            "9223372036854775808",
            &nines,
            "1e30000",
        ];
        for (at, a) in rising.iter().enumerate() {
            for (to, b) in rising.iter().enumerate() {
                assert_eq!(n(a).cmp(&n(b)), at.cmp(&to), "{a:.40} {b:.40}");
                assert_eq!(n(a) == n(b), at == to, "{a:.40} {b:.40}");
            }
        }
        let hash = |text: &str| {
            let mut state = std::hash::DefaultHasher::new();
            n(text).hash(&mut state);
            state.finish()
        };
        let zeros = "0".repeat(300);
        for (a, b) in [
            (
                format!("12345678901234567890{zeros}.0"),
                "1234567890.123456789e310",
            ),
            (format!("0.{zeros}12340"), "1234e-304"),
            (format!("-7{zeros}"), "-0.7E301"),
            ("0e5".into(), "-0"),
            ("70.00".into(), "7e1"),
        ] {
            assert_eq!(n(&a), n(b), "{a}");
            assert_eq!(hash(&a), hash(b), "{a}");
        }
    }

    // OPA's own answers again: found by `differential.sh`, seed 101.
    #[test]
    fn what_a_64_bit_mantissa_drops_is_no_fraction() {
        let long = |text: &str| n(&format!("{text}.{}", "9".repeat(400)));
        assert!(!long("99999999999999999999").cut().1);
        assert!(long("7").trunc() == BigInt::from(7));
        assert_eq!(long("7").cut(), (BigInt::from(8), false));
        assert_eq!(n("7.5").cut(), (BigInt::from(7), true));
        assert_eq!(
            shown(n("9223372036854775809").round()),
            "9223372036854775810"
        );
        assert_eq!(shown(n("-2.5").round()), "-3");
    }

    #[test]
    fn a_product_uses_53_bits_and_a_sum_64() {
        let list = [n("1.1"), n("1.1")];
        assert_eq!(shown(all(product, &list)), "1.2100000000000002");
        let list = [n("0.1"), n("0.2")];
        assert_eq!(shown(all(sum, &list)), "0.3");
        let list = [n("1.1"), n("1.1"), n("1.1")];
        assert_eq!(shown(all(sum, &list)), "3.3000000000000000002");
        assert_eq!(shown(all(product, &list)), "1.3310000000000002");
        assert_eq!(shown(all(sum, &[])), "0");
    }
}
