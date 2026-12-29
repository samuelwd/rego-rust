//! Made-up numbers: long ones, very large and very small ones, and many ways
//! to write one value. Few values are drawn on, so that a call often gets two
//! numbers that are equal or differ in the last digit alone.

use crate::calls::Draw;

/// Where the decimal point may stand, counted from the first digit. The product
/// of three of these is still in the range of numbers that we hold, which ends
/// at 2^100000, about 10^30103, and at its inverse.
const POINTS: [i64; 16] = [
    0, 0, 1, 1, 2, 5, -3, 17, 19, 20, 40, 300, -300, 8_000, 9_000, -9_000,
];

/// How many digits a number may have.
const LENGTHS: [usize; 16] = [
    1, 1, 1, 2, 3, 10, 17, 18, 19, 20, 21, 38, 100, 400, 1_100, 4_000,
];

/// Zero with exponents at the ends of 32 and of 64 bits. It may have any.
const ZEROS: [&str; 6] = [
    "0e9223372036854775807",
    "0e-9223372036854775808",
    "-0.0e-9223372036854775808",
    "0.00e9223372036854775807",
    "0e2147483648",
    "0.0e-2147483649",
];

/// Texts whose exponents are past the range of numbers, and past 32 or 64
/// bits. A few that OPA accepts are left out.
const PAST: [&str; 13] = [
    "0e9223372036854775808",
    "0e99999999999999999999",
    "1e9223372036854775806",
    "1.5e4611686018427387904",
    "10e2147483647",
    "0.1e2147483648",
    "1e4294967296",
    "1e99999999999999999999",
    "-1.5e-99999999999999999999",
    "1e30104",
    "1e-30104",
    "0.00001e30108",
    "100000e-30109",
];

/// A number for a function that reads texts, now and then out of range.
pub fn text(draw: &mut Draw) -> String {
    match draw.below(8) {
        0 => draw.of(&PAST).into(),
        _ => number(draw),
    }
}

/// A number as JSON has it.
pub fn number(draw: &mut Draw) -> String {
    if draw.below(24) == 0 {
        return draw.of(&ZEROS).into();
    }
    let length = LENGTHS[draw.below(LENGTHS.len())];
    let pattern = draw.of(&["1", "9", "5", "49", "123456789", "8000000001"]);
    let mut digits: String = pattern.chars().cycle().take(length).collect();
    if draw.below(3) == 0 {
        // Its neighbour.
        digits.pop();
        digits.push_str(draw.of(&["2", "3", "8"]));
    }
    let point = POINTS[draw.below(POINTS.len())];
    if draw.below(3) == 0 {
        digits.push_str(draw.of(&["0", "00", "00000000000000000000"]));
    }
    // The digits before the point as it is written; the exponent moves it to
    // where it belongs.
    let length = i64::try_from(digits.len()).unwrap_or(0);
    let written = match draw.below(4) {
        0 => 1.min(length),
        1 => length,
        2 if (0..length).contains(&point) => point,
        _ => i64::try_from(draw.below(digits.len() + 1)).unwrap_or(0),
    };
    let (whole, fraction) = digits.split_at(usize::try_from(written).unwrap_or(0));
    let mut out = String::from(draw.of(&["", "", "-"]));
    out += if whole.is_empty() { "0" } else { whole };
    if !fraction.is_empty() {
        out.push('.');
        out += fraction;
    }
    if point != written {
        out += draw.of(&["e", "E"]);
        let sign = if point > written {
            draw.of(&["", "+"])
        } else {
            ""
        };
        out += &format!("{sign}{}", point - written);
    }
    out
}
