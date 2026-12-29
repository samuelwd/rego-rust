//! Strings that are not UTF-8, as the calls that make them.

use super::Draw;
use std::fmt::Write as _;

/// A byte that starts nothing, starts of characters, half of a surrogate pair,
/// an overlong `/`, a rest without its start, a UTF-16 mark and a character
/// past the last one.
const BAD: &[&[u8]] = &[
    b"\xff",
    b"\xc3",
    b"\xe2\x82",
    b"\xf0\x9f\x98",
    b"\xed\xa0\x80",
    b"\xc0\xaf",
    b"\x80",
    b"\xff\xfe",
    b"\xf4\x90\x80\x80",
];

/// Keys that differ from each other and from any that is text.
pub const KEYS: &[&str] = &[
    "\"c\"",
    "hex.decode(\"ff\")",
    "hex.decode(\"61ff\")",
    "hex.decode(\"c3\")",
    "hex.decode(\"efbfbdfe\")",
];

/// The text with bytes put in or taken out, or such bytes alone. It may still
/// be text, which is then the same string as one written so. ASCII stays, so
/// that a network keeps its size.
pub fn string(text: String, draw: &mut Draw) -> String {
    let mut bytes = match draw.below(4) {
        0 => Vec::new(),
        _ => text.into_bytes(),
    };
    for _ in 0..=draw.below(2) {
        let at = draw.below(bytes.len() + 1);
        if bytes.get(at).is_some_and(|byte| !byte.is_ascii()) && draw.below(3) == 0 {
            bytes.remove(at);
        } else {
            let bad = BAD[draw.below(BAD.len())];
            bytes.splice(at..at, bad.iter().copied());
        }
    }
    let mut out = String::from("hex.decode(\"");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out + "\")"
}
