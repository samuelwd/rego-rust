//! Strings that are not UTF-8, written as calls of `hex.decode`.

use super::Draw;
use std::fmt::Write as _;

/// In order: a byte that is never valid, incomplete characters of two, three,
/// and four bytes, half of a surrogate pair, an overlong `/`, a continuation
/// byte without a first byte, a UTF-16 byte order mark, and a code point above
/// the last one.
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

/// Keys that differ from each other. Only the first one is UTF-8.
pub const KEYS: &[&str] = &[
    "\"c\"",
    "hex.decode(\"ff\")",
    "hex.decode(\"61ff\")",
    "hex.decode(\"c3\")",
    "hex.decode(\"efbfbdfe\")",
];

/// Returns a call of `hex.decode` for the text with bytes added or removed, or
/// for only the added bytes. The result can still be valid UTF-8, and then
/// equals the same string written normally. No ASCII byte is removed from a
/// text, so that a network keeps its size.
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
