//! Functions for strings that might not be valid UTF-8. As in Go, each byte that isn't part of
//! a valid character counts as one character, U+FFFD.
//! <https://go.dev/ref/spec#For_range>

use std::borrow::Cow;

/// Converts the bytes to text, and replaces each byte that isn't part of a valid character with
/// U+FFFD. `from_utf8_lossy` is different: it can replace up to three bytes with one U+FFFD.
pub fn shown(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(bytes.len() + 16);
    for part in bytes.utf8_chunks() {
        out.push_str(part.valid());
        out.extend(part.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
    }
    Cow::Owned(out)
}

/// Returns the characters, each with its bytes.
pub fn runes(bytes: &[u8]) -> impl Iterator<Item = (char, &[u8])> {
    bytes.utf8_chunks().flat_map(|part| {
        let (valid, invalid) = (part.valid(), part.invalid());
        let good = valid
            .char_indices()
            .map(|(at, c)| (c, &valid.as_bytes()[at..at + c.len_utf8()]));
        let bad = invalid
            .chunks(1)
            .map(|byte| (char::REPLACEMENT_CHARACTER, byte));
        good.chain(bad)
    })
}

/// Returns the first character with its bytes. Reads at most four bytes.
pub fn first(bytes: &[u8]) -> Option<(char, &[u8])> {
    runes(&bytes[..bytes.len().min(4)]).next()
}

/// Returns the last character with its bytes.
pub fn last(bytes: &[u8]) -> Option<(char, &[u8])> {
    let ends = (1..=bytes.len().min(4)).map(|count| &bytes[bytes.len() - count..]);
    let mut read =
        ends.filter_map(|end| Some((std::str::from_utf8(end).ok()?.chars().next()?, end)));
    let bad = || {
        Some((
            char::REPLACEMENT_CHARACTER,
            bytes.last_chunk::<1>()?.as_slice(),
        ))
    };
    read.next().or_else(bad)
}

/// Returns the number of characters.
pub fn count(bytes: &[u8]) -> usize {
    bytes
        .utf8_chunks()
        .map(|part| part.valid().chars().count() + part.invalid().len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_bad_byte_is_a_character_of_its_own() {
        for (bytes, text) in [
            (&b"a\xffb"[..], "a\u{fffd}b"),
            // Incomplete characters, an overlong encoding, half of a surrogate pair, and a
            // code point above the maximum.
            (b"\xe2\x82", "\u{fffd}\u{fffd}"),
            (b"\xf0\x90\x8da", "\u{fffd}\u{fffd}\u{fffd}a"),
            (b"\xc0\xaf", "\u{fffd}\u{fffd}"),
            (b"\xed\xa0\x80", "\u{fffd}\u{fffd}\u{fffd}"),
            (b"\xf4\x90\x80\x80", "\u{fffd}\u{fffd}\u{fffd}\u{fffd}"),
            (b"\xc3\xa9\xa9", "\u{e9}\u{fffd}"),
        ] {
            assert_eq!(shown(bytes), text);
            assert_eq!(count(bytes), text.chars().count());
            let read: String = runes(bytes).map(|(c, _)| c).collect();
            assert_eq!(read, text);
            let whole: Vec<u8> = runes(bytes).flat_map(|(_, own)| own.to_vec()).collect();
            assert_eq!(whole, bytes);
            let mut left = bytes;
            for c in text.chars().rev() {
                let (read, own) = last(left).expect("a character is left");
                assert_eq!(read, c);
                left = &left[..left.len() - own.len()];
            }
            assert_eq!(last(left), None);
        }
    }
}
