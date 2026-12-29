//! Strings that may not be UTF-8, read as Go reads them: a byte that is part of
//! no character is U+FFFD, each by itself.
//! <https://go.dev/ref/spec#For_range>

use std::borrow::Cow;

/// The bytes as text, with U+FFFD in place of each that is part of no character.
/// Not `from_utf8_lossy`, which puts one in place of up to three.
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

/// The characters with the bytes of each.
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

/// The first character with its bytes, whatever follows it.
pub fn first(bytes: &[u8]) -> Option<(char, &[u8])> {
    runes(&bytes[..bytes.len().min(4)]).next()
}

/// The last character with its bytes.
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

/// How many characters there are.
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
            // A cut character, an overlong form, half of a surrogate pair and
            // a character past the last one.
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
