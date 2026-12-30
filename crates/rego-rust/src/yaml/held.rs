//! Estimates how much memory `saphyr-parser` 0.4 holds at once, based on its `scanner.rs`. A
//! list or map in brackets can be the key of a map, so the scanner reads until the brackets are
//! closed, and holds all tokens up to there in one queue.

/// The bytes of a token: its kind with a text, and its start and end.
const TOKEN: usize = 104;
/// The bytes of an unquoted scalar. Its text gets space for 128 bytes after the first letter,
/// and twice as much for a second word.
const SCALAR: usize = 129;
/// The bytes of a line of the text, in a list that doubles its space when it is full.
const LINE: usize = 2 * size_of::<&str>();

/// Returns the most bytes that the parser holds at once, in addition to the text and the
/// values.
pub(crate) fn held(text: &str) -> usize {
    let mut lines = 1;
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        // A `\r` alone also ends a line. Of a `\r\n`, only the `\n` counts.
        lines += usize::from(byte == b'\n' || byte == b'\r' && bytes.peek() != Some(&b'\n'));
    }
    let lines = lines.saturating_mul(LINE);
    if !text.contains(['[', '{']) {
        return lines;
    }
    // A scalar comes after a mark, a comment, or a quoted scalar, which has two quotes.
    // Characters in quotes or in a comment are counted as if they were outside, so the result
    // may be too high but not too low.
    let (mut tokens, mut scalars, mut quoted, mut words) = (0_usize, 0_usize, 0_usize, 0_usize);
    let (mut before, mut is_apart) = (b',', false);
    for byte in text.bytes() {
        let marks = match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                is_apart = true;
                continue;
            }
            // The start of a map, its key, its value, and its end.
            b':' => 4,
            // The token, and its two texts.
            b'!' => 4,
            // The token, and its places in two maps.
            b'&' => 3,
            b',' | b'[' | b']' | b'{' | b'}' | b'?' | b'*' => 1,
            // The first byte of a byte order mark.
            0xEF => 1,
            _ => 0,
        };
        tokens += marks;
        if marks == 0 {
            match before {
                b'"' | b'\'' => quoted += 1,
                b',' | b'[' | b']' | b'{' | b'}' | b'?' | b'&' | b'*' | b':' | b'!' | b'#'
                | 0xEF => {
                    tokens += 1;
                    scalars += usize::from(!matches!(byte, b'"' | b'\''));
                }
                _ => words += usize::from(is_apart),
            }
        }
        (before, is_apart) = (byte, false);
    }
    // The start or end of a document is also a token in brackets, and a scalar can follow it.
    let is_marker = |line: &&[u8]| line.starts_with(b"---") || line.starts_with(b"...");
    let markers = text
        .as_bytes()
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .filter(is_marker)
        .count();
    tokens += quoted.div_ceil(2) + 2 * markers;
    scalars += quoted.div_ceil(2) + markers;
    // The queue and the texts double their space when they are full.
    let queue = tokens
        .checked_next_power_of_two()
        .map_or(usize::MAX, |room| room.saturating_mul(TOKEN));
    let texts = (scalars + words.min(scalars)) * SCALAR + 2 * text.len();
    queue.saturating_add(texts).saturating_add(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_in_brackets_counts() {
        assert_eq!(held("a: b\nc: d\n"), 3 * LINE);
        assert_eq!(held("a: b\r\nc: d\r\n"), 3 * LINE);
        for text in [
            "a: b\rc: d\r",
            "a: b\r\nc: d\r\n",
            "a: b\rc: d\r\n",
            "\r\r",
            "\r\r\n",
        ] {
            let lines = crate::yaml::lines(text).len();
            assert!(held(text) >= lines * LINE, "{text:?}");
        }
        let list = |unit: &str| held(&format!("[{}]", unit.repeat(1000)));
        // Two tokens and a scalar: first with one word, then with two. The crate uses 104 bytes
        // for a token and 128 for the scalar.
        assert!(list("a,") >= 1000 * (2 * 104 + 128));
        assert!(list("a,") >= 2048 * TOKEN + 1000 * SCALAR);
        assert!(list("a b,") >= 2048 * TOKEN + 2000 * SCALAR);
        // Six tokens.
        assert!(list("a:,") >= 8192 * TOKEN);
        // A tag has two texts of its own, each with space for at least 8 bytes.
        assert!(list("! ,") >= 2048 * TOKEN + 1000 * 32);
        // An anchor has a name and places in two maps, about 200 bytes in addition to three
        // tokens.
        assert!(list("&a b,") >= 4096 * TOKEN + 1000 * (SCALAR + 200));
        assert!(list("a #\n") >= 1000 * (TOKEN + SCALAR));
        assert!(list("a\n---\n") >= 2048 * TOKEN + 1000 * SCALAR);
        // For about 1 MB of ordinary text, the parser's charge must stay below 40 MiB
        // of a 64 MiB budget.
        let text = "- name: web\n  image: registry/web:1\n  args: []\n".repeat(20_000);
        assert!(held(&text) / 2 < 40 << 20, "{}", held(&text));
    }

    /// The numbers of tokens are counted by hand from what the parser reads in the brackets.
    /// The estimate of `held` must have room for at least that many.
    #[test]
    fn what_a_list_in_brackets_holds_is_counted_before() {
        for (text, tokens) in [
            // `[`, the scalar, and `]`
            ("[a]", 3),
            // A map without braces has a start, a key, a value, and an end, in addition to its
            // texts.
            ("[a: b]", 8),
            ("{a: b, c}", 8),
            ("[\"a\", 'b']", 5),
            // Quotes inside an unquoted scalar are part of it.
            ("[\"\"a\"\"a]", 4),
            ("[\"\" \"\" \"\"]", 5),
            ("[&a b, *a, !c d]", 10),
            ("[? a]", 4),
            ("[\n :\n, : ]", 9),
            ("[[], {}]", 7),
        ] {
            let counted = held(text) / TOKEN;
            assert!(counted >= tokens, "{text}: {counted} of {tokens}");
        }
    }
}
