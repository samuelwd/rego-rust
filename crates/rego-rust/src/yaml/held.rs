//! What `saphyr-parser` 0.4 holds at once, by its `scanner.rs`. Whatever is in brackets may
//! be the key of a map, so it reads on until the brackets are closed, and holds all tokens
//! up to there in one queue.

/// What a token takes: a kind with a text, and where it starts and ends.
const TOKEN: usize = 104;
/// A scalar without quotes: its text gets room for 128 bytes after the first letter, and
/// twice as much for a second word.
const SCALAR: usize = 129;
/// A line of the text, in a list that doubles.
const LINE: usize = 2 * size_of::<&str>();

/// The most bytes that are held at once beside the text and the values.
pub(crate) fn held(text: &str) -> usize {
    let lines = text.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let lines = lines.saturating_mul(LINE);
    if !text.contains(['[', '{']) {
        return lines;
    }
    // A scalar comes after a mark, after a comment, or after a scalar in quotes, which has
    // two of them. Whatever stands in quotes or in a comment counts too.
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
            // With its two texts.
            b'!' => 4,
            // With its place in two maps.
            b'&' => 3,
            b',' | b'[' | b']' | b'{' | b'}' | b'?' | b'*' => 1,
            // A byte order mark.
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
    // A document's start or end is a token there too, and a scalar can follow.
    let is_marker = |line: &&[u8]| line.starts_with(b"---") || line.starts_with(b"...");
    let markers = text
        .as_bytes()
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .filter(is_marker)
        .count();
    tokens += quoted.div_ceil(2) + 2 * markers;
    scalars += quoted.div_ceil(2) + markers;
    // The queue doubles when it's full, and so do texts.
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
        let list = |unit: &str| held(&format!("[{}]", unit.repeat(1000)));
        // Two tokens and a scalar of one word, then of two. The crate gives a token 104 bytes and
        // the scalar 128.
        assert!(list("a,") >= 1000 * (2 * 104 + 128));
        assert!(list("a,") >= 2048 * TOKEN + 1000 * SCALAR);
        assert!(list("a b,") >= 2048 * TOKEN + 2000 * SCALAR);
        // Six tokens.
        assert!(list("a:,") >= 8192 * TOKEN);
        // A tag has two texts of its own, each with room for at least 8 bytes.
        assert!(list("! ,") >= 2048 * TOKEN + 1000 * 32);
        // An anchor has a name and a place in two maps, about 200 bytes beside three tokens.
        assert!(list("&a b,") >= 4096 * TOKEN + 1000 * (SCALAR + 200));
        assert!(list("a #\n") >= 1000 * (TOKEN + SCALAR));
        assert!(list("a\n---\n") >= 2048 * TOKEN + 1000 * SCALAR);
        // Ordinary text of 1 MB leaves most of 64 MiB for its values.
        let text = "- name: web\n  image: registry/web:1\n  args: []\n".repeat(20_000);
        assert!(held(&text) / 2 < 40 << 20, "{}", held(&text));
    }

    /// The reader's tokens in the brackets, by hand. More may be counted, and never fewer.
    #[test]
    fn what_a_list_in_brackets_holds_is_counted_before() {
        for (text, tokens) in [
            // `[`, the scalar, and `]`
            ("[a]", 3),
            // A map of its own has a start, a key, a value, and an end beside its texts.
            ("[a: b]", 8),
            ("{a: b, c}", 8),
            ("[\"a\", 'b']", 5),
            // Quotes in a scalar without quotes are a part of it.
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
