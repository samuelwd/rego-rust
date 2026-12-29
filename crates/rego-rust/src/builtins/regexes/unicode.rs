//! Classes of characters by Go's names, `\p{Greek}` and the like, for the crate.

use super::names::{CHANGES, NAMES, PAIRS};
use super::syntax::range;
use std::fmt::Write as _;

/// Writes the class of this name and answers the crate's name for it, or
/// `None` when Go has no such class.
pub fn write(name: &str, not: bool, fold: bool, out: &mut String) -> Option<&'static str> {
    // Go looks a name up without its case, spaces, `-` and `_`.
    let plain: String = name
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let (not, class) = match plain.as_str() {
        "any" => (not, "\\x00-\\x{10FFFF}"),
        "ascii" => (not, "\\x00-\\x7F"),
        "assigned" => (!not, "gc=Cn"),
        plain => match NAMES.binary_search_by(|(name, _)| (*name).cmp(plain)) {
            Ok(at) => (not, NAMES[at].1),
            Err(_) => return None,
        },
    };
    out.push('[');
    if not {
        out.push('^');
    }
    let change = CHANGES.binary_search_by(|(name, ..)| (*name).cmp(class));
    let (add, less) = match change {
        Ok(at) if fold => CHANGES[at].2,
        Ok(at) => CHANGES[at].1,
        Err(_) => ("", ""),
    };
    match class {
        // Halves of pairs, which no text has.
        "gc=Cs" => out.push_str("[^\\x00-\\x{10FFFF}]"),
        // Scripts that the crate does not know.
        "sc=Beria_Erfe" | "sc=Sidetic" | "sc=Tai_Yo" | "sc=Tolong_Siki" => {}
        ranges if ranges.starts_with('\\') => out.push_str(ranges),
        known => {
            let _ = write!(out, "\\p{{{known}}}");
        }
    }
    out.push_str(add);
    if !less.is_empty() {
        let _ = write!(out, "--[{less}]");
    }
    out.push(']');
    Some(class)
}

/// The most ranges that a class has, and about how many characters the crate
/// goes through to find their other cases, as it was measured. The large ones
/// have figures of their own.
pub fn extent(class: &str) -> (u32, u32) {
    match class {
        "gc=C" | "gc=Cn" => (750, 625),
        "gc=L" | "gc=Lo" => (700, 18_750),
        "gc=LC" | "gc=Ll" | "gc=Lu" => (700, 3_750),
        "gc=M" | "gc=Mn" => (350, 312),
        "\\x00-\\x7F" => (1, 128),
        ranges if ranges.starts_with('\\') => (1, 0x8_0000),
        _ => (250, 1_875),
    }
}

/// Large ranges without a character that has another case. The crate does not go
/// through a range within one.
const CASELESS: [(u32, u32); 4] = [
    (0x2d2e, 0xa63f),
    (0xabc0, 0xfaff),
    (0xfb07, 0xff20),
    (0x1_e944, 0x10_ffff),
];

/// How many characters of a range the crate goes through to find their other
/// cases.
pub fn folding(low: u32, high: u32) -> u32 {
    let within = |(from, to): &(u32, u32)| (*from <= low) && (high <= *to);
    match CASELESS.iter().any(within) {
        true => 0,
        false => high - low + 1,
    }
}

/// The other case of a character, when Go knows it and the crate does not.
pub fn partner(c: u32) -> Option<u32> {
    PAIRS.iter().find_map(|(one, other)| match c {
        c if c == *one => Some(*other),
        c if c == *other => Some(*one),
        _ => None,
    })
}

/// Writes the other cases of a range's characters that the crate does not know.
pub fn partners(low: u32, high: u32, out: &mut String) {
    let within = |c: &u32| (low..=high).contains(c);
    for (one, other) in PAIRS {
        if within(one) {
            range(*other, *other, out);
        }
        if within(other) {
            range(*one, *one, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_character_of_the_caseless_ranges_has_another_case() {
        for (low, high) in CASELESS {
            let mut class = String::new();
            range(low, high, &mut class);
            let folded = regex::Regex::new(&format!("(?i)[{class}]")).expect("a class");
            let mut others = ('\0'..=char::MAX).filter(|c| !(low..=high).contains(&u32::from(*c)));
            assert_eq!(
                others.find(|c| folded.is_match(c.encode_utf8(&mut [0; 4]))),
                None
            );
        }
    }

    /// A `regex` crate with a newer Unicode knows more by itself: `names.rs` is
    /// to be written anew then, by `examples/names/main.rs`.
    #[test]
    fn the_changes_are_those_of_this_version_of_the_crate() {
        let knows = |class: &str| regex::Regex::new(class).is_ok();
        assert!(!knows("\\p{sc=Beria_Erfe}"));
        for (name, class) in NAMES {
            let mut out = String::new();
            assert_eq!(write(name, false, false, &mut out), Some(*class));
            assert!(knows(&out), "{class}: {out}");
        }
        for (one, other) in PAIRS {
            assert!(!knows("a") || partner(*one) == Some(*other));
            let both = format!("^(?i:\\x{{{one:X}}})$");
            let other = char::from_u32(*other).unwrap_or('a').to_string();
            assert!(!regex::Regex::new(&both).is_ok_and(|r| r.is_match(&other)));
        }
    }
}
