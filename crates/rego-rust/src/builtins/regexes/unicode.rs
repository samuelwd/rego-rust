//! Character classes with Go's names, such as `\p{Greek}`, written for the `regex` crate.

use super::names::{CHANGES, NAMES, PAIRS};
use super::syntax::range;
use std::fmt::Write as _;

/// Writes the class with this name. Returns the crate's class or the ranges that
/// the written class is based on, from which the caller estimates the cost.
/// Returns `None` if Go has no such class.
pub fn write(name: &str, not: bool, fold: bool, out: &mut String) -> Option<&'static str> {
    // Go ignores case, spaces, `-`, and `_` in the name.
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
        // Surrogates, which no text contains.
        "gc=Cs" => out.push_str("[^\\x00-\\x{10FFFF}]"),
        // Scripts that the crate doesn't support.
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

/// Returns the largest number of ranges in a class, and the approximate number
/// of characters that the crate visits to find their other cases. Both are
/// measured. The large classes have their own numbers.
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

/// Large ranges in which no character has another case. The crate doesn't visit the
/// characters of a range inside one of these.
const CASELESS: [(u32, u32); 4] = [
    (0x2d2e, 0xa63f),
    (0xabc0, 0xfaff),
    (0xfb07, 0xff20),
    (0x1_e944, 0x10_ffff),
];

/// Returns how many characters of a range the crate visits to find their other
/// cases.
pub fn folding(low: u32, high: u32) -> u32 {
    let within = |(from, to): &(u32, u32)| (*from <= low) && (high <= *to);
    match CASELESS.iter().any(within) {
        true => 0,
        false => high - low + 1,
    }
}

/// Returns the other case of a character if Go has it and the crate doesn't.
pub fn partner(c: u32) -> Option<u32> {
    PAIRS.iter().find_map(|(one, other)| match c {
        c if c == *one => Some(*other),
        c if c == *other => Some(*one),
        _ => None,
    })
}

/// Writes the other cases that the crate doesn't have for the characters of a
/// range.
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

    /// If this test fails, the `regex` crate probably has a newer version of
    /// Unicode. Regenerate `names.rs` with `examples/names/main.rs` then.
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
