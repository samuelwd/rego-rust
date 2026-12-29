//! Writes `src/builtins/regexes/names.rs`: the names that Go's regular
//! expressions take for a class of characters, and where Go's Unicode differs
//! from the `regex` crate's.
//!
//! ```sh
//! go run crates/rego-rust/examples/names/unicode.go > .local/unicode.txt
//! cargo run -p rego-rust --example names < .local/unicode.txt > .local/names.rs
//! ```
//!
//! Run it with the version of Go that OPA is built with, and again when the
//! `regex` crate's Unicode changes: a test says so then.

use regex::Regex;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io::Read as _;

type Failure = Box<dyn Error>;
type Ranges = Vec<(u32, u32)>;

fn main() -> Result<(), Failure> {
    let mut given = String::new();
    std::io::stdin().read_to_string(&mut given)?;
    let all: String = (0..=0x10_ffff).filter_map(char::from_u32).collect();
    let mut version = "";
    let (mut names, mut changes) = (BTreeMap::new(), BTreeMap::new());
    let mut pairs = String::new();
    for line in given.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["version", number] => version = number,
            ["fold", pair] => {
                let (one, other) = read(pair)?[0];
                let regex = Regex::new(&format!("^(?i:\\x{{{one:X}}})$"))?;
                let other_text = char::from_u32(other).ok_or("half of a pair")?.to_string();
                if !regex.is_match(&other_text) {
                    writeln!(pairs, "    (0x{one:X}, 0x{other:X}),")?;
                }
            }
            [plain, name, go, folded] => {
                names.insert(plain, name);
                if !changes.contains_key(name) {
                    let plain = change(&all, &format!("\\p{{{name}}}+"), &read(go)?)?;
                    let folded = change(&all, &format!("(?i)\\p{{{name}}}+"), &read(folded)?)?;
                    changes.insert(name, [plain, folded]);
                }
            }
            _ => return Err(format!("not a line of unicode.go: {line}").into()),
        }
    }
    let mut rows = [String::new(), String::new()];
    for (plain, name) in names {
        writeln!(rows[0], "    (\"{plain}\", \"{name}\"),")?;
    }
    for (name, [plain, folded]) in changes {
        if plain != Default::default() || folded != Default::default() {
            writeln!(rows[1], "    (\"{name}\", {plain:?}, {folded:?}),")?;
        }
    }
    print!(
        "//! After Go's `unicode` package. Written by `examples/names/main.rs` from\n\
         //! Go's tables, Unicode {version}: change that, never this.\n\n\
         /// Each name of a class, as Go looks it up, and the crate's name.\n\
         pub static NAMES: &[(&str, &str)] = &[\n{}];\n\n\
         /// Where Go's class holds other characters than the crate's, whose Unicode\n\
         /// is older: what to add and what to take away, without `(?i)` and with it.\n\
         pub static CHANGES: &[(&str, Change, Change)] = &[\n{}];\n\n\
         type Change = (&'static str, &'static str);\n\n\
         /// Pairs that are one under `(?i)` in Go, and not in the crate.\n\
         pub static PAIRS: &[(u32, u32)] = &[\n{pairs}];\n",
        rows[0], rows[1]
    );
    Ok(())
}

fn read(ranges: &str) -> Result<Ranges, Failure> {
    let one = |range: &str| -> Result<(u32, u32), Failure> {
        let (low, high) = range.split_once('-').ok_or("no range")?;
        Ok((
            u32::from_str_radix(low, 16)?,
            u32::from_str_radix(high, 16)?,
        ))
    };
    ranges.split(',').map(one).collect()
}

/// What to add to the crate's class and what to take from it, as ranges of a
/// pattern.
fn change(all: &str, class: &str, go: &Ranges) -> Result<(String, String), Failure> {
    let mut ours = vec![false; 0x11_0000];
    // A class the crate does not know is empty.
    if let Ok(regex) = Regex::new(class) {
        for found in regex.find_iter(all) {
            found.as_str().chars().for_each(|c| ours[c as usize] = true);
        }
    }
    let mut theirs = vec![false; 0x11_0000];
    for (low, high) in go {
        theirs[*low as usize..=*high as usize].fill(true);
    }
    if class.starts_with("(?i)") {
        // U+0345 is not in Go's `(?i)\p{LC}`, though another case of it is. The
        // crate's `(?i)` takes all of them or none.
        for c in all.chars().map(|c| c as usize) {
            if !ours[c] || theirs[c] {
                continue;
            }
            let cases = Regex::new(&format!("(?i:\\x{{{c:X}}})"))?;
            if cases.find_iter(all).count() > 1 {
                theirs[c] = true;
            }
        }
    }
    Ok((only(&theirs, &ours)?, only(&ours, &theirs)?))
}

/// The characters that are in `one` and not in `other`.
fn only(one: &[bool], other: &[bool]) -> Result<String, Failure> {
    let mut out = String::new();
    let here = |c: u32| {
        let c = char::from_u32(c).map(|c| c as usize);
        c.is_some_and(|c| one[c] && !other[c])
    };
    let mut start = None;
    for c in 0..=0x11_0000 {
        match start {
            None if here(c) => start = Some(c),
            Some(from) if !here(c) => {
                write!(out, "\\x{{{from:X}}}")?;
                if c > from + 1 {
                    write!(out, "-\\x{{{:X}}}", c - 1)?;
                }
                start = None;
            }
            _ => {}
        }
    }
    Ok(out)
}
