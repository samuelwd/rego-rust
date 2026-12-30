//! Parses a pattern as Go 1.27's `regexp/syntax` does, and rewrites it for the
//! `regex` crate.
//! <https://pkg.go.dev/regexp/syntax>
//!
//! The two syntaxes look alike, but differ in meaning in many places. A pattern is
//! therefore never passed to the crate unchanged. It is parsed completely, by
//! Go's rules and with Go's error messages, and written again using only forms
//! that mean the same to the crate: characters by their number, classes as
//! ranges, groups without names, and flags that apply only to the part they
//! belong to.

use super::unicode;
use std::fmt::Write as _;

/// The highest repetition count that Go accepts. The counts of nested
/// repetitions are multiplied.
const MAX_REPEAT: u64 = 1000;
/// The largest height of a pattern's syntax tree in Go.
const MAX_HEIGHT: usize = 1000;
/// The largest number of instructions of a pattern in Go.
const MAX_SIZE: u64 = 128 * 1024 * 1024 / 40;

/// The flags that apply at a position in a pattern.
#[derive(Clone, Copy, Default)]
struct Flags {
    fold: bool,
    lines: bool,
    all: bool,
    lazy: bool,
}

/// A pattern rewritten for the crate, and its properties.
pub struct Written {
    pub text: String,
    /// Whether the text contains the capturing groups.
    pub groups: bool,
    /// The name of each group, by its number. The first entry is for the whole
    /// match.
    pub names: Vec<Option<Box<str>>>,
    /// The approximate number of instructions, as Go counts them.
    pub size: u64,
    /// The height of the syntax tree.
    pub height: usize,
    /// The largest number of bytes that can follow a match before it is certain
    /// where the match ends, or `None` if there is no limit.
    pub ahead: Option<u64>,
    /// Whether the pattern uses Go's ASCII `\B` assertion, which requires
    /// the crate's byte-oriented regular expressions.
    pub bytes: bool,
    /// Whether the pattern contains a `\p{LC}` under `(?i)`. Go doesn't match
    /// U+0345 there, although the class contains another case of that
    /// character. The crate can't express this.
    pub cased: bool,
    /// The cost for the crate to parse the pattern.
    pub cost: Cost,
}

/// The measured cost for the crate to parse a pattern. The crate limits the
/// size of a compiled pattern, but neither the memory nor the time for parsing.
#[derive(Clone, Copy, Default)]
pub struct Cost {
    /// The largest size of the syntax tree in bytes, with every range of every
    /// class.
    pub held: u64,
    /// The steps to count each time the pattern is parsed.
    pub steps: u64,
}

impl Cost {
    /// Adds a part with so many bytes of text for the crate. The crate combines
    /// the first texts that the part can match with those of the part before.
    /// This costs more steps, unless the part is a single character (`alone`).
    pub fn part(&mut self, text: usize, alone: bool) {
        let text = text as u64;
        let own = if alone { 4 } else { 16 };
        self.held = self.held.saturating_add(330 + 60 * text);
        self.steps = self.steps.saturating_add(own + text / 2);
    }

    /// Adds a class with so many ranges. With `(?i)`, `characters` is the number of
    /// characters that the crate visits one by one.
    fn class(&mut self, ranges: u32, characters: u32, fold: bool) {
        let (ranges, characters) = (u64::from(ranges), u64::from(characters));
        let (twice, folded) = if fold { (2, characters / 8) } else { (1, 0) };
        self.held = self.held.saturating_add(ranges * 48 * twice);
        self.steps = self.steps.saturating_add(ranges / 4 + folded);
    }
}

/// The reason why a pattern can't be used.
#[derive(Debug)]
pub enum Fault {
    /// Go refuses the pattern too, with this message.
    Go(String),
    /// The syntax tree would exceed a limit.
    Large,
}

impl From<String> for Fault {
    fn from(message: String) -> Fault {
        Fault::Go(message)
    }
}

impl Written {
    /// Makes a pattern from text that is already written for the crate and is
    /// used only to check for a match.
    pub fn done(text: String, cost: Cost, size: usize, height: usize) -> Written {
        Written {
            text,
            groups: false,
            names: vec![None],
            size: size as u64,
            height,
            ahead: None,
            bytes: false,
            cased: false,
            cost,
        }
    }
}

/// How a part's text binds. This determines whether the text needs a group
/// around it before other text or a repetition is added.
#[derive(Clone, Copy, PartialEq)]
enum Hold {
    One,
    Row,
    Choice,
}

/// A part of a pattern, rewritten for the crate.
struct Part {
    text: String,
    hold: Hold,
    /// Whether the crate's `i` flag must be set for the part.
    fold: bool,
    size: u64,
    height: usize,
    /// The product of the nested repetition counts.
    times: u64,
    /// Whether the part can match the empty text.
    empty: bool,
    /// An upper bound on the match length in bytes, or `None` if no bound
    /// is known.
    longest: Option<u64>,
    /// The largest number of bytes from any position in the part to a position
    /// where a match can end, or where no match is possible anymore. `None` if
    /// there is no limit.
    ahead: Option<u64>,
}

impl Part {
    /// Makes a part that matches one character.
    fn one(text: impl Into<String>, fold: bool) -> Part {
        Part {
            text: text.into(),
            hold: Hold::One,
            fold,
            size: 1,
            height: 1,
            times: 1,
            empty: false,
            longest: Some(4),
            ahead: Some(4),
        }
    }

    /// Makes a part that matches a position and no characters, such as the start
    /// of the text.
    fn place(text: &str) -> Part {
        Part {
            longest: Some(0),
            ahead: Some(0),
            ..Part::one(text, false)
        }
    }

    /// Makes an empty part, to which others are added.
    fn none(hold: Hold, size: u64) -> Part {
        Part {
            hold,
            size,
            ..Part::place("")
        }
    }

    /// Returns the text, in a group if one is needed before the text is joined
    /// with others or, if `repeated` is true, before a repetition is appended.
    fn closed(&mut self, repeated: bool) -> &mut String {
        if self.fold {
            self.wrap("(?i:");
        } else if self.hold == Hold::Choice || (repeated && self.hold == Hold::Row) {
            self.wrap("(?:");
        }
        &mut self.text
    }

    fn wrap(&mut self, open: &str) {
        self.text.insert_str(0, open);
        self.text.push(')');
        (self.hold, self.fold) = (Hold::One, false);
    }

    /// Adds the size, height, and repetitions of a part inside this one.
    fn add(&mut self, below: &Part) {
        self.size += below.size;
        self.height = self.height.max(below.height + 1);
        self.times = self.times.max(below.times);
    }
}

/// An open group: the choices before the last `|`, and the parts after it.
struct Open {
    captures: bool,
    /// The flags before the group. They apply again after the group.
    flags: Flags,
    choices: Vec<Part>,
    row: Vec<Part>,
}

struct Reader<'p> {
    /// Whether the text for the crate contains the capturing groups.
    groups: bool,
    all: &'p str,
    /// The text that is still to be parsed.
    rest: &'p str,
    flags: Flags,
    open: Vec<Open>,
    names: Vec<Option<Box<str>>>,
    bytes: bool,
    cased: bool,
    cost: Cost,
}

/// Parses a pattern in Go's syntax. Its syntax tree may take `most` bytes. If `groups`
/// is false, the text for the crate contains no capturing groups.
///
/// # Errors
///
/// Returns Go's message if Go refuses the pattern, or [`Fault::Large`] if the pattern
/// exceeds a limit.
pub fn read(pattern: &str, groups: bool, most: u64) -> Result<Written, Fault> {
    let mut reader = Reader {
        groups,
        all: pattern,
        rest: pattern,
        flags: Flags::default(),
        open: Vec::new(),
        names: vec![None],
        bytes: false,
        cased: false,
        cost: Cost::default(),
    };
    reader.start(false);
    // The text from the last repetition on, if a repetition was the last thing
    // parsed.
    let mut last: Option<&str> = None;
    while let Some(c) = reader.rest.chars().next() {
        let before = reader.rest;
        let repeated = reader.next(c, last)?;
        last = repeated.then_some(before);
        if reader.cost.held > most {
            return Err(Fault::Large);
        }
    }
    let mut whole = reader.end()?;
    if !reader.open.is_empty() {
        return Err(fault("missing closing )", pattern).into());
    }
    Ok(Written {
        size: whole.size,
        height: whole.height,
        ahead: whole.ahead,
        text: std::mem::take(whole.closed(false)),
        groups: reader.groups,
        names: reader.names,
        bytes: reader.bytes,
        cased: reader.cased,
        cost: reader.cost,
    })
}

fn fault(what: &str, at: &str) -> String {
    format!("error parsing regexp: {what}: `{at}`")
}

/// Returns the text between two positions.
fn between<'p>(before: &'p str, after: &str) -> &'p str {
    &before[..before.len() - after.len()]
}

const CLASS: &str = "invalid character class range";
const ESCAPE: &str = "invalid escape sequence";
const REPEAT: &str = "invalid repeat count";

impl<'p> Reader<'p> {
    fn start(&mut self, captures: bool) {
        self.open.push(Open {
            captures,
            flags: self.flags,
            choices: Vec::new(),
            row: Vec::new(),
        });
    }

    /// Adds a part, and counts the cost of its whole text.
    fn push(&mut self, part: Part) {
        self.cost.part(part.text.len(), false);
        self.put(part);
    }

    /// Adds a part that is made of others. The cost of their texts is already
    /// counted.
    fn made(&mut self, part: Part) {
        self.cost.part(0, false);
        self.put(part);
    }

    fn put(&mut self, part: Part) {
        if let Some(open) = self.open.last_mut() {
            open.row.push(part);
        }
    }

    /// Parses the next element, and returns whether it was a repetition.
    fn next(&mut self, c: char, last: Option<&'p str>) -> Result<bool, Fault> {
        let before = self.rest;
        self.rest = &before[c.len_utf8()..];
        match c {
            '(' if self.rest.starts_with('?') => self.group(before)?,
            '(' => {
                self.names.push(None);
                self.start(true);
            }
            '|' => {
                if let Some(open) = self.open.last_mut() {
                    if open.row.is_empty() {
                        // The empty choice is written as `(?:)`, with a `|`
                        // after it.
                        self.cost.part(5, false);
                    }
                    let row = in_a_row(std::mem::take(&mut open.row));
                    open.choices.push(row);
                }
            }
            ')' => {
                if self.open.len() < 2 {
                    return Err(fault("unexpected )", self.all).into());
                }
                let part = self.end()?;
                self.made(part);
            }
            '^' if self.flags.lines => self.push(Part::place("(?m:^)")),
            '^' => self.push(Part::place("\\A")),
            '$' if self.flags.lines => self.push(Part::place("(?m:$)")),
            '$' => self.push(Part::place("\\z")),
            '.' if self.flags.all => self.push(Part::one("(?s:.)", false)),
            '.' => self.push(Part::one(".", false)),
            '[' => self.class(before)?,
            '*' | '+' | '?' => {
                let (least, most) = match c {
                    '*' => (0, None),
                    '+' => (1, None),
                    _ => (0, Some(1)),
                };
                self.repeat(c, (least, most), before, last)?;
                return Ok(true);
            }
            '{' => {
                let Some((least, most, after)) = counts(before) else {
                    self.literal('{');
                    return Ok(false);
                };
                self.rest = after;
                if least > MAX_REPEAT || most.is_some_and(|m| m > MAX_REPEAT || m < least) {
                    return Err(fault(REPEAT, between(before, after)).into());
                }
                self.repeat(c, (least, most), before, last)?;
                return Ok(true);
            }
            '\\' => self.escape(before)?,
            c => self.literal(c),
        }
        Ok(false)
    }

    fn literal(&mut self, c: char) {
        let mut text = String::new();
        let mut fold = self.flags.fold && (c.is_ascii_alphabetic() || !c.is_ascii());
        if let Some(other) = unicode::partner(u32::from(c)).filter(|_| fold) {
            text.push('[');
            code(u32::from(c), &mut text);
            code(other, &mut text);
            text.push(']');
            fold = false;
        } else if c.is_ascii_alphanumeric() || c == ' ' {
            text.push(c);
        } else {
            code(u32::from(c), &mut text);
        }
        self.cost.part(text.len(), true);
        self.put(Part::one(text, fold));
    }

    /// Ends the innermost group, or the whole pattern.
    fn end(&mut self) -> Result<Part, Fault> {
        let Some(mut open) = self.open.pop() else {
            return Err(fault("unexpected )", self.all).into());
        };
        self.flags = open.flags;
        open.choices.push(in_a_row(open.row));
        let mut part = one_of(open.choices);
        if open.captures {
            (part.size, part.height) = (part.size + 2, part.height + 1);
            if part.fold {
                part.wrap("(?i:");
            }
            part.wrap(if self.groups { "(" } else { "(?:" });
        }
        self.within(&part)?;
        Ok(part)
    }

    /// Ends the evaluation if the part exceeds one of Go's limits. Go first
    /// factors out common prefixes of the choices and measures the rest, so Go
    /// may still accept the pattern. A failed match could therefore be a wrong
    /// answer.
    fn within(&self, part: &Part) -> Result<(), Fault> {
        if part.size > MAX_SIZE || part.height > MAX_HEIGHT {
            return Err(Fault::Large);
        }
        Ok(())
    }

    fn repeat(
        &mut self,
        c: char,
        (least, most): (u64, Option<u64>),
        before: &'p str,
        last: Option<&'p str>,
    ) -> Result<(), Fault> {
        let mut lazy = self.flags.lazy;
        if let Some(after) = self.rest.strip_prefix('?') {
            self.rest = after;
            lazy = !lazy;
        }
        if let Some(last) = last {
            let what = "invalid nested repetition operator";
            return Err(fault(what, between(last, self.rest)).into());
        }
        let Some(mut part) = self.open.last_mut().and_then(|open| open.row.pop()) else {
            let what = "missing argument to repetition operator";
            return Err(fault(what, between(before, self.rest)).into());
        };
        let times = match most.unwrap_or(least) {
            _ if c != '{' => part.times,
            0 if most == Some(0) => 1,
            0 => part.times,
            most => most * part.times,
        };
        let size = match most {
            None if least == 0 => part.size + 2,
            None => part.size.saturating_mul(least) + 1,
            Some(most) => part.size.saturating_mul(most) + most - least,
        };
        let text = part.closed(true);
        let _ = match (c, most) {
            ('{', None) => write!(text, "{{{least},}}"),
            ('{', Some(most)) => write!(text, "{{{least},{most}}}"),
            _ => write!(text, "{c}"),
        };
        if lazy {
            text.push('?');
        }
        let text = std::mem::take(text);
        let longest = match (most, part.longest) {
            (Some(0), _) | (_, Some(0)) => Some(0),
            (Some(most), Some(longest)) => Some(most * longest),
            _ => None,
        };
        let made = Part {
            text,
            hold: Hold::Row,
            fold: false,
            size: size.max(1),
            height: part.height + 1,
            times,
            empty: least == 0 || part.empty,
            longest,
            // The match can end after `least` repetitions, and after each
            // further one. If at most one is required, a single repetition
            // determines the distance.
            ahead: match least {
                0 | 1 => part.ahead,
                _ => longest.or_else(|| Some(least * part.longest?)),
            },
        };
        self.within(&made)?;
        if c == '{' && most.unwrap_or(least) >= 2 && times > MAX_REPEAT {
            return Err(fault(REPEAT, between(before, self.rest)).into());
        }
        self.made(made);
        Ok(())
    }

    /// Parses `(?P<name>`, `(?<name>`, `(?i:`, or `(?i)`.
    fn group(&mut self, before: &'p str) -> Result<(), String> {
        let named = before
            .strip_prefix("(?P<")
            .or_else(|| before.strip_prefix("(?<"))
            .filter(|name| !name.is_empty());
        if let Some(name) = named {
            let what = "invalid named capture";
            let Some((name, after)) = name.split_once('>') else {
                return Err(fault(what, before));
            };
            let known = |c: char| c.is_ascii_alphanumeric() || c == '_';
            if name.is_empty() || !name.chars().all(known) {
                return Err(fault(what, between(before, after)));
            }
            self.names.push(Some(name.into()));
            self.start(true);
            self.rest = after;
            return Ok(());
        }
        let mut flags = self.flags;
        let (mut on, mut seen) = (true, false);
        let mut chars = before[2..].chars();
        while let Some(c) = chars.next() {
            let flag = match c {
                'i' => &mut flags.fold,
                'm' => &mut flags.lines,
                's' => &mut flags.all,
                'U' => &mut flags.lazy,
                '-' if on => {
                    (on, seen) = (false, false);
                    continue;
                }
                ':' | ')' if on || seen => {
                    if c == ':' {
                        self.start(false);
                    }
                    self.flags = flags;
                    self.rest = chars.as_str();
                    return Ok(());
                }
                _ => break,
            };
            *flag = on;
            seen = true;
        }
        let what = "invalid or unsupported Perl syntax";
        Err(fault(what, between(before, chars.as_str())))
    }

    /// Parses an escape outside a class.
    fn escape(&mut self, before: &'p str) -> Result<(), String> {
        let place = match before.as_bytes().get(1) {
            Some(b'A') => Some("\\A"),
            Some(b'z') => Some("\\z"),
            // Go's `\b` knows only ASCII letters, digits, and `_`.
            Some(b'b') => Some("(?-u:\\b)"),
            Some(b'B') => {
                self.bytes = true;
                Some("(?-u:\\B)")
            }
            Some(b'C') => return Err(fault(ESCAPE, "\\C")),
            Some(b'Q') => {
                let rest = &before[2..];
                let (plain, after) = rest.split_once("\\E").unwrap_or((rest, ""));
                plain.chars().for_each(|c| self.literal(c));
                self.rest = after;
                return Ok(());
            }
            _ => None,
        };
        if let Some(place) = place {
            self.push(Part::place(place));
            self.rest = &before[2..];
            return Ok(());
        }
        let mut class = String::new();
        if let Some(after) = self.known(before, &mut class)? {
            self.rest = after;
            self.push(Part::one(class, self.flags.fold));
            return Ok(());
        }
        let (c, after) = character(before)?;
        self.rest = after;
        match char::from_u32(c) {
            Some(c) => self.literal(c),
            // Half of a surrogate pair, which no text contains.
            None => self.push(Part::one(NOTHING, false)),
        }
        Ok(())
    }

    /// Parses a named class, `\pN` or `\d`, and writes it as a class of its
    /// own.
    fn known<'t>(&mut self, text: &'t str, out: &mut String) -> Result<Option<&'t str>, String> {
        let Some(second) = text.strip_prefix('\\').and_then(|t| t.chars().next()) else {
            return Ok(None);
        };
        let set = match second.to_ascii_lowercase() {
            'd' => "0-9",
            's' => "\\t\\n\\x0C\\r ",
            'w' => "0-9A-Za-z_",
            'p' => return self.named(text, out).map(Some),
            _ => return Ok(None),
        };
        let not = if second.is_ascii_uppercase() { "^" } else { "" };
        let _ = write!(out, "[{not}{set}]");
        Ok(Some(&text[2..]))
    }

    /// Parses `\pN`, `\p{Greek}`, or `\P{^Greek}`.
    fn named<'t>(&mut self, text: &'t str, out: &mut String) -> Result<&'t str, String> {
        let rest = &text[2..];
        let (mut name, after) = match rest.chars().next() {
            Some('{') => match rest[1..].split_once('}') {
                Some(found) => found,
                None => return Err(fault(CLASS, text)),
            },
            Some(c) => rest.split_at(c.len_utf8()),
            None => ("", ""),
        };
        let mut not = text.starts_with("\\P");
        if let Some(plain) = name.strip_prefix('^') {
            not = !not;
            name = plain;
        }
        match unicode::write(name, not, self.flags.fold, out) {
            None => return Err(fault(CLASS, between(text, after))),
            Some(class) => {
                self.cased |= self.flags.fold && class == "gc=LC";
                let (ranges, characters) = unicode::extent(class);
                self.cost.class(ranges, characters, self.flags.fold);
            }
        }
        Ok(after)
    }

    /// Parses a class in brackets, `[…]`.
    fn class(&mut self, whole: &'p str) -> Result<(), String> {
        let fold = self.flags.fold;
        let mut rest = &whole[1..];
        let mut out = String::from("[");
        if let Some(after) = rest.strip_prefix('^') {
            rest = after;
            out.push('^');
        }
        let mut first = true;
        while first || !rest.starts_with(']') {
            first = false;
            if let Some((name, after)) = rest.strip_prefix("[:").and_then(|r| r.split_once(":]")) {
                let plain = name.strip_prefix('^').unwrap_or(name);
                let Some(set) = posix(plain) else {
                    return Err(fault(CLASS, between(rest, after)));
                };
                let not = if name.starts_with('^') { "^" } else { "" };
                let _ = write!(out, "[{not}{set}]");
                rest = after;
                continue;
            }
            if let Some(after) = self.known(rest, &mut out)? {
                rest = after;
                continue;
            }
            let (low, mut after) = member(rest, whole)?;
            let mut high = low;
            let end = after.strip_prefix('-');
            if let Some(end) = end.filter(|end| !end.is_empty() && !end.starts_with(']')) {
                (high, after) = member(end, whole)?;
                if high < low {
                    return Err(fault(CLASS, between(rest, after)));
                }
            }
            range(low, high, &mut out);
            if fold {
                self.cost.class(1, unicode::folding(low, high), fold);
                unicode::partners(low, high, &mut out);
            }
            rest = after;
        }
        if matches!(out.as_str(), "[" | "[^") {
            out.push_str(NOTHING);
        }
        out.push(']');
        self.rest = &rest[1..];
        self.push(Part::one(out, fold));
        Ok(())
    }
}

/// A class that matches no character.
const NOTHING: &str = "[^\\x00-\\x{10FFFF}]";

fn in_a_row(mut parts: Vec<Part>) -> Part {
    if parts.len() == 1
        && let Some(part) = parts.pop()
    {
        return part;
    }
    let mut out = Part::none(Hold::Row, 0);
    out.empty = true;
    if parts.is_empty() {
        (out.text, out.hold, out.size) = ("(?:)".into(), Hold::One, 1);
        return out;
    }
    // Goes from the last part to the first. A part of unlimited length has a
    // limited `ahead` only if all parts after it can match the empty text.
    for part in parts.iter().rev() {
        out.add(part);
        let here = if part.longest.is_some() {
            part.longest
        } else {
            part.ahead.filter(|_| out.empty)
        };
        out.ahead = out.ahead.zip(here).map(|(a, b)| a.saturating_add(b));
        out.longest = out
            .longest
            .zip(part.longest)
            .map(|(a, b)| a.saturating_add(b));
        out.empty &= part.empty;
    }
    // Adjacent parts that need the `i` flag share one `(?i:`.
    let mut fold = false;
    for mut part in parts {
        if part.fold != fold {
            out.text.push_str(if part.fold { "(?i:" } else { ")" });
            fold = part.fold;
        }
        out.text
            .push_str(if fold { &part.text } else { part.closed(false) });
    }
    if fold {
        out.text.push(')');
    }
    out
}

fn one_of(mut parts: Vec<Part>) -> Part {
    if parts.len() == 1
        && let Some(part) = parts.pop()
    {
        return part;
    }
    let mut out = Part::none(Hold::Choice, parts.len() as u64 - 1);
    for (at, mut part) in parts.into_iter().enumerate() {
        out.add(&part);
        out.empty |= part.empty;
        out.longest = out.longest.zip(part.longest).map(|(a, b)| a.max(b));
        out.ahead = out.ahead.zip(part.ahead).map(|(a, b)| a.max(b));
        if at > 0 {
            out.text.push('|');
        }
        out.text.push_str(part.closed(false));
    }
    out
}

/// Writes a character by its number, which has no special meaning anywhere.
fn code(c: u32, out: &mut String) {
    let _ = write!(out, "\\x{{{c:X}}}");
}

/// Writes a range for a class, without surrogates, which no text contains.
pub fn range(low: u32, high: u32, out: &mut String) {
    for (low, high) in [(low, high.min(0xd7ff)), (low.max(0xe000), high)] {
        if low <= high {
            code(low, out);
            if low < high {
                out.push('-');
                code(high, out);
            }
        }
    }
}

/// Parses the counts of a repetition. Returns the lowest count, the highest
/// count if there is one, and the rest of the text. Returns `None` if the text
/// isn't a repetition, and the `{` is then a literal character.
fn counts(text: &str) -> Option<(u64, Option<u64>, &str)> {
    fn number(text: &str) -> Option<(u64, &str)> {
        let length = text.bytes().take_while(u8::is_ascii_digit).count();
        if length == 0 || (length > 1 && text.starts_with('0')) {
            return None;
        }
        let (digits, rest) = text.split_at(length);
        Some((digits.parse().unwrap_or(u64::MAX), rest))
    }
    let (least, rest) = number(&text[1..])?;
    let (most, rest) = match rest.strip_prefix(',') {
        None => (Some(least), rest),
        Some(rest) if rest.starts_with('}') => (None, rest),
        Some(rest) => {
            let (most, rest) = number(rest)?;
            (Some(most), rest)
        }
    };
    Some((least, most, rest.strip_prefix('}')?))
}

/// Parses one end of a range in a class.
fn member<'t>(text: &'t str, whole: &str) -> Result<(u32, &'t str), String> {
    match text.chars().next() {
        None => Err(fault("missing closing ]", whole)),
        Some('\\') => character(text),
        Some(c) => Ok((u32::from(c), &text[c.len_utf8()..])),
    }
}

/// Returns the character that an escape stands for, and the text after the
/// escape.
fn character(text: &str) -> Result<(u32, &str), String> {
    let mut chars = text[1..].chars();
    let Some(c) = chars.next() else {
        return Err(fault("trailing backslash at end of expression", ""));
    };
    let bad = |after: &str| Err(fault(ESCAPE, between(text, after)));
    let after = chars.as_str();
    let octal = |text: &str| text.chars().next().and_then(|c| c.to_digit(8));
    Ok(match c {
        // A single digit other than 0 would be a backreference, which RE2
        // doesn't support.
        '1'..='7' if octal(after).is_none() => return bad(after),
        '0'..='7' => {
            let (mut value, mut after) = (0, &text[1..]);
            for _ in 0..3 {
                let Some(digit) = octal(after) else { break };
                value = value * 8 + digit;
                after = &after[1..];
            }
            (value, after)
        }
        'x' => {
            let Some(c) = chars.next() else {
                return bad("");
            };
            if c != '{' {
                let low = chars.next().map(|c| c.to_digit(16));
                return match (c.to_digit(16), low) {
                    (Some(high), Some(Some(low))) => Ok((high * 16 + low, chars.as_str())),
                    _ => bad(chars.as_str()),
                };
            }
            let mut value = None;
            loop {
                match (chars.next(), value) {
                    (Some('}'), Some(value)) => break (value, chars.as_str()),
                    (Some(c), so_far) => {
                        let digit = c.to_digit(16);
                        let next = digit.map(|digit| so_far.unwrap_or(0) * 16 + digit);
                        match next.filter(|value| *value <= 0x10_ffff) {
                            Some(next) => value = Some(next),
                            None => return bad(chars.as_str()),
                        }
                    }
                    (None, _) => return bad(""),
                }
            }
        }
        'a' => (7, after),
        'f' => (12, after),
        'n' => (10, after),
        'r' => (13, after),
        't' => (9, after),
        'v' => (11, after),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => (u32::from(c), after),
        _ => return bad(after),
    })
}

/// Returns the characters of the class `[:name:]`.
fn posix(name: &str) -> Option<&'static str> {
    Some(match name {
        "alnum" => "0-9A-Za-z",
        "alpha" => "A-Za-z",
        "ascii" => "\\x00-\\x7F",
        "blank" => "\\t ",
        "cntrl" => "\\x00-\\x1F\\x7F",
        "digit" => "0-9",
        "graph" => "!-\\~",
        "lower" => "a-z",
        "print" => " -\\~",
        "punct" => "!-/:-@\\[-`\\{-\\~",
        "space" => "\\t-\\r ",
        "upper" => "A-Z",
        "word" => "0-9A-Za-z_",
        "xdigit" => "0-9A-Fa-f",
        _ => return None,
    })
}
