//! After Go 1.27's `regexp/syntax`: reads a pattern as Go does, and writes it
//! for the `regex` crate.
//! <https://pkg.go.dev/regexp/syntax>
//!
//! The two syntaxes look alike and mean other things in many places, so that a
//! pattern is never handed on as it stands. It is read whole, by Go's rules and
//! with Go's errors, and written anew in the few forms that mean the same to the
//! crate: characters by their number, classes as ranges, groups without names,
//! and no flag that reaches further than the part it stands at.

use super::unicode;
use std::fmt::Write as _;

/// The most a repetition may ask for in Go, nested ones multiplied.
const MAX_REPEAT: u64 = 1000;
/// How high Go lets the tree of a pattern grow.
const MAX_HEIGHT: usize = 1000;
/// How many instructions Go lets a pattern have.
const MAX_SIZE: u64 = 128 * 1024 * 1024 / 40;

/// Flags as they stand at one place of a pattern.
#[derive(Clone, Copy, Default)]
struct Flags {
    fold: bool,
    lines: bool,
    all: bool,
    lazy: bool,
}

/// A pattern for the crate, with what is known of it.
pub struct Written {
    pub text: String,
    /// Whether the text has the groups as such.
    pub groups: bool,
    /// Each group's name by its number, the first the whole match's.
    pub names: Vec<Option<Box<str>>>,
    /// About how many instructions it has, as Go counts them.
    pub size: u64,
    /// How high its tree is.
    pub height: usize,
    /// How many bytes can follow a match before it is certain where the match
    /// ends, when there is a most.
    pub ahead: Option<u64>,
    /// It has a `\B`, which the crate takes on bytes alone.
    pub bytes: bool,
    /// It has a `\p{LC}` under `(?i)`. Go leaves U+0345 out of that, though
    /// another case of it is in, which the crate cannot say.
    pub cased: bool,
    /// What the crate has to do with it before it compiles.
    pub cost: Cost,
}

/// What it takes the crate to read a pattern, as it was measured. The crate
/// limits what a pattern is compiled to, and neither this nor the time for it.
#[derive(Clone, Copy, Default)]
pub struct Cost {
    /// The most bytes that its tree takes, with every range of every class.
    pub held: u64,
    /// The steps to count each time it is read.
    pub steps: u64,
}

impl Cost {
    /// Adds a part, and so many bytes of text for the crate. It puts the first
    /// texts that can match beside those of the part before, but for a
    /// character by itself.
    pub fn part(&mut self, text: usize, alone: bool) {
        let text = text as u64;
        let own = if alone { 4 } else { 16 };
        self.held = self.held.saturating_add(330 + 60 * text);
        self.steps = self.steps.saturating_add(own + text / 2);
    }

    /// Adds a class with so many ranges, and with `(?i)` so many characters that
    /// the crate goes through one by one.
    fn class(&mut self, ranges: u32, characters: u32, fold: bool) {
        let (ranges, characters) = (u64::from(ranges), u64::from(characters));
        let (twice, folded) = if fold { (2, characters / 8) } else { (1, 0) };
        self.held = self.held.saturating_add(ranges * 48 * twice);
        self.steps = self.steps.saturating_add(ranges / 4 + folded);
    }
}

/// Why a pattern is not read.
#[derive(Debug)]
pub enum Fault {
    /// Go refuses it too, with this message.
    Go(String),
    /// Its tree would take more than it may.
    Large,
}

impl From<String> for Fault {
    fn from(message: String) -> Fault {
        Fault::Go(message)
    }
}

impl Written {
    /// One that is written for the crate already, and asked only whether it
    /// matches.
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

/// How a part's text holds together: whether more may be written before and
/// after it, and whether a repetition may.
#[derive(Clone, Copy, PartialEq)]
enum Hold {
    One,
    Row,
    Choice,
}

/// A part of a pattern, written.
struct Part {
    text: String,
    hold: Hold,
    /// The crate's `i` is to be on around it.
    fold: bool,
    size: u64,
    height: usize,
    /// The product of the repetitions in it.
    times: u64,
    /// Whether nothing at all is enough for it.
    empty: bool,
    /// The most bytes it takes, when there is a most.
    longest: Option<u64>,
    /// The most bytes from any place in it to where it can end, or cannot match
    /// any more.
    ahead: Option<u64>,
}

impl Part {
    /// What stands for one character.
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

    /// What stands for a place between two characters.
    fn place(text: &str) -> Part {
        Part {
            longest: Some(0),
            ahead: Some(0),
            ..Part::one(text, false)
        }
    }

    /// Nothing yet, to which others are added.
    fn none(hold: Hold, size: u64) -> Part {
        Part {
            hold,
            size,
            ..Part::place("")
        }
    }

    /// The text to be put in a row with others, or before a repetition.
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

    /// Counts a part that is below this one.
    fn add(&mut self, below: &Part) {
        self.size += below.size;
        self.height = self.height.max(below.height + 1);
        self.times = self.times.max(below.times);
    }
}

/// A group that is open: the choices before the last `|`, and what is after it.
struct Open {
    captures: bool,
    /// The flags before it, which hold again after it.
    flags: Flags,
    choices: Vec<Part>,
    row: Vec<Part>,
}

struct Reader<'p> {
    /// Whether the text for the crate has the groups as such.
    groups: bool,
    all: &'p str,
    /// What is still to be read.
    rest: &'p str,
    flags: Flags,
    open: Vec<Open>,
    names: Vec<Option<Box<str>>>,
    bytes: bool,
    cased: bool,
    cost: Cost,
}

/// Reads a pattern in Go's syntax, whose tree may take so many bytes. Without `groups`,
/// the text for the crate has none that keeps its place.
///
/// # Errors
/// With Go's message, when Go refuses the pattern.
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
    // Where the last repetition began, when it was the last thing read.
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

/// What was read between two places.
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

    /// Adds one that is read, with its whole text.
    fn push(&mut self, part: Part) {
        self.cost.part(part.text.len(), false);
        self.put(part);
    }

    /// Adds one that is made of others, whose texts are counted.
    fn made(&mut self, part: Part) {
        self.cost.part(0, false);
        self.put(part);
    }

    fn put(&mut self, part: Part) {
        if let Some(open) = self.open.last_mut() {
            open.row.push(part);
        }
    }

    /// Reads one thing, and tells whether it was a repetition.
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
                        // It is written `(?:)`, and a `|` after it.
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

    /// What is over one of Go's limits by this count ends the evaluation. Go
    /// first joins what the choices begin with, and measures what is left, so
    /// it may take the pattern: to say that it doesn't match would be a guess.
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
            // It can end after the least of them, and then after each.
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

    /// `(?P<name>`, `(?<name>`, `(?i:` or `(?i)`.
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

    /// A `\` outside a class.
    fn escape(&mut self, before: &'p str) -> Result<(), String> {
        let place = match before.as_bytes().get(1) {
            Some(b'A') => Some("\\A"),
            Some(b'z') => Some("\\z"),
            // Go's words are ASCII's.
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
            // Half of a pair, which no text has.
            None => self.push(Part::one(NOTHING, false)),
        }
        Ok(())
    }

    /// A class with a name, `\pN` or `\d`, written as a class of its own.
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

    /// `\pN`, `\p{Greek}`, `\P{^Greek}`.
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

    /// `[…]`.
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

/// A class that no character is in.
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
    // From the last to the first: one without an end can only be left where
    // nothing more is needed.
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
    // Those of a kind share one `(?i:`.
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

/// A character by its number, which means itself everywhere.
fn code(c: u32, out: &mut String) {
    let _ = write!(out, "\\x{{{c:X}}}");
}

/// A range for a class, without the halves of pairs, which no text has.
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

/// The least and the most of a repetition, if it has a most, and what follows
/// it. `None` is no repetition, and the `{` a character.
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

/// One end of a range in a class.
fn member<'t>(text: &'t str, whole: &str) -> Result<(u32, &'t str), String> {
    match text.chars().next() {
        None => Err(fault("missing closing ]", whole)),
        Some('\\') => character(text),
        Some(c) => Ok((u32::from(c), &text[c.len_utf8()..])),
    }
}

/// The character that an escape stands for.
fn character(text: &str) -> Result<(u32, &str), String> {
    let mut chars = text[1..].chars();
    let Some(c) = chars.next() else {
        return Err(fault("trailing backslash at end of expression", ""));
    };
    let bad = |after: &str| Err(fault(ESCAPE, between(text, after)));
    let after = chars.as_str();
    let octal = |text: &str| text.chars().next().and_then(|c| c.to_digit(8));
    Ok(match c {
        // One digit that is no 0 refers back to a group, which RE2 has not.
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

/// The members of a `[:name:]`.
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
