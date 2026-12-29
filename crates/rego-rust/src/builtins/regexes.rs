//! Regular expressions in Go's RE2 syntax, on the `regex` crate, which like
//! RE2 looks for one match in time linear in the text.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/regex>
//! <https://pkg.go.dev/regexp>
//!
//! `syntax.rs` reads a pattern and writes it for the crate. What Go would run
//! and the crate cannot ends the evaluation: undefined would be another answer.

#[rustfmt::skip]
mod names;
pub mod syntax;
mod unicode;

use super::raw::bytes;
use super::{Context, Failure, Out, text, whole};
use crate::error::{EvalCode, Fault};
use crate::runes;
use crate::value::Value;
use std::borrow::Cow;
use std::sync::{Arc, LazyLock};
use syntax::Written;

/// What a compiled pattern is kept under. A caller may choose any of these
/// texts, so each stays by itself: joined, one could be taken for another.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Regex {
        pattern: Box<str>,
        groups: bool,
        /// Whether it has the limit `CACHE`.
        is_kept: bool,
    },
    Glob {
        delimiters: Box<str>,
        pattern: Box<str>,
    },
}

/// A compiled pattern.
#[derive(Clone, Debug)]
pub struct Pattern {
    kind: Kind,
    /// Whether it finds the places of its groups.
    groups: bool,
    /// Each group's name by its number, the first the whole match's.
    names: Arc<[Option<Box<str>>]>,
    /// About how many instructions it has.
    size: u64,
    /// How many bytes after a match can be read to be sure of its end.
    ahead: Option<u64>,
    /// About how many bytes it takes.
    pub weight: u64,
    /// Whether the limit on its caches is `CACHE`, and not that of the crate, 2 MiB.
    #[cfg_attr(
        not(feature = "json-schema"),
        allow(dead_code, reason = "only schemas keep patterns so")
    )]
    has_small_caches: bool,
}

/// The limit on the states that a search keeps for each direction, for patterns that are
/// kept with them. Those of a class such as `\w` take 34 KiB.
const CACHE: usize = 64 << 10;

#[derive(Clone, Debug)]
enum Kind {
    Text(regex::Regex),
    /// The crate takes an ASCII `\B` on bytes alone. The pattern then begins
    /// with what is true between two characters, and nowhere else.
    Bytes(regex::bytes::Regex),
}

/// The places of a match's groups, `None` for one that took no part.
type Places = [Option<(usize, usize)>];

impl Kind {
    fn is_match(&self, text: &str) -> bool {
        match self {
            Kind::Text(regex) => regex.is_match(text),
            Kind::Bytes(regex) => regex.is_match(text.as_bytes()),
        }
    }

    fn locations(&self) -> Locations {
        match self {
            Kind::Text(regex) => Locations::Text(regex.capture_locations()),
            Kind::Bytes(regex) => Locations::Bytes(regex.capture_locations()),
        }
    }

    /// Finds the first match from a place on, and tells whether there is one.
    fn search(
        &self,
        text: &str,
        at: usize,
        groups: bool,
        read: &mut Locations,
        places: &mut Places,
    ) -> bool {
        match (self, read) {
            (Kind::Text(regex), _) if !groups => {
                let found = regex.find_at(text, at);
                places[0] = found.map(|m| (m.start(), m.end()));
            }
            (Kind::Bytes(regex), _) if !groups => {
                let found = regex.find_at(text.as_bytes(), at);
                places[0] = found.map(|m| (m.start(), m.end()));
            }
            (Kind::Text(regex), Locations::Text(read)) => {
                if regex.captures_read_at(read, text, at).is_none() {
                    return false;
                }
                let all = places.iter_mut().enumerate();
                all.for_each(|(group, place)| *place = read.get(group));
            }
            (Kind::Bytes(regex), Locations::Bytes(read)) => {
                if regex.captures_read_at(read, text.as_bytes(), at).is_none() {
                    return false;
                }
                let all = places.iter_mut().enumerate();
                all.for_each(|(group, place)| *place = read.get(group));
            }
            _ => return false,
        }
        places[0].is_some()
    }
}

impl Pattern {
    /// The same pattern without the caches of its searches, which the crate keeps with it,
    /// for each thread that has searched.
    #[cfg(feature = "json-schema")]
    pub fn once(&self) -> Pattern {
        self.clone()
    }

    /// The most that it takes with the caches of one thread, if it may be kept with them: the
    /// states of both directions, 256 KiB for a search in short texts without states, and
    /// what there is for each instruction.
    #[cfg(feature = "json-schema")]
    pub fn with_caches(&self) -> Option<u64> {
        let most = 2 * CACHE as u64 + (256 << 10) + self.weight;
        self.has_small_caches.then_some(most)
    }

    pub fn is_match(&self, context: &mut Context, text: &str) -> Result<bool, Fault> {
        let steps = self.scanning(text.len() as u64);
        context.tick(steps)?;
        if context.is_apart(steps) {
            context.room(text.len())?;
            let bytes = text.len() as u64 + self.searching();
            let (kind, text) = (self.kind.clone(), text.to_owned());
            return context.apart(bytes, move || kind.is_match(&text));
        }
        Ok(self.kind.is_match(text))
    }

    /// About what a search takes in memory: the crate's caches for both directions, of
    /// 2 MiB at most each, what it keeps for each instruction, and the table of groups.
    fn searching(&self) -> u64 {
        (4 << 20) + self.weight + self.table()
    }

    /// The most that the crate's table of groups takes: the places of all groups for each
    /// state, in two lists of 16 bytes for each place. A state takes 32 bytes of the size
    /// that a pattern may have when it is compiled, which is half of `weight`. So the table
    /// has that size once for each group.
    fn table(&self) -> u64 {
        if !self.groups {
            return 0;
        }
        (self.names.len() as u64).saturating_mul(self.weight / 2)
    }

    /// The steps to count before so many bytes are read. Most patterns read
    /// many bytes in a step; a few read one for each of their instructions.
    fn scanning(&self, bytes: u64) -> u64 {
        let one = 4_u64.saturating_add(self.size);
        1 + bytes.saturating_mul(one) / 128
    }

    /// How many places it finds for each match.
    fn places(&self) -> usize {
        if self.groups { self.names.len() } else { 1 }
    }

    /// Goes through the matches as Go does, no more than `most`.
    fn each(
        &self,
        context: &mut Context,
        text: &str,
        most: usize,
        mut found: impl FnMut(&mut Context, &Places) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        if !context.is_apart(self.scanning(text.len() as u64)) {
            return self.go_through(context, text, most, found);
        }
        context.room(text.len())?;
        let count = self.places();
        let places = count.saturating_mul(size_of::<Option<(usize, usize)>>());
        // A match for each byte, in a list that doubles.
        let found_places = context.made_from(text.len() + 1, 2 * places as u64);
        let bytes = found_places.saturating_add(text.len() as u64 + self.searching());
        let (pattern, text) = (self.clone(), text.to_owned());
        let all = context.apart_with(bytes, move |context| {
            let mut all: Vec<Option<(usize, usize)>> = Vec::new();
            let done = pattern.go_through(context, &text, most, |context, places| {
                context.room(size_of_val(&all[..]) + size_of_val(places))?;
                all.extend(places);
                Ok(())
            });
            done.map(|()| all)
        })??;
        for places in all.chunks(count) {
            context.pulse(1)?;
            found(context, places)?;
        }
        Ok(())
    }

    fn go_through(
        &self,
        context: &mut Context,
        text: &str,
        most: usize,
        mut found: impl FnMut(&mut Context, &Places) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let count = self.places();
        if self.groups {
            context.room(self.table() as usize)?;
        }
        if self.ahead.is_some() {
            context.tick(self.scanning(text.len() as u64))?;
        }
        let mut places = vec![None; count];
        let mut read = self.kind.locations();
        let (mut at, mut last, mut done) = (0, None, 0);
        while done < most && at <= text.len() {
            // Where the end of a match is certain soon after it, all searches
            // together read the text about once. Else each may read all of it.
            let left = (text.len() - at) as u64;
            let steps = self.scanning(self.ahead.map_or(left, |ahead| ahead.min(left)));
            context.tick(steps + count as u64 / 16)?;
            if !self
                .kind
                .search(text, at, self.groups, &mut read, &mut places)
            {
                break;
            }
            let Some((start, end)) = places[0] else { break };
            // An empty match right after another is none.
            let counts = end > at || last != Some(start);
            last = Some(end);
            at = if end > at {
                end
            } else {
                at + text[at..].chars().next().map_or(1, char::len_utf8)
            };
            if counts {
                done += 1;
                found(context, &places)?;
            }
        }
        Ok(())
    }
}

enum Locations {
    Text(regex::CaptureLocations),
    Bytes(regex::bytes::CaptureLocations),
}

/// Reads a pattern, the steps of which are counted first.
fn read(context: &mut Context, pattern: &str, groups: bool) -> Result<Written, Failure> {
    // A group's text is moved when the one around it ends.
    let (mut deep, mut deepest) = (0_u64, 0);
    for byte in pattern.bytes() {
        match byte {
            b'(' => deep += 1,
            b')' => deep = deep.saturating_sub(1),
            _ => {}
        }
        deepest = deep.max(deepest);
    }
    let bytes = pattern.len() as u64;
    context.tick(1 + bytes + bytes.saturating_mul(deepest) / 64)?;
    syntax::read(pattern, groups, context.size).map_err(|fault| match fault {
        syntax::Fault::Go(why) => Failure::Failed(why),
        syntax::Fault::Large => too_large().into(),
    })
}

fn too_large() -> Fault {
    Fault::new(EvalCode::Size, "a regular expression is too large")
}

/// The compiled pattern, kept for the evaluations after this one. It finds where a match
/// is, and not its groups. The crate keeps a place for each group and each instruction
/// also when nobody asks for the groups, so they are left out of what it is given.
pub fn compiled(context: &mut Context, pattern: &str) -> Result<Pattern, Failure> {
    compiled_with(context, pattern, false, false)
}

/// The same for a pattern that is kept with the caches of its searches, if it is small.
#[cfg(feature = "json-schema")]
pub fn compiled_to_keep(context: &mut Context, pattern: &str) -> Result<Pattern, Failure> {
    compiled_with(context, pattern, false, true)
}

fn compiled_with(
    context: &mut Context,
    pattern: &str,
    groups: bool,
    is_kept: bool,
) -> Result<Pattern, Failure> {
    let key = Key::Regex {
        pattern: pattern.into(),
        groups,
        is_kept,
    };
    kept(context, key, |context| read(context, pattern, groups))
}

/// The pattern that is kept under this key, or the one that `make` writes.
pub fn kept(
    context: &mut Context,
    key: Key,
    make: impl FnOnce(&mut Context) -> Result<Written, Failure>,
) -> Result<Pattern, Failure> {
    let cache = context.cache.clone();
    if let Some(found) = cache.regexes.get(&key) {
        return Ok(found);
    }
    // Compiling costs far more than most steps.
    context.tick(500)?;
    let written = make(context)?;
    let is_kept = matches!(key, Key::Regex { is_kept: true, .. });
    let pattern = compile(context, written, is_kept)?;
    // A search leaves its table of groups with the pattern.
    let weight = pattern.weight + pattern.table() + 512;
    cache.regexes.keep(key, pattern.clone(), weight);
    Ok(pattern)
}

/// The sizes a pattern may have when it is compiled, tried in turn. The crate
/// does not say how large one became, so the first that is enough is its size.
const SIZES: [usize; 4] = [16 << 10, 128 << 10, 1 << 20, 10 << 20];

/// The same for a pattern with groups, closer together, as a search for them is counted
/// with this size for each group.
const GROUPS_SIZES: [usize; 10] = [
    16 << 10,
    128 << 10,
    256 << 10,
    512 << 10,
    1 << 20,
    2 << 20,
    3 << 20,
    4608 << 10,
    6656 << 10,
    10 << 20,
];

fn compile(context: &mut Context, written: Written, is_kept: bool) -> Result<Pattern, Failure> {
    if written.cased {
        let why = "`\\p{LC}` in a regular expression with `(?i)` is not supported";
        return Err(Fault::new(EvalCode::Internal, why).into());
    }
    let text = if written.bytes {
        format!("(?:\\b|\\B)(?:{})", written.text)
    } else {
        written.text
    };
    let sizes = match written.groups {
        true => &GROUPS_SIZES[..],
        false => &SIZES,
    };
    for &size in sizes {
        // Twice: the crate has one more that reads backwards.
        let weight = 2 * size as u64;
        context.room(weight.saturating_add(written.cost.held) as usize)?;
        let steps = size as u64 / 64 + written.cost.steps;
        context.tick(steps)?;
        let (bytes, is_high) = (written.bytes, written.height > 40);
        // A larger one would not fit in with others.
        let has_small_caches = is_kept && size <= SIZES[1];
        let cache = if has_small_caches { CACHE } else { 2 << 20 };
        let build = move |text: &str| match is_high {
            true => stacker::grow(64 << 20, || build(text, bytes, size, cache)),
            false => build(text, bytes, size, cache),
        };
        // A step of these takes longer than most.
        let built = if context.is_apart(4 * steps) {
            let text = text.clone();
            let bytes = 2 * (weight + written.cost.held) + text.len() as u64;
            context.apart(bytes, move || build(&text))?
        } else {
            build(&text)
        };
        let why = match built {
            Ok(kind) => {
                return Ok(Pattern {
                    kind,
                    groups: written.groups,
                    names: written.names.into(),
                    size: written.size,
                    ahead: written.ahead,
                    weight,
                    has_small_caches,
                });
            }
            Err(regex::Error::CompiledTooBig(_)) => continue,
            Err(other) => other,
        };
        // Go takes the pattern, so this is no mere failure.
        let why = format!("a regular expression that cannot be run: {why}");
        return Err(Fault::new(EvalCode::Internal, why).into());
    }
    Err(too_large().into())
}

fn build(text: &str, bytes: bool, size: usize, cache: usize) -> Result<Kind, regex::Error> {
    // Go's own limit on nesting is held by `syntax.rs`, and one level there is
    // a few here.
    let nest = 10_000;
    Ok(if bytes {
        let mut builder = regex::bytes::RegexBuilder::new(text);
        Kind::Bytes(
            builder
                .size_limit(size)
                .dfa_size_limit(cache)
                .nest_limit(nest)
                .build()?,
        )
    } else {
        let mut builder = regex::RegexBuilder::new(text);
        Kind::Text(
            builder
                .size_limit(size)
                .dfa_size_limit(cache)
                .nest_limit(nest)
                .build()?,
        )
    })
}

pub fn matches(context: &mut Context, args: &[Value]) -> Out {
    let regex = compiled(context, text(args, 0)?)?;
    Ok(regex.is_match(context, text(args, 1)?)?.into())
}

/// OPA only reads the pattern here, and compiles nothing.
pub fn is_valid(context: &mut Context, args: &[Value]) -> Out {
    let Some(pattern) = args[0].as_str() else {
        return Ok(false.into());
    };
    reads(context, pattern).map(Value::from)
}

/// Whether Go takes the pattern.
pub fn reads(context: &mut Context, pattern: &str) -> Result<bool, Failure> {
    match read(context, pattern, false) {
        Ok(_) => Ok(true),
        Err(Failure::Limit(error)) => Err(error.into()),
        Err(_) => Ok(false),
    }
}

/// How many matches are asked for; below zero is all of them.
fn many(args: &[Value]) -> Result<usize, Failure> {
    Ok(usize::try_from(whole(args, 2)?).unwrap_or(usize::MAX))
}

/// What a pattern is looked for in. Go matches a byte that is part of no
/// character as U+FFFD, and gives back the byte itself. The crate matches no such
/// byte with `.`, so it reads the text that Go sees, and each place in that is
/// brought back to one among the bytes.
struct Subject<'t> {
    text: Cow<'t, str>,
    /// The bytes, and where in the text each bad one stands, when there are any.
    raw: Option<(&'t [u8], Vec<usize>)>,
}

impl<'t> Subject<'t> {
    fn new(context: &mut Context, args: &'t [Value], at: usize) -> Result<Subject<'t>, Failure> {
        if let Some(text) = args[at].as_str() {
            return Ok(Subject {
                text: Cow::Borrowed(text),
                raw: None,
            });
        }
        let bytes = bytes(args, at)?;
        context.tick(1 + bytes.len() as u64 / 16)?;
        // The text, and a place for each byte that is bad.
        context.room(bytes.len().saturating_mul(3 + size_of::<usize>()))?;
        let mut bad = Vec::new();
        let mut end = 0;
        for part in bytes.utf8_chunks() {
            end += part.valid().len();
            for _ in part.invalid() {
                bad.push(end);
                end += char::REPLACEMENT_CHARACTER.len_utf8();
            }
        }
        Ok(Subject {
            text: runes::shown(bytes),
            raw: Some((bytes, bad)),
        })
    }

    /// What stands between two places of the text.
    fn between(&self, start: usize, end: usize) -> &[u8] {
        let Some((bytes, bad)) = &self.raw else {
            return &self.text.as_bytes()[start..end];
        };
        let longer = char::REPLACEMENT_CHARACTER.len_utf8() - 1;
        let place = |at: usize| at - longer * bad.partition_point(|bad| *bad < at);
        &bytes[place(start)..place(end)]
    }

    fn piece(&self, start: usize, end: usize) -> Value {
        match &self.raw {
            None => self.text[start..end].into(),
            Some(_) => Value::from_bytes(self.between(start, end).to_vec()),
        }
    }
}

/// Texts taken from a text, for an array.
struct Pieces {
    all: Vec<Value>,
    size: usize,
}

impl Pieces {
    /// The evaluator counts the array's places once it is made. The texts in it
    /// are counted here, each with what is beside it in memory.
    fn add(&mut self, context: &mut Context, piece: Value) -> Result<(), Failure> {
        self.size += 24;
        context.room(self.size)?;
        context.grow(piece.size() + 16)?;
        self.all.push(piece);
        Ok(())
    }
}

pub fn find_n(context: &mut Context, args: &[Value]) -> Out {
    let regex = compiled(context, text(args, 0)?)?;
    let all = Subject::new(context, args, 1)?;
    let mut out = Pieces {
        all: Vec::new(),
        size: 0,
    };
    regex.each(context, &all.text, many(args)?, |context, places| {
        let (start, end) = places[0].unwrap_or_default();
        out.add(context, all.piece(start, end))
    })?;
    Ok(Value::array(out.all))
}

pub fn find_all_submatch(context: &mut Context, args: &[Value]) -> Out {
    let regex = compiled_with(context, text(args, 0)?, true, false)?;
    let all = Subject::new(context, args, 1)?;
    let nothing = Value::from("");
    let mut out = Vec::new();
    regex.each(context, &all.text, many(args)?, |context, places| {
        context.room((out.len() + 1) * 24)?;
        let lengths = places.iter().flatten().map(|(start, end)| end - start);
        let texts: usize = lengths.filter(|l| *l > 0).map(|l| l + 16).sum();
        context.grow(places.len() as u64 * 24 + texts as u64)?;
        let groups = places.iter().map(|place| match place {
            Some((start, end)) if start < end => all.piece(*start, *end),
            _ => nothing.clone(),
        });
        out.push(Value::array(groups.collect()));
        Ok(())
    })?;
    Ok(Value::array(out))
}

pub fn replace(context: &mut Context, args: &[Value]) -> Out {
    let (all, with) = (Subject::new(context, args, 0)?, bytes(args, 2)?);
    let regex = compiled_with(context, text(args, 1)?, with.contains(&b'$'), false)?;
    let with = template(context, &regex, with)?;
    let mut out = context.buffer();
    let mut end = 0;
    regex.each(context, &all.text, usize::MAX, |context, places| {
        context.tick(with.len() as u64 / 4)?;
        let Some((start, after)) = places[0] else {
            return Ok(());
        };
        out.push_bytes(all.between(end, start))?;
        for piece in &with {
            out.push_bytes(match piece {
                Piece::Plain(text) => text,
                Piece::Groups(groups) => {
                    let mut places = groups.iter().filter_map(|group| places[*group]);
                    places
                        .next()
                        .map_or(&b""[..], |(start, end)| all.between(start, end))
                }
            })?;
        }
        end = after;
        Ok(())
    })?;
    out.push_bytes(all.between(end, all.text.len()))?;
    Ok(out.value())
}

/// A piece of what a match is replaced with.
enum Piece<'t> {
    Plain(&'t [u8]),
    /// The first of these groups that took part.
    Groups(Vec<usize>),
}

/// The names in a replacement: Go's letters and digits, and `_`.
static NAME: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    let written = syntax::read("^[\\p{L}\\p{Nd}_]+", false, u64::MAX).ok()?;
    regex::Regex::new(&written.text).ok()
});

/// After Go's `Expand`: `$1`, `$name`, `${name}`, and `$$` for a `$`. One that
/// is none of these stays as it is.
fn template<'t>(
    context: &mut Context,
    regex: &Pattern,
    mut with: &'t [u8],
) -> Result<Vec<Piece<'t>>, Failure> {
    context.tick(1 + with.len() as u64 / 16)?;
    let marks = with.iter().filter(|b| **b == b'$').count();
    context.room(marks * 2 * size_of::<Piece>())?;
    let mut out = Vec::new();
    while let Some(at) = with.iter().position(|b| *b == b'$') {
        out.push(Piece::Plain(&with[..at]));
        with = &with[at + 1..];
        if let Some(rest) = with.strip_prefix(b"$") {
            out.push(Piece::Plain(b"$"));
            with = rest;
            continue;
        }
        let Some((name, rest)) = name(with) else {
            out.push(Piece::Plain(b"$"));
            continue;
        };
        with = rest;
        let digits = name.bytes().all(|b| b.is_ascii_digit());
        out.push(Piece::Groups(
            if digits && (name == "0" || !name.starts_with('0')) {
                let number = name.parse().unwrap_or(usize::MAX);
                let known = Some(number).filter(|n| *n < regex.names.len());
                known.into_iter().collect()
            } else {
                context.tick(1 + regex.names.len() as u64 / 16)?;
                let names = regex.names.iter().enumerate();
                let same = names.filter(|(_, known)| known.as_deref() == Some(name));
                same.map(|(group, _)| group).collect()
            },
        ));
    }
    out.push(Piece::Plain(with));
    Ok(out)
}

/// The name after a `$`, and what follows it.
fn name(text: &[u8]) -> Option<(&str, &[u8])> {
    let plain = text.strip_prefix(b"{");
    let from = plain.unwrap_or(text);
    // A name ends before a byte that is no text, and before any mark. What is
    // after one is read when its turn comes, and not for each `$` before it.
    let mark = |b: &u8| b.is_ascii() && !b.is_ascii_alphanumeric() && *b != b'_';
    let all = &from[..from.iter().position(mark).unwrap_or(from.len())];
    let all = all.utf8_chunks().next()?.valid();
    let name = NAME.as_ref()?.find(all)?.as_str();
    let rest = &from[name.len()..];
    match plain {
        Some(_) => Some((name, rest.strip_prefix(b"}")?)),
        None => Some((name, rest)),
    }
}

/// What Go's `strconv.IsPrint` prints as it is.
static PRINTED: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    let written = syntax::read("^[\\pL\\pM\\pN\\pP\\pS ]$", false, u64::MAX).ok()?;
    regex::Regex::new(&written.text).ok()
});

/// Whether Go prints a character as it is, and not by its number.
pub fn printable(c: char) -> bool {
    if c.is_ascii() {
        return matches!(c, ' '..='~');
    }
    let regex = PRINTED.as_ref();
    regex.is_some_and(|regex| regex.is_match(c.encode_utf8(&mut [0; 4])))
}

/// As Go's `Split`: an empty match at the very start splits nothing.
pub fn split(context: &mut Context, args: &[Value]) -> Out {
    let pattern = text(args, 0)?;
    let regex = compiled(context, pattern)?;
    let all = Subject::new(context, args, 1)?;
    if !pattern.is_empty() && all.text.is_empty() {
        return Ok(Value::array(vec!["".into()]));
    }
    let mut out = Pieces {
        all: Vec::new(),
        size: 0,
    };
    let (mut start, mut end) = (0, 0);
    regex.each(context, &all.text, usize::MAX, |context, places| {
        let Some((from, to)) = places[0] else {
            return Ok(());
        };
        end = from;
        if to != 0 {
            out.add(context, all.piece(start, end))?;
        }
        start = to;
        Ok(())
    })?;
    if end != all.text.len() {
        out.add(context, all.piece(start, all.text.len()))?;
    }
    Ok(Value::array(out.all))
}

/// `urn:foo:{.*}` with `{` and `}`: patterns within, plain text around them.
pub fn template_match(context: &mut Context, args: &[Value]) -> Out {
    let (template, value) = (text(args, 0)?, text(args, 1)?);
    let one = |at: usize| -> Result<char, Failure> {
        // One byte, as OPA counts: no other alphabet's character.
        match text(args, at)?.as_bytes() {
            [c] => Ok(char::from(*c)),
            _ => super::failed("a delimiter must be exactly one character long"),
        }
    };
    let (open, close) = (one(2)?, one(3)?);
    // The pattern is as long as the template, or twice as long.
    context.tick(1 + template.len() as u64)?;
    let mut out = String::from("^");
    let mut plain = String::new();
    let mut inner = String::new();
    let mut depth = 0;
    for c in template.chars() {
        if c == open {
            depth += 1;
            if depth == 1 {
                out.push_str(&quoted(&std::mem::take(&mut plain)));
                continue;
            }
        } else if c == close {
            if depth == 0 {
                return super::failed("unbalanced braces");
            }
            depth -= 1;
            if depth == 0 {
                // OPA reads each by itself first, so none reaches out of its
                // place: `{a)(b}` is refused.
                read(context, &format!("^{inner}$"), false)?;
                out.push('(');
                out.push_str(&std::mem::take(&mut inner));
                out.push(')');
                continue;
            }
        }
        if depth == 0 {
            plain.push(c)
        } else {
            inner.push(c)
        }
    }
    if depth != 0 {
        return super::failed("unbalanced braces");
    }
    out.push_str(&quoted(&plain));
    out.push('$');
    Ok(compiled(context, &out)?.is_match(context, value)?.into())
}

/// Go's `QuoteMeta`: plain text as a pattern.
fn quoted(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests;
