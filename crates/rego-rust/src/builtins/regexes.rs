//! Regular expressions in Go's RE2 syntax, run by the `regex` crate. Like RE2,
//! the crate finds a match in time linear in the length of the text.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/regex>
//! <https://pkg.go.dev/regexp>
//!
//! `syntax.rs` parses a pattern and rewrites it for the crate. A pattern that Go
//! can run and the crate can't ends the evaluation, because an undefined result
//! would differ from OPA's.

#[rustfmt::skip]
mod names;
pub mod syntax;
pub mod unicode;

use super::raw::bytes;
use super::{Context, Failure, Out, text, whole};
use crate::error::{EvalCode, Fault};
use crate::runes;
use crate::value::Value;
use std::borrow::Cow;
use std::sync::{Arc, LazyLock};
use syntax::Written;

/// The cache key of a compiled pattern. A policy can choose any of these texts,
/// so they are separate fields: if they were joined, two different keys could
/// be equal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Regex {
        pattern: Box<str>,
        groups: bool,
        /// Whether to limit the search caches to [`CACHE`] if the pattern
        /// is small enough.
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
    /// Whether a search also finds the positions of the groups.
    groups: bool,
    /// The name of each group, by its number. The first entry is for the whole
    /// match.
    names: Arc<[Option<Box<str>>]>,
    /// The approximate number of instructions.
    size: u64,
    /// The number of bytes after a match that a search may read to determine
    /// where the match ends, or `None` if there is no limit.
    ahead: Option<u64>,
    /// The approximate size in bytes.
    pub weight: u64,
    /// Whether the caches are limited to [`CACHE`] instead of the crate's default of 2
    /// MiB.
    #[cfg_attr(
        not(feature = "json-schema"),
        allow(dead_code, reason = "only schemas keep patterns so")
    )]
    has_small_caches: bool,
}

/// The size limit in bytes of the states that a search caches for each direction, for
/// patterns that are kept together with their caches. The states of a class such as `\w`
/// take 34 KiB.
const CACHE: usize = 64 << 10;

#[derive(Clone, Debug)]
enum Kind {
    Text(regex::Regex),
    /// The crate supports an ASCII `\B` only for bytes. The pattern starts
    /// with an assertion that requires a UTF-8 character boundary, including
    /// the start and end of the text.
    Bytes(regex::bytes::Regex),
}

/// The positions of a match's groups, with `None` for a group that didn't take
/// part in the match.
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

    /// Finds the first match at or after a position, writes its positions to
    /// `places`, and returns whether there is one.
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
    /// Returns the same pattern without the search caches that the crate keeps in it for
    /// each thread that has searched.
    #[cfg(feature = "json-schema")]
    pub fn once(&self) -> Pattern {
        self.clone()
    }

    /// Returns the largest size with the caches of one thread, or `None` if the pattern must
    /// not be kept with its caches. The size includes the states of both directions, 256 KiB
    /// for searches in short texts, which use no states, and the data for each instruction.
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

    /// Returns the approximate memory that a search takes: the crate's caches for both
    /// directions, of at most 2 MiB each, the data for each instruction, and the table of
    /// groups.
    fn searching(&self) -> u64 {
        (4 << 20) + self.weight + self.table()
    }

    /// Returns the largest size of the crate's table of groups. For each state, the table
    /// has the positions of all groups, in two lists with 16 bytes for each position. A
    /// state takes 32 bytes of the size limit for compiling, which is half of `weight`. The
    /// table therefore takes that limit once for each group.
    fn table(&self) -> u64 {
        if !self.groups {
            return 0;
        }
        (self.names.len() as u64).saturating_mul(self.weight / 2)
    }

    /// Returns the steps to count before a search reads so many bytes. Most
    /// patterns read many bytes in a step, but a few need a step for each of
    /// their instructions at every byte.
    fn scanning(&self, bytes: u64) -> u64 {
        let one = 4_u64.saturating_add(self.size);
        1 + bytes.saturating_mul(one) / 128
    }

    /// Returns how many positions a search finds for each match.
    fn places(&self) -> usize {
        if self.groups { self.names.len() } else { 1 }
    }

    /// Calls `found` for at most `most` matches, in the order and with the
    /// rules of Go.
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
        // There can be a match at each byte, and the list doubles its capacity
        // as it grows.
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
            // If the end of a match is certain within `ahead` bytes, all
            // searches together read the text about once. Otherwise, each
            // search may read the whole rest.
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
            // As in Go, an empty match directly after another match doesn't
            // count.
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

/// Counts the steps for a pattern, and then parses it.
fn read(context: &mut Context, pattern: &str, groups: bool) -> Result<Written, Failure> {
    // The text of a group is copied each time an enclosing group ends.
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

/// Returns the compiled pattern and caches it for later evaluations if it fits.
/// The pattern finds match positions without recording group positions. Capturing
/// groups become noncapturing groups because the crate would reserve memory for
/// each group and instruction even if nobody asks for the groups.
pub fn compiled(context: &mut Context, pattern: &str) -> Result<Pattern, Failure> {
    compiled_with(context, pattern, false, false)
}

/// Like [`compiled`], for a pattern that is kept together with its search caches if it is
/// small.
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

/// Returns the cached pattern for this key, or compiles the one that `make`
/// writes.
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
    // The first search leaves its table of groups in the pattern.
    let weight = pattern.weight + pattern.table() + 512;
    cache.regexes.keep(key, pattern.clone(), weight);
    Ok(pattern)
}

/// The size limits for compiling a pattern, tried in turn. The crate doesn't
/// report the size of a compiled pattern, so the first sufficient limit counts
/// as its size.
const SIZES: [usize; 4] = [16 << 10, 128 << 10, 1 << 20, 10 << 20];

/// The size limits for a pattern with groups. They are closer together, because the size
/// counts once for each group in a search.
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
        // Counts twice, because the crate also compiles a pattern that searches
        // backward.
        let weight = 2 * size as u64;
        context.room(weight.saturating_add(written.cost.held) as usize)?;
        let steps = size as u64 / 64 + written.cost.steps;
        context.tick(steps)?;
        let (bytes, is_high) = (written.bytes, written.height > 40);
        // The caches of a larger pattern would take too much of the limit that
        // all kept patterns share.
        let has_small_caches = is_kept && size <= SIZES[1];
        let cache = if has_small_caches { CACHE } else { 2 << 20 };
        let build = move |text: &str| match is_high {
            true => stacker::grow(64 << 20, || build(text, bytes, size, cache)),
            false => build(text, bytes, size, cache),
        };
        // These steps take longer than most, so four times as many are compared
        // with the threshold.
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
        // Go accepts the pattern, so the call must not fail like one with an
        // invalid pattern.
        let why = format!("a regular expression that cannot be run: {why}");
        return Err(Fault::new(EvalCode::Internal, why).into());
    }
    Err(too_large().into())
}

fn build(text: &str, bytes: bool, size: usize, cache: usize) -> Result<Kind, regex::Error> {
    // `syntax.rs` applies Go's own limit on nesting. One level there can be
    // several levels here.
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

/// Like OPA, only parses the pattern and doesn't compile it.
pub fn is_valid(context: &mut Context, args: &[Value]) -> Out {
    let Some(pattern) = args[0].as_str() else {
        return Ok(false.into());
    };
    reads(context, pattern).map(Value::from)
}

/// Returns whether Go accepts the pattern.
pub fn reads(context: &mut Context, pattern: &str) -> Result<bool, Failure> {
    match read(context, pattern, false) {
        Ok(_) => Ok(true),
        Err(Failure::Limit(error)) => Err(error.into()),
        Err(_) => Ok(false),
    }
}

/// Returns the number of matches that the caller asked for. A negative number
/// means all.
fn many(args: &[Value]) -> Result<usize, Failure> {
    Ok(usize::try_from(whole(args, 2)?).unwrap_or(usize::MAX))
}

/// The text that a pattern searches. Go matches a byte that isn't part of a valid
/// character as U+FFFD, and returns the original byte. The crate's `.` doesn't match such
/// a byte. The crate therefore gets the text with U+FFFD in place of each invalid byte,
/// and each position in that text is converted back to a position in the original bytes.
struct Subject<'t> {
    text: Cow<'t, str>,
    /// The original bytes, and the position in `text` of each invalid byte. `None` if all
    /// bytes are valid.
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
        // The size of the text, and of a position for each invalid byte.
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

    /// Returns the original bytes between two positions in the text.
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

/// Strings cut from a text, for an array.
struct Pieces {
    all: Vec<Value>,
    size: usize,
}

impl Pieces {
    /// Adds a string and counts its size, including what is stored beside it in
    /// memory. The evaluator counts the array's own entries once the array is
    /// complete.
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

/// A part of a replacement text.
enum Piece<'t> {
    Plain(&'t [u8]),
    /// The first of these groups that took part in the match.
    Groups(Vec<usize>),
}

/// Matches a name in a replacement: letters and digits as Go defines them, and
/// `_`.
static NAME: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    let written = syntax::read("^[\\p{L}\\p{Nd}_]+", false, u64::MAX).ok()?;
    regex::Regex::new(&written.text).ok()
});

/// Parses a replacement as Go's `Expand` does: `$1`, `$name`, `${name}`, and
/// `$$` for a `$`. Any other `$` stays as it is.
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

/// Returns the name after a `$`, and the text that follows the name.
fn name(text: &[u8]) -> Option<(&str, &[u8])> {
    let plain = text.strip_prefix(b"{");
    let from = plain.unwrap_or(text);
    // A name ends at the first invalid byte, and at any ASCII character except a
    // letter, a digit, or `_`. Only the text up to there is searched, because
    // searching the whole rest for each `$` would take quadratic time.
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

/// Matches the characters that Go's `strconv.IsPrint` treats as printable.
static PRINTED: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    let written = syntax::read("^[\\pL\\pM\\pN\\pP\\pS ]$", false, u64::MAX).ok()?;
    regex::Regex::new(&written.text).ok()
});

/// Returns whether Go's `strconv.IsPrint` classifies the character as printable.
pub fn printable(c: char) -> bool {
    if c.is_ascii() {
        return matches!(c, ' '..='~');
    }
    let regex = PRINTED.as_ref();
    regex.is_some_and(|regex| regex.is_match(c.encode_utf8(&mut [0; 4])))
}

/// Splits as Go's `Split` does. An empty match at the very start doesn't split
/// the text.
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

/// Matches a template such as `urn:foo:{.*}`, with `{` and `}` as delimiters.
/// The text between delimiters is a pattern, and all other text is literal.
pub fn template_match(context: &mut Context, args: &[Value]) -> Out {
    let (template, value) = (text(args, 0)?, text(args, 1)?);
    let one = |at: usize| -> Result<char, Failure> {
        // OPA requires a single byte, so a character outside ASCII is refused.
        match text(args, at)?.as_bytes() {
            [c] => Ok(char::from(*c)),
            _ => super::failed("a delimiter must be exactly one character long"),
        }
    };
    let (open, close) = (one(2)?, one(3)?);
    // The pattern is at most about twice as long as the template.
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
                // Like OPA, parses each part by itself first, so that a part
                // can't affect the text around it: `{a)(b}` is refused.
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

/// Escapes literal text for a pattern, as Go's `QuoteMeta` does.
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
