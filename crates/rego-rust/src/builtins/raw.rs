//! What the built-ins do when an argument is, or holds, a string that is not
//! UTF-8. OPA's strings are Go's, which hold any bytes.
//!
//! The evaluator looks for such a string before each call and then runs what
//! the table names after `raw`, or ends the evaluation where it names nothing.
//! So the other functions only ever see text. A function is named here once its
//! answers have been compared with OPA's.
//!
//! OPA's functions read these strings in one of two ways: by their bytes, or by
//! their characters, where each byte that is part of none is U+FFFD.

use super::{Context, Failure, Out, failed, object, whole, wrong};
use super::{glob, jsons, regexes, strings};
use crate::error::{EvalCode, Fault};
use crate::runes::{self, runes};
use crate::value::{Repr, Value};
use crate::yaml;
use memchr::memmem;

/// Ends the evaluation: an answer here could be another than OPA's.
pub fn refused<T>(what: &str) -> Result<T, Failure> {
    Err(unread(what).into())
}

pub fn unread(what: &str) -> Fault {
    let message = format!("{what} is not supported for a string that is not UTF-8");
    Fault::new(EvalCode::Internal, message)
}

/// A string's bytes, whether it is text or not.
pub fn bytes(args: &[Value], at: usize) -> Result<&[u8], Failure> {
    args[at]
        .as_bytes()
        .ok_or_else(|| wrong(at, "string", &args[at]))
}

/// The strings of an array or a set of them.
fn many(args: &[Value], at: usize) -> Result<Vec<&[u8]>, Failure> {
    let items = args[at].items();
    let items = items.ok_or_else(|| wrong(at, "one of {array, set}", &args[at]))?;
    let all = items.iter().map(Value::as_bytes).collect::<Option<_>>();
    all.ok_or_else(|| Failure::Type(format!("operand {} must hold strings alone", at + 1)))
}

/// Counts the strings that are about to be read, a step for each 64 bytes.
fn scan(context: &mut Context, args: &[Value]) -> Result<(), Failure> {
    let bytes: usize = args
        .iter()
        .filter_map(Value::as_bytes)
        .map(<[u8]>::len)
        .sum();
    context.tick(bytes as u64 / 64)?;
    Ok(())
}

/// The arguments with each string as the text of its characters, for a function
/// that reads characters. A string within an array or an object stays.
fn shown(context: &mut Context, args: &[Value]) -> Result<Vec<Value>, Failure> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        out.push(match arg {
            Value(Repr::Bytes(bytes)) => {
                context.tick(1 + bytes.len() as u64 / 16)?;
                context.room(bytes.len().saturating_mul(3))?;
                (&*runes::shown(bytes)).into()
            }
            other => other.clone(),
        });
    }
    Ok(out)
}

fn text(bytes: &[u8]) -> Value {
    Value::from_bytes(bytes.to_vec())
}

/// For a function that finds a fault in every such string, as it reads a
/// language that is ASCII alone.
pub fn unreadable(_: &mut Context, _: &[Value]) -> Out {
    failed("a string is not UTF-8")
}

/// The same for one that asks whether a string is of its language.
pub fn no(_: &mut Context, _: &[Value]) -> Out {
    Ok(false.into())
}

pub fn count(context: &mut Context, args: &[Value]) -> Out {
    let Value(Repr::Bytes(bytes)) = &args[0] else {
        return super::collections::count(context, args);
    };
    context.tick(bytes.len() as u64 / 64)?;
    Ok(Value(Repr::Number(runes::count(bytes).into())))
}

pub fn concat(context: &mut Context, args: &[Value]) -> Out {
    let between = bytes(args, 0)?;
    let parts = many(args, 1)?;
    let size: usize = parts.iter().map(|p| p.len() + between.len()).sum();
    context.tick(size as u64 / 16)?;
    context.room(size)?;
    Ok(Value::from_bytes(parts.join(between)))
}

pub fn contains(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let found = memmem::find(bytes(args, 0)?, bytes(args, 1)?);
    Ok(found.is_some().into())
}

pub fn startswith(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(bytes(args, 0)?.starts_with(bytes(args, 1)?).into())
}

pub fn endswith(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(bytes(args, 0)?.ends_with(bytes(args, 1)?).into())
}

/// OPA compares characters here: a bad byte is found by any other, and by
/// U+FFFD.
pub fn indexof(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::indexof(context, &args)
}

pub fn indexof_n(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::indexof_n(context, &args)
}

/// Every bad byte becomes U+FFFD, though it has no case.
pub fn upper(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::upper(context, &args)
}

pub fn lower(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::lower(context, &args)
}

/// Whatever is taken has U+FFFD for each bad byte, unless it is all there is and
/// is asked for with a length.
pub fn substring(context: &mut Context, args: &[Value]) -> Out {
    let (all, from, length) = (bytes(args, 0)?, whole(args, 1)?, whole(args, 2)?);
    context.tick(all.len() as u64 / 16)?;
    if from == 0 && usize::try_from(length).is_ok_and(|length| length >= runes::count(all)) {
        return Ok(args[0].clone());
    }
    let args = shown(context, args)?;
    strings::substring(context, &args)
}

/// With nothing to put a string between, it goes between all bytes, those of
/// one character too: `replace("é", "", "-")` is no text.
pub fn replace(context: &mut Context, args: &[Value]) -> Out {
    let (all, old, new) = (bytes(args, 0)?, bytes(args, 1)?, bytes(args, 2)?);
    scan(context, args)?;
    let finder = memmem::Finder::new(old);
    let times = if old.is_empty() {
        all.len() + 1
    } else {
        finder.find_iter(all).count()
    };
    let size = all.len().saturating_add(times.saturating_mul(new.len()));
    context.room(size)?;
    context.tick(size as u64 / 16)?;
    let mut out = Vec::new();
    if old.is_empty() {
        for byte in all {
            out.extend_from_slice(new);
            out.push(*byte);
        }
        out.extend_from_slice(new);
        return Ok(Value::from_bytes(out));
    }
    let mut end = 0;
    for at in finder.find_iter(all) {
        out.extend_from_slice(&all[end..at]);
        out.extend_from_slice(new);
        end = at + old.len();
    }
    out.extend_from_slice(&all[end..]);
    Ok(Value::from_bytes(out))
}

/// The parts between what is split by.
fn between<'v>(all: &'v [u8], by: &[u8]) -> impl Iterator<Item = &'v [u8]> {
    let found = memmem::Finder::new(by).into_owned();
    let mut rest = Some(all);
    std::iter::from_fn(move || {
        let left = rest?;
        let (part, after) = match found.find(left) {
            Some(at) => (&left[..at], Some(&left[at + found.needle().len()..])),
            None => (left, None),
        };
        rest = after;
        Some(part)
    })
}

/// The first `n` parts, or the last when `n` is below zero. With nothing to
/// split by, every character is a part, and every bad byte.
fn cut(context: &mut Context, all: &[u8], by: &[u8], n: i64) -> Out {
    context.tick(all.len() as u64 / 16)?;
    if by.is_empty() {
        let (left_out, many) = strings::first_or_last(n, || runes::count(all));
        let kept = runes(all).skip(left_out).take(many);
        return strings::gathered(context, kept.map(|(_, own)| text(own)));
    }
    let count = || memmem::find_iter(all, by).count() + 1;
    let (left_out, many) = strings::first_or_last(n, count);
    let kept = between(all, by).skip(left_out).take(many);
    strings::gathered(context, kept.map(text))
}

pub fn split(context: &mut Context, args: &[Value]) -> Out {
    cut(context, bytes(args, 0)?, bytes(args, 1)?, i64::MAX)
}

pub fn split_n(context: &mut Context, args: &[Value]) -> Out {
    let (all, by) = (bytes(args, 0)?, bytes(args, 1)?);
    cut(context, all, by, whole(args, 2)?)
}

/// The string and the characters to cut from its ends, sorted. A bad byte among
/// them stands for all bad bytes, and for U+FFFD.
fn cutset<'v>(context: &mut Context, args: &'v [Value]) -> Result<(&'v [u8], Vec<char>), Failure> {
    let (all, set) = (bytes(args, 0)?, bytes(args, 1)?);
    context.tick(set.len() as u64 + all.len() as u64 / 16)?;
    context.room(set.len().saturating_mul(4))?;
    let mut set: Vec<char> = runes(set).map(|(c, _)| c).collect();
    set.sort_unstable();
    set.dedup();
    Ok((all, set))
}

/// What is left without such characters at the start, the end or both.
fn trimmed(mut all: &[u8], start: bool, end: bool, cut: impl Fn(char) -> bool) -> &[u8] {
    if start {
        let gone = runes(all).take_while(|(c, _)| cut(*c));
        let gone: usize = gone.map(|(_, own)| own.len()).sum();
        all = &all[gone..];
    }
    while end && let Some((_, own)) = runes::last(all).filter(|(c, _)| cut(*c)) {
        all = &all[..all.len() - own.len()];
    }
    all
}

pub fn trim(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let cut = |c| set.binary_search(&c).is_ok();
    Ok(text(trimmed(all, true, true, cut)))
}

pub fn trim_left(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let cut = |c| set.binary_search(&c).is_ok();
    Ok(text(trimmed(all, true, false, cut)))
}

pub fn trim_right(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let cut = |c| set.binary_search(&c).is_ok();
    Ok(text(trimmed(all, false, true, cut)))
}

pub fn trim_space(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let all = bytes(args, 0)?;
    Ok(text(trimmed(all, true, true, char::is_whitespace)))
}

pub fn trim_prefix(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let all = bytes(args, 0)?;
    Ok(text(all.strip_prefix(bytes(args, 1)?).unwrap_or(all)))
}

pub fn trim_suffix(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let all = bytes(args, 0)?;
    Ok(text(all.strip_suffix(bytes(args, 1)?).unwrap_or(all)))
}

/// One string, or an array or a set of them.
fn one_or_many(args: &[Value], at: usize) -> Result<Vec<&[u8]>, Failure> {
    match args[at].as_bytes() {
        Some(one) => Ok(vec![one]),
        None => many(args, at),
    }
}

fn any(context: &mut Context, args: &[Value], fits: fn(&[u8], &[u8]) -> bool) -> Out {
    let (all, parts) = (one_or_many(args, 0)?, one_or_many(args, 1)?);
    let long: usize = parts.iter().map(|p| p.len() / 256).sum();
    context.tick((all.len() as u64).saturating_mul((parts.len() + long) as u64))?;
    Ok(all.iter().any(|s| parts.iter().any(|p| fits(s, p))).into())
}

pub fn any_prefix_match(context: &mut Context, args: &[Value]) -> Out {
    any(context, args, |all, part| all.starts_with(part))
}

pub fn any_suffix_match(context: &mut Context, args: &[Value]) -> Out {
    any(context, args, |all, part| all.ends_with(part))
}

/// Of nothing there is one more than there are characters.
pub fn strings_count(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let (all, part) = (bytes(args, 0)?, bytes(args, 1)?);
    let count = if part.is_empty() {
        runes::count(all) + 1
    } else {
        memmem::find_iter(all, part).count()
    };
    Ok(Value(Repr::Number(count.into())))
}

pub fn reverse(context: &mut Context, args: &[Value]) -> Out {
    let all = bytes(args, 0)?;
    context.tick(all.len() as u64 / 16)?;
    let mut out = vec![0; all.len()];
    let mut end = all.len();
    for (_, own) in runes(all) {
        out[end - own.len()..end].copy_from_slice(own);
        end -= own.len();
    }
    Ok(Value::from_bytes(out))
}

/// `args[at]`, which is a pattern: Go reads none that is not UTF-8.
fn pattern(args: &[Value], at: usize) -> Result<(), Failure> {
    match &args[at] {
        Value(Repr::Bytes(_)) => failed("invalid UTF-8 in a pattern"),
        _ => Ok(()),
    }
}

pub fn regex_match(context: &mut Context, args: &[Value]) -> Out {
    pattern(args, 0)?;
    let args = shown(context, args)?;
    regexes::matches(context, &args)
}

pub fn find_n(context: &mut Context, args: &[Value]) -> Out {
    pattern(args, 0)?;
    regexes::find_n(context, args)
}

pub fn find_all_submatch(context: &mut Context, args: &[Value]) -> Out {
    pattern(args, 0)?;
    regexes::find_all_submatch(context, args)
}

pub fn regex_replace(context: &mut Context, args: &[Value]) -> Out {
    pattern(args, 1)?;
    regexes::replace(context, args)
}

pub fn regex_split(context: &mut Context, args: &[Value]) -> Out {
    pattern(args, 0)?;
    regexes::split(context, args)
}

/// OPA takes the template apart by its bytes, so only the value may have any.
pub fn template_match(context: &mut Context, args: &[Value]) -> Out {
    if [0, 2, 3].iter().any(|at| args[*at].holds_raw()) {
        return refused("the pattern of regex.template_match");
    }
    let args = shown(context, args)?;
    regexes::template_match(context, &args)
}

/// OPA's library reads the value by its characters, but compares the plain parts
/// of a glob by their bytes: a U+FFFD in one is no bad byte, and `?` takes both.
pub fn glob_match(context: &mut Context, args: &[Value]) -> Out {
    if args[1].holds_raw() {
        return refused("a delimiter of glob.match");
    }
    pattern(args, 0)?;
    if (args[0].as_str()).is_some_and(|glob| glob.contains(char::REPLACEMENT_CHARACTER)) {
        return refused("U+FFFD in the pattern of glob.match");
    }
    let args = shown(context, args)?;
    glob::matches(context, &args)
}

pub fn quote_meta(context: &mut Context, args: &[Value]) -> Out {
    let all = bytes(args, 0)?;
    context.tick(all.len() as u64 / 16)?;
    let mut out = Vec::with_capacity(all.len());
    for byte in all {
        if matches!(byte, b'*' | b'?' | b'\\' | b'[' | b']' | b'{' | b'}') {
            out.push(b'\\');
        }
        out.push(*byte);
    }
    Ok(Value::from_bytes(out))
}

/// Outside of its strings no JSON text holds such a byte, nor U+FFFD. In them Go
/// reads U+FFFD for each.
pub fn json_unmarshal(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    jsons::unmarshal(context, &args)
}

pub fn json_is_valid(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    jsons::is_valid(context, &args)
}

pub fn marshal_with_options(context: &mut Context, args: &[Value]) -> Out {
    if args[1].holds_raw() {
        return refused("an option of json.marshal_with_options");
    }
    jsons::marshal_with_options(context, args)
}

/// Whether OPA's reader surely comes to the byte that is no text. It reads no
/// further than the end of the first document, and a byte order mark may tell
/// it that the text is in UTF-16.
fn yaml_is_read_whole(bytes: &[u8]) -> bool {
    let ends = [&b"---"[..], b"..."];
    let marked = ends.iter().any(|end| memmem::find(bytes, end).is_some());
    !matches!(bytes, [0xfe | 0xff, ..]) && !marked
}

pub fn yaml_unmarshal(_: &mut Context, args: &[Value]) -> Out {
    if yaml_is_read_whole(bytes(args, 0)?) {
        return failed("yaml: invalid UTF-8");
    }
    refused("yaml.unmarshal of several documents")
}

pub fn yaml_is_valid(context: &mut Context, args: &[Value]) -> Out {
    match args[0].as_bytes() {
        Some(bytes) if !yaml_is_read_whole(bytes) => refused("yaml.is_valid of several documents"),
        _ => no(context, args),
    }
}

/// As in OPA, a string with such a byte in the variables is a failure.
pub fn render_template(_: &mut Context, args: &[Value]) -> Out {
    if args[0].holds_raw() {
        return refused("the template of strings.render_template");
    }
    object(args, 1)?;
    failed("the variables are not JSON")
}

/// `google/uuid` looks at the length alone to see that a UUID is in brackets.
pub fn uuid_parse(context: &mut Context, args: &[Value]) -> Out {
    let all = bytes(args, 0)?;
    let inner = all.get(1..37).filter(|_| all.len() == 38);
    match inner.and_then(|inner| std::str::from_utf8(inner).ok()) {
        Some(inner) => super::encoding::uuid_parse(context, &[inner.into()]),
        None => Err(Failure::Nothing),
    }
}

/// A layout may hold such bytes too, as plain text; a time has no other place
/// for them.
pub fn parse_ns(context: &mut Context, args: &[Value]) -> Out {
    if args[0].holds_raw() {
        return refused("the layout of time.parse_ns");
    }
    unreadable(context, args)
}

/// OPA writes JSON and reads that as YAML, so what it writes is text.
pub fn yaml_marshal(context: &mut Context, args: &[Value]) -> Out {
    context.tick(1 + args[0].size() / 16)?;
    context.room(usize::try_from(args[0].size().saturating_mul(3)).unwrap_or(usize::MAX))?;
    let Some(value) = yaml::as_text(&args[0]) else {
        return refused("yaml.marshal of two keys that are one as text");
    };
    jsons::yaml_marshal(context, &[value])
}
