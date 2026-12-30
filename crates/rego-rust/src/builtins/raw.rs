//! The built-ins for arguments that are, or contain, a string that isn't valid
//! UTF-8. OPA's strings are Go's, which can hold any bytes.
//!
//! The evaluator checks the arguments for such a string before each call. It then
//! runs the function that the table lists after `raw`, or ends the evaluation if
//! there is none. All other functions therefore only get valid text. A function
//! is added here only after its results have been compared with OPA's.
//!
//! OPA's functions read these strings either as bytes or as characters. As
//! characters, each byte that isn't part of a valid one is U+FFFD.

use super::{Context, Failure, Out, failed, object, whole, wrong};
use super::{glob, jsons, regexes, strings};
use crate::error::{EvalCode, Fault};
use crate::runes::{self, runes};
use crate::value::{Repr, Value};
use crate::yaml;
use memchr::memmem;

/// Ends the evaluation, because a result here could differ from OPA's.
pub fn refused<T>(what: &str) -> Result<T, Failure> {
    Err(unread(what).into())
}

pub fn unread(what: &str) -> Fault {
    let message = format!("{what} is not supported for a string that is not UTF-8");
    Fault::new(EvalCode::Internal, message)
}

/// Returns a string's bytes, whether they are valid UTF-8 or not.
pub fn bytes(args: &[Value], at: usize) -> Result<&[u8], Failure> {
    args[at]
        .as_bytes()
        .ok_or_else(|| wrong(at, "string", &args[at]))
}

/// Returns the strings of an array or a set.
fn many(args: &[Value], at: usize) -> Result<Vec<&[u8]>, Failure> {
    let items = args[at].items();
    let items = items.ok_or_else(|| wrong(at, "one of {array, set}", &args[at]))?;
    let all = items.iter().map(Value::as_bytes).collect::<Option<_>>();
    all.ok_or_else(|| Failure::Type(format!("operand {} must hold strings alone", at + 1)))
}

/// Counts the steps for reading the strings, one for each 64 bytes.
fn scan(context: &mut Context, args: &[Value]) -> Result<(), Failure> {
    let bytes: usize = args
        .iter()
        .filter_map(Value::as_bytes)
        .map(<[u8]>::len)
        .sum();
    context.tick(bytes as u64 / 64)?;
    Ok(())
}

/// Returns the arguments with each invalid byte of a string replaced by U+FFFD,
/// for functions that read characters. Strings inside an array or an object
/// aren't changed.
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

/// For functions that parse a format that is only ASCII: every string that
/// isn't UTF-8 is invalid.
pub fn unreadable(_: &mut Context, _: &[Value]) -> Out {
    failed("a string is not UTF-8")
}

/// For functions that check whether a string is in such a format: the answer is
/// always `false`.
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

/// OPA compares characters here, so an invalid byte matches any other invalid
/// byte, and U+FFFD.
pub fn indexof(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::indexof(context, &args)
}

pub fn indexof_n(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::indexof_n(context, &args)
}

/// As in OPA, every invalid byte becomes U+FFFD, although it has no case.
pub fn upper(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::upper(context, &args)
}

pub fn lower(context: &mut Context, args: &[Value]) -> Out {
    let args = shown(context, args)?;
    strings::lower(context, &args)
}

/// As in OPA, each invalid byte in the result becomes U+FFFD, unless the start is
/// zero and a length of at least zero covers the whole string.
pub fn substring(context: &mut Context, args: &[Value]) -> Out {
    let (all, from, length) = (bytes(args, 0)?, whole(args, 1)?, whole(args, 2)?);
    context.tick(all.len() as u64 / 16)?;
    if from == 0 && usize::try_from(length).is_ok_and(|length| length >= runes::count(all)) {
        return Ok(args[0].clone());
    }
    let args = shown(context, args)?;
    strings::substring(context, &args)
}

/// An empty `old` inserts `new` between all bytes, even between those of one
/// character. The result of `replace("é", "", "-")` therefore isn't valid
/// UTF-8.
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

/// Returns the parts of `all` between the occurrences of `by`.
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

/// Returns the first `n` parts, or the last ones if `n` is negative. If `by` is
/// empty, every character and every invalid byte is a part.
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

/// Returns the string, and the sorted characters to cut from its ends. An
/// invalid byte among the characters stands for every invalid byte, and for
/// U+FFFD.
fn cutset<'v>(context: &mut Context, args: &'v [Value]) -> Result<(&'v [u8], Vec<char>), Failure> {
    let (all, set) = (bytes(args, 0)?, bytes(args, 1)?);
    context.tick(set.len() as u64 + all.len() as u64 / 16)?;
    context.room(set.len().saturating_mul(4))?;
    let mut set: Vec<char> = runes(set).map(|(c, _)| c).collect();
    set.sort_unstable();
    set.dedup();
    Ok((all, set))
}

/// Returns the string without the characters that `cut` accepts at the start,
/// at the end, or at both.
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

/// Returns one string, or the strings of an array or a set.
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

/// An empty string occurs once more often than there are characters.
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

/// Checks the pattern `args[at]`. Go refuses a pattern that isn't valid UTF-8.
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

/// OPA splits the template by bytes. Only the value may therefore contain
/// invalid bytes.
pub fn template_match(context: &mut Context, args: &[Value]) -> Out {
    if [0, 2, 3].iter().any(|at| args[*at].holds_raw()) {
        return refused("the pattern of regex.template_match");
    }
    let args = shown(context, args)?;
    regexes::template_match(context, &args)
}

/// OPA's library reads the value as characters, but compares the literal parts of a glob
/// as bytes. A U+FFFD in the glob therefore doesn't match an invalid byte, and `?`
/// matches both.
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

/// Outside of strings, neither an invalid byte nor U+FFFD is valid JSON. Inside strings,
/// Go replaces each invalid byte with U+FFFD.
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

/// Returns whether an invalid byte certainly makes the text invalid YAML for OPA.
/// OPA's parser stops at the end of the first document, and reads text with a
/// byte order mark for UTF-16 as UTF-16. The result is therefore `false` if the
/// text may contain the end of a document or starts like such a mark.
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

/// As in OPA, an invalid byte in the variables makes the call fail.
pub fn render_template(_: &mut Context, args: &[Value]) -> Out {
    if args[0].holds_raw() {
        return refused("the template of strings.render_template");
    }
    object(args, 1)?;
    failed("the variables are not JSON")
}

/// `google/uuid` recognizes a UUID in brackets by its length alone, so the
/// brackets can be any two bytes.
pub fn uuid_parse(context: &mut Context, args: &[Value]) -> Out {
    let all = bytes(args, 0)?;
    let inner = all.get(1..37).filter(|_| all.len() == 38);
    match inner.and_then(|inner| std::str::from_utf8(inner).ok()) {
        Some(inner) => super::encoding::uuid_parse(context, &[inner.into()]),
        None => Err(Failure::Nothing),
    }
}

/// A layout can contain invalid bytes as literal text, which this engine can't
/// match, so such a layout ends the evaluation. With a valid layout, a time with
/// invalid bytes never matches, and the call fails.
pub fn parse_ns(context: &mut Context, args: &[Value]) -> Out {
    if args[0].holds_raw() {
        return refused("the layout of time.parse_ns");
    }
    unreadable(context, args)
}

/// OPA writes the value as JSON and reads that as YAML, so the output is always
/// valid UTF-8.
pub fn yaml_marshal(context: &mut Context, args: &[Value]) -> Out {
    context.tick(1 + args[0].size() / 16)?;
    context.room(usize::try_from(args[0].size().saturating_mul(3)).unwrap_or(usize::MAX))?;
    let Some(value) = yaml::as_text(&args[0]) else {
        return refused("yaml.marshal of two keys that are one as text");
    };
    jsons::yaml_marshal(context, &[value])
}
