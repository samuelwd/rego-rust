//! Strings. Places and lengths count characters, not bytes.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/strings>

use super::raw::bytes;
use super::{Context, Failure, Out, failed, object, raw, text, texts, whole, wrong};
use crate::value::{Repr, Value};

/// Counts the texts that are about to be read, a step for each 64 bytes.
fn scan(context: &mut Context, args: &[Value]) -> Result<(), Failure> {
    let texts = args.iter().filter_map(Value::as_str);
    let bytes: usize = texts.map(str::len).sum();
    context.tick(bytes as u64 / 64)?;
    Ok(())
}

pub fn concat(context: &mut Context, args: &[Value]) -> Out {
    let between = text(args, 0)?;
    let parts = texts(args, 1)?;
    let size: usize = parts.iter().map(|p| p.len() + between.len()).sum();
    context.tick(size as u64 / 16)?;
    context.room(size)?;
    Ok(parts.join(between).into())
}

pub fn contains(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(text(args, 0)?.contains(text(args, 1)?).into())
}

pub fn startswith(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(text(args, 0)?.starts_with(text(args, 1)?).into())
}

pub fn endswith(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(text(args, 0)?.ends_with(text(args, 1)?).into())
}

fn searched(args: &[Value]) -> Result<(&str, &str), Failure> {
    let (all, part) = (text(args, 0)?, text(args, 1)?);
    if part.is_empty() {
        return failed("empty search character");
    }
    Ok((all, part))
}

pub fn indexof(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let (all, part) = searched(args)?;
    Ok(match all.find(part) {
        Some(at) => Value(Repr::Number(all[..at].chars().count().into())),
        None => Value::int(-1),
    })
}

/// Every place, matches that overlap too.
pub fn indexof_n(context: &mut Context, args: &[Value]) -> Out {
    let (all, part) = searched(args)?;
    // At each place as much is compared as the part is long.
    context.tick(all.len() as u64 * (1 + part.len() as u64 / 256))?;
    let mut out = Vec::new();
    for (place, (at, _)) in all.char_indices().enumerate() {
        if all[at..].starts_with(part) {
            out.push(Value(Repr::Number(place.into())));
        }
    }
    Ok(Value::array(out))
}

/// One character for one, as Go's: `ß` has no capital of its own and stays.
pub fn upper(context: &mut Context, args: &[Value]) -> Out {
    each(context, text(args, 0)?, capital)
}

pub fn lower(context: &mut Context, args: &[Value]) -> Out {
    each(context, text(args, 0)?, small)
}

/// The text with every character changed.
fn each(context: &mut Context, all: &str, change: fn(char) -> char) -> Out {
    context.tick(all.len() as u64 / 16)?;
    context.room(all.len())?;
    Ok(all.chars().map(change).collect::<String>().into())
}

/// Letters that got another case after Unicode 17, which is Go 1.27's.
fn newer(c: char) -> bool {
    matches!(
        u32::from(c),
        0x277 | 0x27c | 0xa7dd | 0xa7e2 | 0xab4b | 0xab4c | 0xab6c | 0xab6d | 0x1df40..=0x1df7f
    )
}

/// Go's `unicode.ToUpper`.
fn capital(c: char) -> char {
    if newer(c) {
        return c;
    }
    // A small letter with an iota below has a capital with one beside, which
    // Rust writes as two.
    let from = u32::from(c);
    let beside = match from {
        0x1f80..=0x1f87 | 0x1f90..=0x1f97 | 0x1fa0..=0x1fa7 => from + 8,
        0x1fb3 | 0x1fc3 | 0x1ff3 => from + 9,
        _ => 0,
    };
    if let Some(one) = char::from_u32(beside).filter(|_| beside > 0) {
        return one;
    }
    let mut many = c.to_uppercase();
    match (many.next(), many.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

/// Go's `unicode.ToLower`.
fn small(c: char) -> char {
    if newer(c) {
        return c;
    }
    c.to_lowercase().next().unwrap_or(c)
}

pub fn replace(context: &mut Context, args: &[Value]) -> Out {
    let (all, old, new) = (text(args, 0)?, text(args, 1)?, text(args, 2)?);
    if old.is_empty() && new.is_empty() {
        return Ok(args[0].clone());
    }
    if old.is_empty() && !all.is_ascii() {
        // OPA cuts between bytes here, and what it makes is no text.
        return raw::replace(context, args);
    }
    scan(context, args)?;
    let times = all.matches(old).count();
    let size = all.len().saturating_add(times.saturating_mul(new.len()));
    context.room(size)?;
    context.tick(size as u64 / 16)?;
    Ok(all.replace(old, new).into())
}

/// A list of strings that are made one by one. Each is counted before the next
/// is made, and the list before it takes more room.
pub fn gathered(context: &mut Context, parts: impl Iterator<Item = Value>) -> Out {
    let mut out = Vec::new();
    for part in parts {
        context.tick(1)?;
        // Each part is a text of its own, beside its place in the list.
        context.grow(16 + part.as_bytes().map_or(0, <[u8]>::len) as u64)?;
        if out.len() == out.capacity() {
            context.room(out.len() * 48)?;
        }
        out.push(part);
    }
    Ok(Value::array(out))
}

/// Which parts of so many: the first `n`, or the last when `n` is below zero.
pub fn first_or_last(n: i64, count: impl FnOnce() -> usize) -> (usize, usize) {
    let many = usize::try_from(n.unsigned_abs()).unwrap_or(usize::MAX);
    let left_out = if n < 0 {
        count().saturating_sub(many)
    } else {
        0
    };
    (left_out, many)
}

/// With nothing to split by, every character is a part.
fn characters(all: &str) -> impl Iterator<Item = Value> {
    let mut encoded = [0; 4];
    all.chars()
        .map(move |c| (&*c.encode_utf8(&mut encoded)).into())
}

pub fn split(context: &mut Context, args: &[Value]) -> Out {
    let (all, by) = (text(args, 0)?, text(args, 1)?);
    context.tick(all.len() as u64 / 16)?;
    if by.is_empty() {
        return gathered(context, characters(all));
    }
    gathered(context, all.split(by).map(Value::from))
}

/// The first `n` parts, or the last when `n` is below zero.
pub fn split_n(context: &mut Context, args: &[Value]) -> Out {
    let (all, by, n) = (text(args, 0)?, text(args, 1)?, whole(args, 2)?);
    context.tick(all.len() as u64 / 16)?;
    if by.is_empty() {
        let (left_out, many) = first_or_last(n, || all.chars().count());
        return gathered(context, characters(all).skip(left_out).take(many));
    }
    let (left_out, many) = first_or_last(n, || all.matches(by).count() + 1);
    // What is left out is not made.
    let kept = all.split(by).skip(left_out).take(many);
    gathered(context, kept.map(Value::from))
}

pub fn substring(context: &mut Context, args: &[Value]) -> Out {
    let (all, from, length) = (text(args, 0)?, whole(args, 1)?, whole(args, 2)?);
    context.tick(all.len() as u64 / 16)?;
    let Ok(from) = usize::try_from(from) else {
        return failed("negative offset");
    };
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    Ok(all
        .chars()
        .skip(from)
        .take(length)
        .collect::<String>()
        .into())
}

/// The characters to cut, sorted. Both texts are counted: any of the first can
/// be looked for in the second.
fn cutset<'v>(context: &mut Context, args: &'v [Value]) -> Result<(&'v str, Vec<char>), Failure> {
    let (all, set) = (text(args, 0)?, text(args, 1)?);
    context.tick(set.len() as u64 + all.len() as u64 / 16)?;
    context.room(set.len().saturating_mul(4))?;
    let mut set: Vec<char> = set.chars().collect();
    set.sort_unstable();
    set.dedup();
    Ok((all, set))
}

pub fn trim(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let left = all.trim_matches(|c| set.binary_search(&c).is_ok());
    Ok(left.into())
}

pub fn trim_left(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let left = all.trim_start_matches(|c| set.binary_search(&c).is_ok());
    Ok(left.into())
}

pub fn trim_right(context: &mut Context, args: &[Value]) -> Out {
    let (all, set) = cutset(context, args)?;
    let left = all.trim_end_matches(|c| set.binary_search(&c).is_ok());
    Ok(left.into())
}

pub fn trim_prefix(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let all = text(args, 0)?;
    Ok(all.strip_prefix(text(args, 1)?).unwrap_or(all).into())
}

pub fn trim_suffix(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    let all = text(args, 0)?;
    Ok(all.strip_suffix(text(args, 1)?).unwrap_or(all).into())
}

pub fn trim_space(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(text(args, 0)?.trim().into())
}

/// One string, or an array or a set of them.
fn one_or_many(args: &[Value], at: usize) -> Result<Vec<&str>, Failure> {
    match &args[at] {
        Value(Repr::String(one, _)) => Ok(vec![&**one]),
        Value(Repr::Array(_)) | Value(Repr::Set(_)) => texts(args, at),
        other => Err(wrong(at, "one of {string, set, array}", other)),
    }
}

fn any(context: &mut Context, args: &[Value], fits: fn(&str, &str) -> bool) -> Out {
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

pub fn count(context: &mut Context, args: &[Value]) -> Out {
    scan(context, args)?;
    Ok(Value(Repr::Number(
        text(args, 0)?.matches(text(args, 1)?).count().into(),
    )))
}

pub fn reverse(context: &mut Context, args: &[Value]) -> Out {
    context.tick(text(args, 0)?.len() as u64 / 16)?;
    Ok(text(args, 0)?.chars().rev().collect::<String>().into())
}

/// Replaces each pattern in one pass: at every place the first pattern, in
/// order, that fits. What was put in is not looked at again. It goes by bytes:
/// an empty pattern fits between those of one character too.
pub fn replace_n(context: &mut Context, args: &[Value]) -> Out {
    let mut patterns = Vec::new();
    for (old, new) in object(args, 0)? {
        let Some(old) = old.as_bytes() else {
            return Err(Failure::Type(
                "operand 1 non-string key found in pattern object".into(),
            ));
        };
        let Some(new) = new.as_bytes() else {
            return Err(Failure::Type(
                "operand 1 non-string value found in pattern object".into(),
            ));
        };
        patterns.push((old, new));
    }
    let all = bytes(args, 1)?;
    // At each place every pattern is compared, as far as it is long.
    let long: usize = patterns.iter().map(|p| 1 + p.0.len() / 256).sum();
    context.tick((all.len() as u64).saturating_mul(1 + long as u64))?;
    // An empty pattern sorts first and fits everywhere, before any other.
    let (empty, patterns): (Vec<_>, Vec<_>) = patterns.into_iter().partition(|p| p.0.is_empty());
    let empty = empty.first().map_or(&b""[..], |p| p.1);
    let mut out = context.buffer();
    let mut at = 0;
    loop {
        out.push_bytes(empty)?;
        let rest = &all[at..];
        if let Some((old, new)) = patterns.iter().find(|p| rest.starts_with(p.0)) {
            out.push_bytes(new)?;
            at += old.len();
        } else if let Some(next) = rest.first_chunk::<1>() {
            out.push_bytes(next)?;
            at += 1;
        } else {
            return Ok(out.value());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{capital, small};

    #[test]
    fn every_letter_changes_as_in_go() {
        let mixed = |change: fn(char) -> char| {
            let all = ('\0'..=char::MAX).map(|c| u64::from(u32::from(change(c))));
            all.fold(0xcbf2_9ce4_8422_2325, |hash: u64, c| {
                (hash ^ c).wrapping_mul(0x100_0000_01b3)
            })
        };
        // Go 1.27.3's `unicode.ToUpper` and `unicode.ToLower` of every
        // character, mixed as above.
        assert_eq!(mixed(capital), 0xcbe5_7ebb_9263_9b37);
        assert_eq!(mixed(small), 0xa861_e6d6_0723_bfc8);
    }
}
