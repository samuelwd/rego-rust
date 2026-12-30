//! `glob.match` and `glob.quote_meta`. A glob is read as `gobwas/glob` reads
//! it, and becomes a regular expression.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/glob>

use super::regexes::syntax::{Cost, Written};
use super::regexes::{self, Key};
use super::{Context, Failure, Out, array, failed, text};
use crate::value::{Repr, Value};
use std::fmt::Write as _;

pub fn matches(context: &mut Context, args: &[Value]) -> Out {
    let (pattern, value) = (text(args, 0)?, text(args, 2)?);
    // An empty array of delimiters means `.`, and `null` means no delimiters.
    let delimiters: String = match &args[1] {
        Value(Repr::Null) => String::new(),
        _ => {
            let mut all = String::new();
            for item in array(args, 1)? {
                let mut chars = item.as_str().unwrap_or_default().chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => all.push(c),
                    _ => return failed("a delimiter must be a single character"),
                }
            }
            if all.is_empty() { ".".into() } else { all }
        }
    };
    let key = Key::Glob {
        delimiters: delimiters.as_str().into(),
        pattern: pattern.into(),
    };
    let regex = regexes::kept(context, key, |context| {
        context.tick(pattern.len() as u64)?;
        translated(context, pattern, &delimiters)
    })?;
    Ok(regex.is_match(context, value)?.into())
}

fn literal(c: char, out: &mut String) {
    let _ = write!(out, "\\x{{{:X}}}", u32::from(c));
}

/// Translates the glob into a regular expression. Fails if the expression's
/// syntax tree would exceed the size that the evaluation has left.
fn translated(context: &mut Context, pattern: &str, delimiters: &str) -> Result<Written, Failure> {
    // Each single `*` becomes a class of all characters except the delimiters,
    // so duplicates are removed first.
    context.tick(delimiters.len() as u64)?;
    context.room(delimiters.len() * 8)?;
    let mut delimiters: Vec<char> = delimiters.chars().collect();
    delimiters.sort_unstable();
    delimiters.dedup();
    let mut one = String::from("[^");
    delimiters.iter().for_each(|c| literal(*c, &mut one));
    one.push(']');
    if delimiters.is_empty() {
        one = "(?s:.)".into();
    }
    let mut out = String::from("^(?:");
    let (mut depth, mut deepest) = (0_usize, 0);
    let mut cost = Cost::default();
    let wrong = |why: &str| Failure::Failed(why.into());
    let open = || wrong("a class is not closed");
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        let before = out.len();
        match c {
            '*' if chars.next_if_eq(&'*').is_some() => out.push_str("(?s:.)*"),
            '*' => {
                out.push_str(&one);
                out.push('*');
            }
            '?' => out.push_str(&one),
            '\\' => literal(
                chars.next().ok_or_else(|| wrong("a trailing backslash"))?,
                &mut out,
            ),
            '{' => {
                depth += 1;
                deepest = deepest.max(depth);
                out.push_str("(?:");
            }
            '}' if depth > 0 => {
                depth -= 1;
                out.push(')');
            }
            ',' if depth > 0 => out.push('|'),
            '[' => {
                out.push('[');
                if chars.next_if_eq(&'!').is_some() {
                    out.push('^');
                }
                let mut inner = String::new();
                loop {
                    match chars.next().ok_or_else(open)? {
                        ']' => break,
                        '\\' => inner.push(chars.next().ok_or_else(open)?),
                        c => inner.push(c),
                    }
                }
                class(&inner, &mut out)?;
                out.push(']');
            }
            c => literal(c, &mut out),
        }
        let alone = !matches!(c, '*' | '?' | '[' | '{' | '}');
        cost.part(out.len() - before, alone);
        context.room(usize::try_from(cost.held).unwrap_or(usize::MAX))?;
    }
    if depth > 0 {
        return failed("a group is not closed");
    }
    out.push_str(")$");
    Ok(Written::done(out, cost, pattern.len(), deepest))
}

/// Writes the content of a class: one range (`a-z`), or a list of characters.
fn class(inner: &str, out: &mut String) -> Result<(), Failure> {
    let chars: Vec<char> = inner.chars().collect();
    match chars.as_slice() {
        [] => return failed("an empty class"),
        [from, '-', to] => {
            if from > to {
                return failed("a class's range is the wrong way round");
            }
            literal(*from, out);
            out.push('-');
            literal(*to, out);
        }
        [_, '-', _, ..] => return failed("a class holds one range or a list"),
        list => list.iter().for_each(|c| literal(*c, out)),
    }
    Ok(())
}

pub fn quote_meta(_: &mut Context, args: &[Value]) -> Out {
    let mut out = String::new();
    for c in text(args, 0)?.chars() {
        if matches!(c, '*' | '?' | '\\' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    Ok(out.into())
}
