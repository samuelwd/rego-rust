//! `regex.globs_match`: whether some text matches two patterns of a small
//! language: characters, `.`, `[a-z]`, and `+` or `*` after one of these.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/regex>
//!
//! OPA uses yashtewari/glob-intersection v0.2.0. This module gives the same
//! answers, including those that differ from a full intersection. OPA's library
//! tries every way in which two starred tokens can share a text, which can take
//! exponential time. Here, `flagged` computes each pair of remaining token
//! ranges only once.

use super::{Context, Failure, Out, text};
use crate::value::Value;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flag {
    None,
    Plus,
    Star,
}

#[derive(Clone, PartialEq, Eq)]
enum Kind {
    Char(u32),
    Dot,
    /// Sorted ranges of characters that neither overlap nor touch.
    Set(Vec<(u32, u32)>),
}

struct Token {
    kind: Kind,
    flag: Flag,
}

pub fn matches(context: &mut Context, args: &[Value]) -> Out {
    let (left, right) = (text(args, 0)?, text(args, 1)?);
    context.tick((left.len() + right.len()) as u64)?;
    // The memory for the characters, their tokens, and the simplified tokens.
    let each = size_of::<char>() + 2 * size_of::<Token>();
    context.room((left.len() + right.len()).saturating_mul(each))?;
    let globs = [
        simplified(tokens(left).map_err(Failure::Failed)?),
        simplified(tokens(right).map_err(Failure::Failed)?),
    ];
    let mut search = Search {
        context,
        globs: [&globs[0], &globs[1]],
        settled: HashMap::new(),
    };
    Ok(search.not_empty()?.into())
}

/// Reads one character, and returns whether a `\` escaped it.
fn character(input: &[char], at: &mut usize) -> Result<Option<(char, bool)>, String> {
    let Some(first) = input.get(*at) else {
        return Ok(None);
    };
    if *first != '\\' {
        *at += 1;
        return Ok(Some((*first, false)));
    }
    let Some(next) = input.get(*at + 1) else {
        return Err("input ends with a \\ (escape) character".into());
    };
    *at += 2;
    Ok(Some((*next, true)))
}

fn tokens(pattern: &str) -> Result<Vec<Token>, String> {
    let input: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(read) = character(&input, &mut at)? {
        let kind = match read {
            ('.', false) => Kind::Dot,
            ('[', false) => set(&input, &mut at)?,
            (']', false) => return Err("set-close ']' with no preceding '['".into()),
            (c @ ('+' | '*'), false) => {
                return Err(format!("flag '{c}' must be preceded by a non-flag"));
            }
            (c, _) => Kind::Char(c.into()),
        };
        let mut after = at;
        let flag = match character(&input, &mut after)? {
            Some(('+', false)) => Flag::Plus,
            Some(('*', false)) => Flag::Star,
            _ => Flag::None,
        };
        if flag != Flag::None {
            at = after;
        }
        out.push(Token { kind, flag });
    }
    Ok(out)
}

/// Reads a set after its `[`, up to and including the `]`.
fn set(input: &[char], at: &mut usize) -> Result<Kind, String> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    // The character that starts the range if a `-` follows.
    let mut previous = None;
    while let Some(read) = character(input, at)? {
        match read {
            (']', false) => {
                ranges.sort_unstable();
                ranges.dedup_by(|next, kept| {
                    let joined = next.0 <= kept.1.saturating_add(1);
                    if joined {
                        kept.1 = kept.1.max(next.1);
                    }
                    joined
                });
                return Ok(Kind::Set(ranges));
            }
            ('-', false) => {
                let Some(from) = previous.take() else {
                    return Err("range character '-' must be preceded by a character".into());
                };
                if *at + 1 >= input.len() {
                    return Err("range character '-' must be followed by a character".into());
                }
                let to = match character(input, at)? {
                    Some((c, escaped)) if escaped || !matches!(c, ']' | '-') => u32::from(c),
                    _ => return Err("range character '-' cannot be followed by a symbol".into()),
                };
                if to < from {
                    return Err("range is out of order".into());
                }
                ranges.push((from, to));
            }
            (c, _) => {
                ranges.push((c.into(), c.into()));
                previous = Some(u32::from(c));
            }
        }
    }
    Err("found [ without matching ]".into())
}

/// Joins adjacent tokens of the same kind if both have a flag.
fn simplified(tokens: Vec<Token>) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::with_capacity(tokens.len());
    for token in tokens {
        match out.last_mut() {
            Some(last)
                if token.flag != Flag::None
                    && last.flag != Flag::None
                    && last.kind == token.kind =>
            {
                if token.flag == Flag::Plus {
                    last.flag = Flag::Plus;
                }
            }
            _ => out.push(token),
        }
    }
    out
}

fn meet(a: &Token, b: &Token) -> bool {
    match (&a.kind, &b.kind) {
        (Kind::Dot, _) | (_, Kind::Dot) => true,
        (Kind::Char(a), Kind::Char(b)) => a == b,
        (Kind::Char(c), Kind::Set(set)) | (Kind::Set(set), Kind::Char(c)) => {
            set.iter().any(|(from, to)| (from..=to).contains(&c))
        }
        (Kind::Set(a), Kind::Set(b)) => {
            let (mut i, mut j) = (0, 0);
            while i < a.len() && j < b.len() {
                if a[i].1 < b[j].0 {
                    i += 1;
                } else if b[j].1 < a[i].0 {
                    j += 1;
                } else {
                    return true;
                }
            }
            false
        }
    }
}

/// The remaining tokens of one pattern: `glob` is the pattern's index, and
/// `from..to` is the range of its tokens.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Rest {
    glob: usize,
    from: usize,
    to: usize,
}

impl Rest {
    fn after(self, tokens: usize) -> Rest {
        Rest {
            from: self.from + tokens,
            ..self
        }
    }

    fn len(self) -> usize {
        self.to - self.from
    }
}

struct Search<'a, 'c> {
    context: &'c mut Context,
    globs: [&'a [Token]; 2],
    settled: HashMap<(Rest, Rest), bool>,
}

impl<'a> Search<'a, '_> {
    fn at(&self, rest: Rest, index: usize) -> &'a Token {
        &self.globs[rest.glob][rest.from + index]
    }

    fn meet(&mut self, a: &Token, b: &Token) -> Result<bool, Failure> {
        let ranges = |token: &Token| match &token.kind {
            Kind::Set(ranges) => ranges.len() as u64,
            _ => 0,
        };
        self.context.tick(1 + ranges(a) + ranges(b))?;
        Ok(meet(a, b))
    }

    fn not_empty(&mut self) -> Result<bool, Failure> {
        let [left, right] = self.globs;
        let plain = |i: usize, j: usize| left[i].flag == Flag::None && right[j].flag == Flag::None;
        let mut start = 0;
        while start < left.len() && start < right.len() && plain(start, start) {
            if !self.meet(&left[start], &right[start])? {
                return Ok(false);
            }
            start += 1;
        }
        // Keep the last matching pair of tokens in the prefix so that
        // trimming alone never leaves a pattern empty.
        start = start.saturating_sub(1);
        let mut cut = 0;
        while left.len() > start + cut
            && right.len() > start + cut
            && plain(left.len() - 1 - cut, right.len() - 1 - cut)
        {
            if !self.meet(&left[left.len() - 1 - cut], &right[right.len() - 1 - cut])? {
                return Ok(false);
            }
            cut += 1;
        }
        cut = cut.saturating_sub(1);
        let rest = |glob: usize| Rest {
            glob,
            from: start,
            to: self.globs[glob].len() - cut,
        };
        let (left, right) = (rest(0), rest(1));
        self.normal(left, right)
    }

    /// Returns whether some text matches the remaining tokens of both patterns.
    fn normal(&mut self, a: Rest, b: Rest) -> Result<bool, Failure> {
        let mut i = 0;
        while i < a.len() && i < b.len() {
            let (one, other) = (self.at(a, i), self.at(b, i));
            if one.flag != Flag::None || other.flag != Flag::None {
                return self.flagged(a.after(i), b.after(i));
            }
            if !self.meet(one, other)? {
                return Ok(false);
            }
            i += 1;
        }
        Ok(i == a.len() && i == b.len())
    }

    /// Like `normal`, if at least one of the two starts with a flagged token.
    fn flagged(&mut self, a: Rest, b: Rest) -> Result<bool, Failure> {
        if let Some(known) = self.settled.get(&(a, b)) {
            return Ok(*known);
        }
        let (long, other) = match self.at(a, 0).flag {
            Flag::None => (b, a),
            _ => (a, b),
        };
        let answer = stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
            if self.at(long, 0).flag == Flag::Star {
                self.star(long, other)
            } else {
                self.plus(long, other)
            }
        })?;
        self.context.grow(64)?;
        self.settled.insert((a, b), answer);
        Ok(answer)
    }

    fn plus(&mut self, plus: Rest, other: Rest) -> Result<bool, Failure> {
        let (one, first) = (self.at(plus, 0), self.at(other, 0));
        if !self.meet(one, first)? {
            return Ok(false);
        }
        if self.star(plus, other.after(1))? {
            return Ok(true);
        }
        Ok(first.flag != Flag::None && self.normal(plus.after(1), other)?)
    }

    fn star(&mut self, star: Rest, other: Rest) -> Result<bool, Failure> {
        let one = self.at(star, 0);
        let next = (star.len() > 1).then(|| self.at(star, 1));
        for i in 0..other.len() {
            let token = self.at(other, i);
            if let Some(next) = next
                && self.meet(token, next)?
                && self.normal(star.after(1), other.after(i))?
            {
                return Ok(true);
            }
            if !self.meet(token, one)? {
                return Ok(false);
            }
        }
        Ok(next.is_none())
    }
}
