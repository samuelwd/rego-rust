//! Writes YAML with the layout of OPA's library (`go.yaml.in/yaml/v3`),
//! including its choice of plain, quoted, and block strings.

use super::scalar::{Scalar, is_allowed, plain, shortest};
use crate::buffer::Buffer;
use crate::error::Fault;
use crate::json;
use crate::number::Number;
use crate::value::{Repr, Value};
use std::borrow::Cow;

/// The longest key, in bytes, that is written as `key:`. A longer key, or one
/// with a line break, is written after a `?`.
const SHORT: usize = 128;

/// The longest key, in characters and with its quotes, that OPA's YAML parser
/// accepts.
const MAX_KEY: usize = 1024;

/// The result of writing. The error means that the text got too long or took
/// too many steps.
type Written = Result<(), Fault>;

/// Appends the value as YAML to `out`, and returns the text. Calls `spend` with
/// the steps of work that grows faster than the value, while that work is done.
pub fn write(
    value: &Value,
    mut out: Buffer,
    spend: &mut impl FnMut(u64) -> Written,
) -> Result<String, Fault> {
    write_value(value, 0, &mut out, spend)?;
    end_line(&mut out)?;
    Ok(out.done())
}

/// Whether OPA can write the value. OPA writes JSON and parses that as YAML,
/// and its YAML parser rejects some characters and long keys in brackets.
pub fn can_write(value: &Value) -> bool {
    let texts = |text: &str| text.chars().all(|c| c < ' ' || is_allowed(c));
    if let Some(entries) = value.pairs() {
        return entries.iter().all(|(key, item)| {
            // A character takes at most four bytes, and escaping it never makes
            // it shorter. A key that doesn't fit in this buffer is therefore
            // too long.
            let is_short = key.size() < 100
                || json::key_text(key, Buffer::new(4 * MAX_KEY as u64)).is_ok_and(|text| {
                    let text = json::to_json(&text.into());
                    text.chars().take(MAX_KEY + 1).count() <= MAX_KEY
                });
            is_short && can_write(key) && can_write(item)
        });
    }
    match value {
        Value(Repr::String(text, _)) => texts(text),
        _ => value.items().unwrap_or_default().iter().all(can_write),
    }
}

fn is_block(value: &Value) -> bool {
    value.items().is_some_and(|i| !i.is_empty()) || value.pairs().is_some_and(|e| !e.is_empty())
}

/// Writes a value whose first line continues the current line.
fn write_value(
    value: &Value,
    indent: usize,
    out: &mut Buffer,
    spend: &mut impl FnMut(u64) -> Written,
) -> Written {
    match value {
        Value(Repr::Array(_)) | Value(Repr::Set(_)) if is_block(value) => {
            for (i, item) in value.items().unwrap_or_default().iter().enumerate() {
                if i > 0 {
                    out.fill(' ', indent)?;
                }
                out.push_str("- ")?;
                write_value(item, indent + 2, out, spend)?;
                end_line(out)?;
            }
        }
        Value(Repr::Object(_)) if is_block(value) => {
            let entries = json::keyed(value, out)?;
            for (i, at) in sorted(&entries, spend)?.into_iter().enumerate() {
                let (key, item) = &entries[at];
                if i > 0 {
                    out.fill(' ', indent)?;
                }
                if key.len() > SHORT || key.contains('\n') {
                    out.push_str("? ")?;
                    write_text(key, Some(indent + 2), out)?;
                    end_line(out)?;
                    out.fill(' ', indent)?;
                    out.push_str(": ")?;
                } else {
                    write_text(key, None, out)?;
                    out.push(':')?;
                    if is_block(item) {
                        out.push('\n')?;
                        out.fill(' ', indent + 2)?;
                    } else {
                        out.push(' ')?;
                    }
                }
                write_value(item, indent + 2, out, spend)?;
                end_line(out)?;
            }
        }
        Value(Repr::String(text, _)) => write_text(text, Some(indent), out)?,
        Value(Repr::Number(number)) => write_number(number, out)?,
        other => json::write_to(other, out)?,
    }
    Ok(())
}

/// Returns the indexes of the entries in the order in which they are written.
fn sorted(
    entries: &[(Cow<str>, &Value)],
    spend: &mut impl FnMut(u64) -> Written,
) -> Result<Vec<usize>, Fault> {
    let mut order: Vec<usize> = Vec::with_capacity(entries.len());
    for (new, (key, _)) in entries.iter().enumerate() {
        // `goes_before` isn't a total order, which the standard sort requires,
        // so this inserts each key by a binary search.
        let mut read = 0;
        let at = order.partition_point(|other| goes_before(&entries[*other].0, key, &mut read));
        let moved = (order.len() - at) / 32;
        spend((read / 16 + moved) as u64)?;
        order.insert(at, new);
    }
    Ok(order)
}

/// Whether `a` comes before `b` in the key order of `yaml.v3` (`keyList.Less`).
/// Letters come after all other characters, except right after a digit, where
/// they come first. `a2` comes before `a10`. Adds the number of digits that
/// were read to `read`.
fn goes_before(a: &str, b: &str, read: &mut usize) -> bool {
    let same = a.bytes().zip(b.bytes()).take_while(|(a, b)| a == b);
    let mut same = same.count();
    while !a.is_char_boundary(same) || !b.is_char_boundary(same) {
        same -= 1;
    }
    let (before, a) = a.split_at(same);
    let b = &b[same..];
    let (Some(x), Some(y)) = (a.chars().next(), b.chars().next()) else {
        return a.is_empty() && !b.is_empty();
    };
    match (x.is_alphabetic(), y.is_alphabetic()) {
        (true, true) => return x < y,
        (false, false) => {}
        (letter, _) => {
            let after_digit = before.chars().next_back().is_some_and(char::is_numeric);
            return letter == after_digit;
        }
    }
    // The digits before the difference matter only if a zero is next, as for
    // `1001` and `101`.
    let mut run = before.bytes().rev().take_while(u8::is_ascii_digit);
    let start = u64::from((x == '0' || y == '0') && run.any(|c| c != b'0'));
    let mut number = |text: &str| {
        let digits = text.bytes().take_while(u8::is_ascii_digit);
        let (number, count) = digits.fold((start, 0), |(n, count), digit| {
            let digit = u64::from(digit - b'0');
            (n.saturating_mul(10).saturating_add(digit), count + 1)
        });
        *read += count;
        (number, count)
    };
    let (left, right) = (number(a), number(b));
    if left != right { left < right } else { x < y }
}

fn end_line(out: &mut Buffer) -> Written {
    if !out.ends_with('\n') {
        out.push('\n')?;
    }
    Ok(())
}

/// Writes a number as OPA's library reads and writes its text. An integer of up
/// to 64 bits stays as it is, and any other number is written like Go's `%g`
/// writes a `float64`. A number too large for a `float64` is written as a
/// string.
fn write_number(number: &Number, out: &mut Buffer) -> Written {
    let text = number.to_string();
    match plain(&text) {
        Scalar::Int(n) => out.push_str(&n.to_string()),
        Scalar::Float(n) => out.push_str(&shortest(n)),
        _ => write_text(&text, None, out),
    }
}

/// Which styles the characters of a text allow, after
/// `yaml_emitter_analyze_scalar`.
struct Allowed {
    plain: bool,
    single: bool,
    block: bool,
}

fn allowed(text: &str) -> Allowed {
    let blank = |c: Option<char>| c.is_none_or(|c| c == ' ' || c == '\t' || is_break(c));
    let mut indicator = text.starts_with("---") || text.starts_with("...");
    let (mut tab, mut special, mut line_break) = (false, false, false);
    let (mut space_break, mut break_space) = (false, false);
    let mut before = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        indicator |= match c {
            '#' => blank(before),
            ':' => blank(next),
            '?' | '-' => before.is_none() && blank(next),
            _ => before.is_none() && ",[]{}&*!|>'\"%@`".contains(c),
        };
        tab |= c == '\t';
        special |= !is_printable(c) && c != '\t' && !is_break(c) || c == '\r';
        line_break |= is_break(c);
        space_break |= is_break(c) && before == Some(' ');
        break_space |= c == ' ' && before.is_some_and(is_break);
        before = Some(c);
    }
    let edge = |c: Option<char>| c.is_some_and(|c| c == ' ' || is_break(c));
    let edges = edge(text.chars().next()) || edge(before);
    Allowed {
        plain: !(indicator || tab || special || line_break || edges),
        single: !(space_break || break_space || tab || special),
        block: !(space_break || special || before == Some(' ')),
    }
}

fn is_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn is_printable(c: char) -> bool {
    matches!(c, ' '..='~' | '\u{a0}'..='\u{d7ff}' | '\u{e000}'..='\u{fefe}' | '\u{ff00}'..='\u{fffd}')
}

/// Whether a parser would read the plain text as something other than a string.
/// Also covers parsers of YAML 1.1.
fn means_else(text: &str) -> bool {
    let old = [
        "y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "n", "N", "no", "No", "NO", "off", "Off",
        "OFF",
    ];
    let unsigned = text.trim_start_matches(['+', '-']);
    old.contains(&text)
        || !matches!(plain(text), Scalar::Text(_))
        || is_base_60(unsigned)
        || is_date(text)
}

fn digits(text: &str, least: usize, most: usize) -> bool {
    (least..=most).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the text looks like `12:30`, which YAML 1.1 reads as a number.
fn is_base_60(text: &str) -> bool {
    let text = text.split_once('.').map_or(text, |(whole, _)| whole);
    let Some((first, rest)) = text.split_once(':') else {
        return false;
    };
    let sixtieth = |p: &str| digits(p, 1, 2) && (p.len() == 1 || p < "60");
    digits(first, 1, usize::MAX) && rest.split(':').all(sixtieth)
}

/// Whether the text looks like `2024-01-01`, with or without a time.
fn is_date(text: &str) -> bool {
    let (date, time) = match text.split_once(['T', 't', ' ']) {
        Some((date, time)) => (date, Some(time)),
        None => (text, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    let [year, month, day] = parts[..] else {
        return false;
    };
    let below = |text: &str, most: u8| text.parse::<u8>().is_ok_and(|n| (1..=most).contains(&n));
    digits(year, 4, 4)
        && digits(month, 1, 2)
        && digits(day, 1, 2)
        && below(month, 12)
        && below(day, 31)
        && time.is_none_or(|time| {
            let zoned = time.ends_with('Z') || time.contains(['+', '-']);
            time.starts_with(|c: char| c.is_ascii_digit())
                && time.matches(':').count() >= 2
                && zoned != text.contains(' ')
        })
}

/// Writes a string. Without an `indent`, it stays on one line, as a key must.
/// With an `indent`, it can become a block of several lines.
fn write_text(text: &str, indent: Option<usize>, out: &mut Buffer) -> Written {
    let allowed = allowed(text);
    if text.contains('\n') {
        match indent {
            Some(indent) if allowed.block => write_literal(text, indent, out),
            _ => write_double(text, out),
        }
    } else if means_else(text) {
        write_double(text, out)
    } else if allowed.plain {
        out.push_str(text)
    } else if allowed.single {
        out.push('\'')?;
        out.push_str(&text.replace('\'', "''"))?;
        out.push('\'')
    } else {
        write_double(text, out)
    }
}

/// Writes a `|` block. Its header tells the indentation if the text starts with
/// a space or a line break, and how to treat the line breaks at the end.
fn write_literal(text: &str, indent: usize, out: &mut Buffer) -> Written {
    // The outermost value has no indentation, but a block needs some.
    let indent = indent.max(2);
    out.push('|')?;
    if text.starts_with([' ', '\n']) {
        out.push('2')?;
    }
    if !text.ends_with('\n') {
        out.push('-')?;
    } else if text == "\n" || text.ends_with("\n\n") {
        out.push('+')?;
    }
    out.push('\n')?;
    for line in text.split_inclusive('\n') {
        if line != "\n" {
            out.fill(' ', indent)?;
        }
        out.push_str(line)?;
    }
    end_line(out)
}

fn write_double(text: &str, out: &mut Buffer) -> Written {
    out.push('"')?;
    for c in text.chars() {
        let short = match c {
            '\0' => "\\0",
            '\u{7}' => "\\a",
            '\u{8}' => "\\b",
            '\t' => "\\t",
            '\n' => "\\n",
            '\u{b}' => "\\v",
            '\u{c}' => "\\f",
            '\r' => "\\r",
            '\u{1b}' => "\\e",
            '"' => "\\\"",
            '\\' => "\\\\",
            '\u{85}' => "\\N",
            '\u{2028}' => "\\L",
            '\u{2029}' => "\\P",
            _ if is_printable(c) => {
                out.push(c)?;
                continue;
            }
            _ => "",
        };
        out.push_str(short)?;
        if short.is_empty() {
            out.push_str(&match u32::from(c) {
                code @ ..0x100 => format!("\\x{code:02X}"),
                code @ 0x100..0x1_0000 => format!("\\u{code:04X}"),
                code => format!("\\U{code:08X}"),
            })?;
        }
    }
    out.push('"')
}
