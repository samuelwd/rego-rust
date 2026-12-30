//! `sprintf`, with the verbs of Go 1.27's `fmt` for the values that OPA passes to
//! `fmt.Sprintf`.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/strings>
//! <https://pkg.go.dev/fmt>
//!
//! OPA passes an integer as an `int64` or a `*big.Int`. A number written with a
//! decimal point or an exponent is passed as a `float64`, or as its text if it is
//! outside the range of a `float64`. A string is passed as a string, and any other
//! value as its text in Rego's notation.

use super::raw::bytes as string;
use super::{Context, Failure, Out, array, regexes};
use crate::buffer::Buffer;
use crate::error::{EvalCode, Fault};
use crate::number::{self, Digits, Number};
use crate::runes::{self, runes};
use crate::value::{Repr, Value};
use num_bigint::BigInt;
use num_traits::Signed;
use std::borrow::Cow;
use std::fmt::Write as _;

/// The largest width or precision that Go accepts. As in Go, the limit is
/// checked before each digit, so a number in the format can have one more
/// digit.
const LARGEST: i64 = 1_000_000;

type Done = Result<(), Failure>;

/// An argument that a verb can print.
pub(super) trait Shown {
    /// Returns the width or precision that the argument gives for a `*`.
    fn size(&self) -> Option<i64>;
    /// Writes the argument as Go reports one that no verb used, such as
    /// `int64=5`.
    fn extra(&self, context: &mut Context, out: &mut Buffer) -> Done;
    fn shown(&self, verb: char, spec: &Spec, context: &mut Context, out: &mut Buffer) -> Done;
}

impl Shown for Value {
    fn size(&self) -> Option<i64> {
        match self {
            Value(Repr::Number(n)) if n.weight() < 32 => match go_number(n) {
                Arg::Int(size) => Some(size),
                _ => None,
            },
            _ => None,
        }
    }

    fn extra(&self, context: &mut Context, out: &mut Buffer) -> Done {
        let value = arg(self, context, out.left())?;
        out.push_str(type_name(&value))?;
        out.push('=')?;
        verbed('v', &Spec::default(), &value, out)
    }

    fn shown(&self, verb: char, spec: &Spec, context: &mut Context, out: &mut Buffer) -> Done {
        verbed(verb, spec, &arg(self, context, out.left())?, out)
    }
}

pub(super) enum Arg<'v> {
    Int(i64),
    Big(BigInt),
    Float(f64),
    Text(Cow<'v, [u8]>),
}

/// Returns the argument that OPA passes to Go for the value. The limit of
/// `most` bytes applies when writing a value in Rego's notation. The steps
/// are counted first.
fn arg<'v>(value: &'v Value, context: &mut Context, most: u64) -> Result<Arg<'v>, Failure> {
    Ok(match value {
        Value(Repr::Number(n)) => {
            let digits = n.weight() as u64;
            context.tick(digits / 16 + number::writing(4 * digits))?;
            go_number(n)
        }
        Value(Repr::String(text, _)) => {
            context.tick(text.len() as u64 / 256)?;
            Arg::Text(Cow::Borrowed(text.as_bytes()))
        }
        Value(Repr::Bytes(bytes)) => {
            context.tick(bytes.len() as u64 / 256)?;
            Arg::Text(Cow::Borrowed(bytes))
        }
        other => {
            context.tick(other.reading().min(most / 256 + 1))?;
            let mut text = context.buffer_within(most);
            other.write_term(&mut text)?;
            Arg::Text(Cow::Owned(text.done().into_bytes()))
        }
    })
}

/// Returns the number in the type that Go gets. The type depends on how the
/// number is written: `1.0` isn't an integer.
fn go_number(n: &Number) -> Arg<'static> {
    if let Number(Digits::Int(n)) = n {
        return Arg::Int(*n);
    }
    let text = n.to_string();
    if text.contains(['.', 'e', 'E']) {
        return match text.parse::<f64>() {
            Ok(n) if n.is_finite() => Arg::Float(n),
            // OPA passes a number outside the range of a `float64` as text.
            _ => Arg::Text(text.into_bytes().into()),
        };
    }
    match text.parse::<BigInt>() {
        Ok(whole) => i64::try_from(&whole).map_or(Arg::Big(whole), Arg::Int),
        Err(_) => Arg::Text(text.into_bytes().into()),
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Spec {
    minus: bool,
    plus: bool,
    pub sharp: bool,
    space: bool,
    zero: bool,
    /// The flags `+` and `#` of a `%v`, which have another meaning there than
    /// for other verbs.
    plus_v: bool,
    pub sharp_v: bool,
    width: Option<usize>,
    precision: Option<usize>,
}

/// The reader of a format, with the index of the next argument.
struct Reader<'f, T> {
    format: &'f [u8],
    at: usize,
    values: &'f [T],
    next: usize,
    /// Whether the format attempted to select an argument by position.
    /// Even an invalid index suppresses the report of unused arguments.
    placed: bool,
    good_place: bool,
    /// Whether the rest of the format has no `]`, so that it isn't searched for
    /// one again.
    unclosed: bool,
}

pub fn sprintf(context: &mut Context, args: &[Value]) -> Out {
    Ok(printed(context, string(args, 0)?, array(args, 1)?)?.value())
}

pub(super) fn format<T: Shown>(
    context: &mut Context,
    format: &str,
    values: &[T],
) -> Result<String, Failure> {
    Ok(printed(context, format.as_bytes(), values)?.done())
}

fn printed<T: Shown>(
    context: &mut Context,
    format: &[u8],
    values: &[T],
) -> Result<Buffer, Failure> {
    context.tick(1 + format.len() as u64 / 256)?;
    let mut reader = Reader {
        format,
        at: 0,
        values,
        next: 0,
        placed: false,
        good_place: true,
        unclosed: false,
    };
    let mut out = context.buffer();
    loop {
        let rest = &format[reader.at..];
        let Some(plain) = memchr::memchr(b'%', rest) else {
            out.push_bytes(rest)?;
            break;
        };
        out.push_bytes(&rest[..plain])?;
        reader.at += plain + 1;
        reader.verb(context, &mut out)?;
    }
    let left = values.get(reader.next..).unwrap_or_default();
    if !reader.placed && !left.is_empty() {
        out.push_str("%!(EXTRA ")?;
        for (at, value) in left.iter().enumerate() {
            context.tick(1)?;
            if at > 0 {
                out.push_str(", ")?;
            }
            value.extra(context, &mut out)?;
        }
        out.push(')')?;
    }
    Ok(out)
}

impl<T: Shown> Reader<'_, T> {
    fn peek(&self) -> Option<u8> {
        self.format.get(self.at).copied()
    }

    fn take(&mut self, wanted: u8) -> bool {
        let found = self.peek() == Some(wanted);
        self.at += usize::from(found);
        found
    }

    /// Prints one verb, whose `%` was already read.
    fn verb(&mut self, context: &mut Context, out: &mut Buffer) -> Done {
        let mut spec = Spec::default();
        self.good_place = true;
        while let Some(flag) = self.peek() {
            match flag {
                b'-' => spec.minus = true,
                b'+' => spec.plus = true,
                b'#' => spec.sharp = true,
                b' ' => spec.space = true,
                b'0' => spec.zero = true,
                _ => break,
            }
            self.at += 1;
        }
        let mut after_place = self.place();
        if self.take(b'*') {
            let width = self.asked();
            if width.is_none() {
                out.push_str("%!(BADWIDTH)")?;
            }
            if width.is_some_and(|width| width < 0) {
                // A left-aligned number isn't padded with zeros.
                (spec.minus, spec.zero) = (true, false);
            }
            spec.width = width.and_then(|w| usize::try_from(w.abs()).ok());
            after_place = false;
        } else {
            spec.width = self.digits(self.format.len());
            if after_place && spec.width.is_some() {
                self.good_place = false;
            }
        }
        if self.at + 1 < self.format.len() && self.take(b'.') {
            if after_place {
                self.good_place = false;
            }
            after_place = self.place();
            if self.take(b'*') {
                let precision = self.asked().and_then(|p| usize::try_from(p).ok());
                if precision.is_none() {
                    out.push_str("%!(BADPREC)")?;
                }
                spec.precision = precision;
                after_place = false;
            } else {
                spec.precision = Some(self.digits(self.format.len()).unwrap_or(0));
            }
        }
        if !after_place {
            self.place();
        }
        let Some((verb, own)) = runes::first(&self.format[self.at..]) else {
            return Ok(out.push_str("%!(NOVERB)")?);
        };
        self.at += own.len();
        if verb == '%' {
            return Ok(out.push('%')?);
        }
        let value = self.values.get(self.next);
        let Some(value) = value.filter(|_| self.good_place) else {
            context.tick(1)?;
            out.push_str("%!")?;
            out.push(verb)?;
            return Ok(out.push_str(if self.good_place {
                "(MISSING)"
            } else {
                "(BADINDEX)"
            })?);
        };
        self.next += 1;
        if matches!(verb, 'v' | 'w') {
            (spec.sharp_v, spec.sharp) = (spec.sharp, false);
            (spec.plus_v, spec.plus) = (spec.plus, false);
        }
        let size = spec.width.unwrap_or(0).max(spec.precision.unwrap_or(0));
        context.tick(1 + size as u64 / 256)?;
        value.shown(verb, &spec, context, out)
    }

    /// Reads a position such as `[2]`, which selects the next argument,
    /// counting from 1.
    fn place(&mut self) -> bool {
        if self.peek() != Some(b'[') {
            return false;
        }
        self.placed = true;
        let rest = &self.format[self.at..];
        let end = if self.unclosed {
            None
        } else {
            memchr::memchr(b']', rest)
        };
        self.unclosed = end.is_none();
        let end = end.filter(|_| rest.len() >= 3);
        let Some(end) = end.map(|end| end + self.at) else {
            self.good_place = false;
            self.at += 1;
            return false;
        };
        self.at += 1;
        let place = self.digits(end).filter(|_| self.at == end);
        self.at = end + 1;
        match place.and_then(|place| place.checked_sub(1)) {
            Some(place) if place < self.values.len() => self.next = place,
            _ => self.good_place = false,
        }
        place.is_some()
    }

    /// Reads a number before `end`. If the number is too large, skips
    /// everything up to `end`.
    fn digits(&mut self, end: usize) -> Option<usize> {
        let mut number: Option<i64> = None;
        while let Some(digit) = self.peek().filter(|b| self.at < end && b.is_ascii_digit()) {
            let so_far = number.unwrap_or(0);
            if so_far > LARGEST {
                self.at = end;
                return None;
            }
            number = Some(so_far * 10 + i64::from(digit - b'0'));
            self.at += 1;
        }
        number.and_then(|number| usize::try_from(number).ok())
    }

    /// Returns the number that a `*` takes from the next argument.
    fn asked(&mut self) -> Option<i64> {
        let value = self.values.get(self.next)?;
        self.next += 1;
        value.size().filter(|n| (-LARGEST..=LARGEST).contains(n))
    }
}

fn type_name(arg: &Arg) -> &'static str {
    match arg {
        Arg::Int(_) => "int64",
        Arg::Big(_) => "*big.Int",
        Arg::Float(_) => "float64",
        Arg::Text(_) => "string",
    }
}

/// Prints an argument with a verb.
pub(super) fn verbed(verb: char, spec: &Spec, arg: &Arg, out: &mut Buffer) -> Done {
    if verb == 'T' {
        return shortened(type_name(arg).as_bytes(), spec, out);
    }
    match arg {
        Arg::Int(n) => {
            let number = Whole {
                size: n.unsigned_abs(),
                negative: *n < 0,
            };
            // Go converts a negative number to one that is larger than any
            // character's.
            let c = u32::try_from(*n).ok().and_then(char::from_u32);
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            match verb {
                'd' | 'v' | 'b' | 'o' | 'O' | 'x' | 'X' => integer(verb, number, spec, out),
                'c' => padded(c.encode_utf8(&mut [0; 4]), spec, out),
                'q' => padded(quoted_character(c, spec.plus), spec, out),
                'U' => unicode(*n, spec, out),
                _ => bad(verb, spec, arg, out),
            }
        }
        Arg::Big(n) => match verb {
            'd' | 's' | 'v' | 'b' | 'o' | 'O' | 'x' | 'X' => big(verb, n, spec, out),
            'w' => {
                out.push_str("%!w(*big.Int=")?;
                words(n, spec, out)?;
                Ok(out.push(')')?)
            }
            'p' => {
                Err(Fault::new(EvalCode::Internal, "`%p` of a long number is not supported").into())
            }
            _ => {
                write_char(out, "%!", verb)?;
                Ok(out.push_str(&format!("(big.Int={n})"))?)
            }
        },
        Arg::Float(n) => match verb {
            'v' => float('g', *n, spec, None, out),
            'F' => float('f', *n, spec, Some(6), out),
            'f' | 'e' | 'E' => float(verb, *n, spec, Some(6), out),
            'b' | 'g' | 'G' | 'x' | 'X' => float(verb, *n, spec, None, out),
            _ => bad(verb, spec, arg, out),
        },
        Arg::Text(text) => match verb {
            'v' if spec.sharp_v => quoted_text(text, spec, out),
            'v' | 's' => shortened(text, spec, out),
            'x' | 'X' => bytes(verb, text, spec, out),
            'q' => quoted_text(text, spec, out),
            _ => bad(verb, spec, arg, out),
        },
    }
}

fn write_char(out: &mut Buffer, before: &str, c: char) -> Done {
    out.push_str(before)?;
    Ok(out.push(c)?)
}

/// Writes `%!z(int64=5)`, for a verb that the argument doesn't support.
fn bad(verb: char, spec: &Spec, arg: &Arg, out: &mut Buffer) -> Done {
    write_char(out, "%!", verb)?;
    out.push('(')?;
    out.push_str(type_name(arg))?;
    out.push('=')?;
    verbed('v', spec, arg, out)?;
    Ok(out.push(')')?)
}

/// Returns the text in quotation marks, as Go writes it.
pub(super) fn quoted(text: &str) -> String {
    let mut out = String::new();
    crate::value::quote_go(text, &mut out);
    out
}

/// Escapes a character as Go's `strconv.Quote` does, or as `QuoteToASCII` does
/// if `ascii` is true.
fn escaped(c: char, quote: char, ascii: bool, out: &mut String) {
    let code = u32::from(c);
    let _ = match c {
        c if c == quote || c == '\\' => write!(out, "\\{c}"),
        ' '..='~' => write!(out, "{c}"),
        '\u{7}' => write!(out, "\\a"),
        '\u{8}' => write!(out, "\\b"),
        '\u{c}' => write!(out, "\\f"),
        '\n' => write!(out, "\\n"),
        '\r' => write!(out, "\\r"),
        '\t' => write!(out, "\\t"),
        '\u{b}' => write!(out, "\\v"),
        '\0'..='\u{1f}' | '\u{7f}' => write!(out, "\\x{code:02x}"),
        c if !ascii && regexes::printable(c) => write!(out, "{c}"),
        '\u{80}'..='\u{ffff}' => write!(out, "\\u{code:04x}"),
        _ => write!(out, "\\U{code:08x}"),
    };
}

fn quoted_character(c: char, ascii: bool) -> String {
    let mut out = String::from("'");
    escaped(c, '\'', ascii, &mut out);
    out.push('\'');
    out
}

/// Writes a quoted string. Each invalid byte becomes a hexadecimal escape,
/// such as `\xff` for byte 255.
fn quoted_text(text: &[u8], spec: &Spec, out: &mut Buffer) -> Done {
    let text = cut(text, spec);
    let plain = |c: char| !matches!(c, '`' | '\u{7f}' | '\u{feff}') && (c == '\t' || c >= ' ');
    if spec.sharp
        && let Ok(text) = std::str::from_utf8(text)
        && text.chars().all(plain)
    {
        return padded(format!("`{text}`"), spec, out);
    }
    out.room(text.len())?;
    let mut made = String::from("\"");
    for part in text.utf8_chunks() {
        for c in part.valid().chars() {
            escaped(c, '"', spec.plus, &mut made);
        }
        for byte in part.invalid() {
            let _ = write!(made, "\\x{byte:02x}");
        }
    }
    made.push('"');
    padded(&made, spec, out)
}

/// Cuts the text to the number of characters that the precision allows.
fn cut<'t>(text: &'t [u8], spec: &Spec) -> &'t [u8] {
    let Some(most) = spec.precision else {
        return text;
    };
    let end: usize = runes(text).take(most).map(|(_, own)| own.len()).sum();
    &text[..end]
}

/// Writes the string, cut to the precision.
fn shortened(text: &[u8], spec: &Spec, out: &mut Buffer) -> Done {
    padded(cut(text, spec), spec, out)
}

pub(super) fn padded(text: impl AsRef<[u8]>, spec: &Spec, out: &mut Buffer) -> Done {
    let text = text.as_ref();
    let width = spec.width.unwrap_or(0);
    let lacking = match width {
        0 => 0,
        width => width.saturating_sub(runes::count(text)),
    };
    if spec.minus {
        out.push_bytes(text)?;
        return Ok(out.fill(' ', lacking)?);
    }
    out.fill(if spec.zero { '0' } else { ' ' }, lacking)?;
    Ok(out.push_bytes(text)?)
}

/// Writes the bytes of a text in hexadecimal, for `%x` and `%X`.
fn bytes(verb: char, text: &[u8], spec: &Spec, out: &mut Buffer) -> Done {
    let count = text.len().min(spec.precision.unwrap_or(usize::MAX));
    let text = &text[..count];
    let mark = match (spec.sharp, verb) {
        (false, _) => "",
        (_, 'x') => "0x",
        _ => "0X",
    };
    out.room(count.saturating_mul(5))?;
    let digits = if verb == 'x' {
        b"0123456789abcdef"
    } else {
        b"0123456789ABCDEF"
    };
    let mut made = out.beside(out.left());
    for (at, byte) in text.iter().enumerate() {
        if at > 0 && spec.space {
            made.push(' ')?;
        }
        if at == 0 || spec.space {
            made.push_str(mark)?;
        }
        for half in [byte >> 4, byte & 15] {
            made.push(digits[usize::from(half)].into())?;
        }
    }
    padded(made.done(), spec, out)
}

/// Writes a code point such as `U+0041`. With `#`, appends the quoted
/// character, such as ` 'A'`, if the code point is valid and printable.
fn unicode(n: i64, spec: &Spec, out: &mut Buffer) -> Done {
    let least = spec.precision.unwrap_or(0).max(4);
    out.room(least)?;
    let mut made = format!("U+{n:0least$X}", least = least.min(16));
    let more = "0".repeat(least.saturating_sub(16));
    made.insert_str(2, &more);
    let c = u32::try_from(n).ok().and_then(char::from_u32);
    if let Some(c) = c.filter(|c| spec.sharp && regexes::printable(*c)) {
        let _ = write!(made, " '{c}'");
    }
    let spec = Spec {
        zero: false,
        ..*spec
    };
    padded(&made, &spec, out)
}

/// A 64-bit integer.
#[derive(Clone, Copy)]
struct Whole {
    size: u64,
    negative: bool,
}

/// Writes a sign, a prefix such as `0x`, zeros, and digits, in this order,
/// padded with spaces to the width.
fn aligned(parts: [&str; 2], zeros: usize, digits: &str, spec: &Spec, out: &mut Buffer) -> Done {
    let length = parts[0].len() + parts[1].len() + zeros + digits.len();
    let lacking = spec.width.unwrap_or(0).saturating_sub(length);
    if !spec.minus {
        out.fill(' ', lacking)?;
    }
    out.push_str(parts[0])?;
    out.push_str(parts[1])?;
    out.fill('0', zeros)?;
    out.push_str(digits)?;
    if spec.minus {
        out.fill(' ', lacking)?;
    }
    Ok(())
}

fn integer(verb: char, n: Whole, spec: &Spec, out: &mut Buffer) -> Done {
    let digits = match verb {
        'b' => format!("{:b}", n.size),
        'o' | 'O' => format!("{:o}", n.size),
        'x' => format!("{:x}", n.size),
        'X' => format!("{:X}", n.size),
        _ => n.size.to_string(),
    };
    let sign = match (n.negative, spec.plus, spec.space) {
        (true, ..) => "-",
        (_, true, _) => "+",
        (_, _, true) => " ",
        _ => "",
    };
    let least = match (spec.precision, spec.width) {
        (Some(0), _) if n.size == 0 => {
            return Ok(out.fill(' ', spec.width.unwrap_or(0))?);
        }
        (Some(least), _) => least,
        (None, Some(width)) if spec.zero && !spec.minus => width.saturating_sub(sign.len()),
        _ => 0,
    };
    let zeros = least.saturating_sub(digits.len());
    let mark = match verb {
        'b' if spec.sharp => "0b",
        'x' if spec.sharp => "0x",
        'X' if spec.sharp => "0X",
        'o' if spec.sharp && zeros == 0 && n.size != 0 => "0",
        'O' if spec.sharp && zeros == 0 && n.size != 0 => "0o0",
        'O' => "0o",
        _ => "",
    };
    aligned([sign, mark], zeros, &digits, spec, out)
}

/// Writes a large integer as Go's `big.Int.Format` does, which has rules of its
/// own.
fn big(verb: char, n: &BigInt, spec: &Spec, out: &mut Buffer) -> Done {
    let sharp = spec.sharp || spec.sharp_v;
    let (base, mark) = match verb {
        'b' => (2, "0b"),
        'o' => (8, "0"),
        'O' => (8, ""),
        'x' => (16, "0x"),
        'X' => (16, "0X"),
        _ => (10, ""),
    };
    let mark = match verb {
        'O' => "0o",
        _ if sharp => mark,
        _ => "",
    };
    let sign = if n.is_negative() {
        "-"
    } else if spec.plus || spec.plus_v {
        "+"
    } else if spec.space {
        " "
    } else {
        ""
    };
    let mut digits = n.abs().to_str_radix(base);
    if verb == 'X' {
        digits.make_ascii_uppercase();
    }
    let mut zeros = spec.precision.unwrap_or(0).saturating_sub(digits.len());
    if spec.zero && !spec.minus && spec.precision.is_none() {
        let length = sign.len() + mark.len() + digits.len();
        zeros = spec.width.unwrap_or(0).saturating_sub(length);
    }
    aligned([sign, mark], zeros, &digits, spec, out)
}

/// Writes a `big.Int` as Go prints any struct, because `%w` doesn't use the
/// number's own format.
fn words(n: &BigInt, spec: &Spec, out: &mut Buffer) -> Done {
    let (_, words) = n.to_u64_digits();
    let named = spec.sharp_v || spec.plus_v;
    out.push('&')?;
    if spec.sharp_v {
        out.push_str("big.Int")?;
    }
    out.push_str(if named { "{neg:" } else { "{" })?;
    padded(n.is_negative().to_string(), spec, out)?;
    let between = if spec.sharp_v { ", " } else { " " };
    out.push_str(between)?;
    if named {
        out.push_str("abs:")?;
    }
    out.push_str(if spec.sharp_v { "big.nat{" } else { "[" })?;
    for (at, word) in words.iter().enumerate() {
        if at > 0 {
            out.push_str(between)?;
        }
        let word = Whole {
            size: *word,
            negative: false,
        };
        let sharp = Spec {
            sharp: true,
            ..*spec
        };
        if spec.sharp_v {
            integer('x', word, &sharp, out)?;
        } else {
            integer('d', word, spec, out)?;
        }
    }
    Ok(out.push_str(if spec.sharp_v { "}}" } else { "]}" })?)
}

/// An upper bound on the number of decimal places at which a `float64` can have a
/// digit other than zero. All further places are filled with zeros.
const PLACES: usize = 1100;

fn float(verb: char, n: f64, spec: &Spec, usual: Option<usize>, out: &mut Buffer) -> Done {
    let precision = spec.precision.or(usual);
    let places = precision.map(|p| p.min(PLACES));
    let lower = verb.to_ascii_lowercase();
    let mut digits = match lower {
        'b' => binary(n.abs()),
        'x' => hexadecimal(n.abs(), places),
        'e' => exponent(n.abs(), places),
        'f' => format!("{:.*}", places.unwrap_or(0), n.abs()),
        _ => shortest(n.abs(), places),
    };
    if verb.is_ascii_uppercase() {
        digits.make_ascii_uppercase();
    }
    // The exponent after the digits, such as `e+06` or `p-02`.
    let tail = match lower {
        'x' => digits.find(['p', 'P']),
        'b' => None,
        _ => digits.find(['e', 'E']),
    };
    let tail = digits.split_off(tail.unwrap_or(digits.len()));
    // The zeros after the last digit that is computed.
    let mut zeros = match lower {
        'x' | 'e' | 'f' => precision.unwrap_or(0).saturating_sub(PLACES),
        _ => 0,
    };
    if spec.sharp && lower != 'b' {
        // The `#` flag always adds a point. With `g`, it also keeps the zeros
        // at the end.
        let mut wanted = match verb {
            'g' | 'G' | 'x' => precision.unwrap_or(6),
            _ => 0,
        };
        let first = digits.find(|c| !matches!(c, '0' | '.'));
        let counted = first.map_or("", |first| &digits[first..]);
        let counted = counted.chars().filter(|c| *c != '.').count();
        wanted = wanted.saturating_sub(counted + zeros);
        if !digits.contains('.') {
            if digits == "0" {
                wanted = wanted.saturating_sub(1);
            }
            digits.push('.');
        }
        zeros += wanted;
    }
    let sign = match (n.is_sign_negative(), spec.plus, spec.space) {
        (true, ..) => "-",
        (_, true, _) => "+",
        (_, _, true) => " ",
        _ => "",
    };
    let length = sign.len() + digits.len() + zeros + tail.len();
    let lacking = spec.width.unwrap_or(0).saturating_sub(length);
    let leading = spec.zero && !spec.minus;
    if !leading && !spec.minus {
        out.fill(' ', lacking)?;
    }
    out.push_str(sign)?;
    if leading {
        out.fill('0', lacking)?;
    }
    out.push_str(&digits)?;
    out.fill('0', zeros)?;
    out.push_str(&tail)?;
    if spec.minus {
        out.fill(' ', lacking)?;
    }
    Ok(())
}

/// Returns the integer mantissa and the binary exponent, such as
/// `4503599627370496p-52`.
fn binary(n: f64) -> String {
    let (bits, held) = (n.to_bits(), (1u64 << 52) - 1);
    let power = i64::try_from(bits >> 52).unwrap_or(0);
    // A subnormal number has no implicit first digit.
    let digits = (bits & held) | u64::from(power > 0) << 52;
    format!("{digits}p{:+}", power.max(1) - 1075)
}

/// Returns the number in hexadecimal notation, such as `0x1.8p+00`.
fn hexadecimal(n: f64, precision: Option<usize>) -> String {
    let bits = n.to_bits();
    let mut fraction = bits & ((1 << 52) - 1);
    let mut power = i64::try_from(bits >> 52).unwrap_or(0) - 1023;
    let mut whole = u64::from(n != 0.0);
    if n == 0.0 {
        power = 0;
    } else if power == -1023 {
        // The mantissa of a subnormal number is shifted until its first digit
        // is 1.
        let shift = fraction.leading_zeros() - 11;
        fraction = (fraction << shift) & ((1 << 52) - 1);
        power = -1022 - i64::from(shift);
    }
    let mut digits = format!("{fraction:013x}");
    match precision {
        None => digits.truncate(digits.trim_end_matches('0').len()),
        Some(places) if places < 13 => {
            // Rounds to the nearest value, and a half to the even digit.
            let cut = 52 - 4 * places;
            let all = (whole << 52) | fraction;
            let (kept, rest) = (all >> cut, all & ((1 << cut) - 1));
            let half = 1 << (cut - 1);
            let up = rest > half || (rest == half && kept % 2 == 1);
            let mut rounded = kept + u64::from(up);
            if rounded >> (4 * places) > 1 {
                rounded >>= 1;
                power += 1;
            }
            whole = rounded >> (4 * places);
            digits = format!("{rounded:0places$x}");
            digits.drain(..digits.len() - places);
        }
        Some(places) => digits.push_str(&"0".repeat(places - 13)),
    }
    let dot = if digits.is_empty() { "" } else { "." };
    let sign = if power < 0 { '-' } else { '+' };
    format!("0x{whole}{dot}{digits}p{sign}{:02}", power.abs())
}

/// Returns the number with an exponent of at least two digits, as in Go:
/// `1.5e+06`.
fn exponent(n: f64, places: Option<usize>) -> String {
    let text = match places {
        Some(places) => format!("{n:.places$e}"),
        None => {
            let short = format!("{n:e}");
            // If two of the shortest texts are equally near, Go uses the one with the
            // even last digit, as rounding to that many digits does.
            let digits = short
                .bytes()
                .take_while(|b| *b != b'e')
                .filter(u8::is_ascii_digit);
            let even = format!("{n:.*e}", digits.count().saturating_sub(1));
            if even.parse() == Ok(n) { even } else { short }
        }
    };
    let (digits, power) = text.split_once('e').unwrap_or((&text, "0"));
    let (sign, power) = match power.strip_prefix('-') {
        Some(power) => ('-', power),
        None => ('+', power),
    };
    format!("{digits}e{sign}{power:0>2}")
}

/// Formats the number for `%g`, with an exponent only if the exponent is less than
/// -4 or at least the precision. A precision of 0 counts as 1. Without a
/// precision, the limit is 6.
fn shortest(n: f64, precision: Option<usize>) -> String {
    if n == 0.0 {
        return "0".into();
    }
    let places = precision.map(|p| p.max(1) - 1);
    let text = exponent(n, places);
    let (digits, power) = text.split_once('e').unwrap_or((&text, "0"));
    let power: i32 = power.parse().unwrap_or(0);
    // Without a precision, Go uses an exponent from one million on.
    let most = precision.map_or(6, |p| i32::try_from(p.max(1)).unwrap_or(i32::MAX));
    let cut = |text: &str| -> String {
        if text.contains('.') {
            text.trim_end_matches('0').trim_end_matches('.').into()
        } else {
            text.into()
        }
    };
    if power < -4 || power >= most {
        return format!("{}{}", cut(digits), &text[digits.len()..]);
    }
    match precision {
        None => {
            // `{n}` isn't used, because it can produce the other of two equally
            // near texts.
            let count = digits.bytes().filter(u8::is_ascii_digit).count();
            let after = i32::try_from(count).unwrap_or(0) - 1 - power;
            format!("{n:.*}", usize::try_from(after).unwrap_or(0))
        }
        Some(p) => {
            let after = i32::try_from(p.max(1)).unwrap_or(i32::MAX) - 1 - power;
            cut(&format!("{n:.*}", usize::try_from(after).unwrap_or(0)))
        }
    }
}
