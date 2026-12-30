//! Splits a template's text into tokens, as Go's `text/template/parse/lex.go`
//! does.

use crate::builtins::regexes::unicode;
use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tok<'t> {
    Text(&'t str),
    /// `{{` and `}}`, without their trim markers.
    Open,
    Close,
    Space,
    /// The name of a function, or a keyword.
    Name(&'t str),
    Bool(bool),
    Dot,
    /// `.name`
    Field(&'t str),
    /// `$name`, including its `$`.
    Variable(&'t str),
    /// A text with its quotation marks.
    Quoted(&'t str),
    Char(&'t str),
    Number(&'t str),
    Assign,
    Declare,
    Pipe,
    Comma,
    Open1,
    Close1,
    End,
}

const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];

/// Returns whether the character is `_` or a letter or decimal digit in Go's Unicode
/// tables.
fn in_name(c: char) -> bool {
    static LETTER: LazyLock<Option<Regex>> = LazyLock::new(|| {
        let mut class = String::from("^[");
        for name in ["L", "Nd"] {
            unicode::write(name, false, false, &mut class)?;
        }
        Regex::new(&(class + "]$")).ok()
    });
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    let mut buffer = [0; 4];
    LETTER
        .as_ref()
        .is_some_and(|l| l.is_match(c.encode_utf8(&mut buffer)))
}

struct Lexer<'t> {
    text: &'t str,
    at: usize,
    out: Vec<Tok<'t>>,
}

pub fn tokens(text: &str) -> Result<Vec<Tok<'_>>, String> {
    let mut lexer = Lexer {
        text,
        at: 0,
        out: Vec::new(),
    };
    while lexer.text_part()? {
        lexer.action()?;
    }
    lexer.out.push(Tok::End);
    Ok(lexer.out)
}

impl<'t> Lexer<'t> {
    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn accept(&mut self, set: &str) -> bool {
        let found = self.peek().filter(|c| set.contains(*c));
        self.at += found.map_or(0, char::len_utf8);
        found.is_some()
    }

    fn skip_spaces(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start_matches(SPACES).len();
    }

    /// Reads the text up to the next action, and the action's `{{`. Returns
    /// `false` at the end of the template. Comments are left out.
    fn text_part(&mut self) -> Result<bool, String> {
        loop {
            let rest = self.rest();
            let Some(end) = rest.find("{{") else {
                if !rest.is_empty() {
                    self.out.push(Tok::Text(rest));
                }
                return Ok(false);
            };
            let after = &rest[end + 2..];
            let trim = after.starts_with('-') && after[1..].starts_with(SPACES);
            let mut text = &rest[..end];
            if trim {
                text = text.trim_end_matches(SPACES);
            }
            if !text.is_empty() {
                self.out.push(Tok::Text(text));
            }
            self.at += end + 2 + if trim { 2 } else { 0 };
            if !self.rest().starts_with("/*") {
                self.out.push(Tok::Open);
                return Ok(true);
            }
            let Some(end) = self.rest()[2..].find("*/") else {
                return Err("unclosed comment".into());
            };
            self.at += end + 4;
            if !self.closed() {
                return Err("comment ends before closing delimiter".into());
            }
        }
    }

    /// Reads a `}}`, or a ` -}}` with the spaces after it. Returns whether
    /// there was one.
    fn closed(&mut self) -> bool {
        let rest = self.rest();
        if rest.starts_with(SPACES) && rest[1..].starts_with("-}}") {
            self.at += 4;
            self.skip_spaces();
            return true;
        }
        let found = rest.starts_with("}}");
        self.at += if found { 2 } else { 0 };
        found
    }

    /// Returns whether a name can end at this position.
    fn at_end_of_name(&self) -> bool {
        self.rest().starts_with("}}")
            || self
                .peek()
                .is_none_or(|c| SPACES.contains(&c) || ".,|:)(".contains(c))
    }

    fn name(&mut self) -> Result<(), String> {
        let rest = self.rest();
        self.at += rest.find(|c| !in_name(c)).unwrap_or(rest.len());
        if self.at_end_of_name() {
            return Ok(());
        }
        Err(format!("bad character {:?}", self.peek()))
    }

    fn action(&mut self) -> Result<(), String> {
        let mut open = 0usize;
        loop {
            let start = self.at;
            if self.closed() {
                if open > 0 {
                    return Err("unclosed left paren".into());
                }
                self.out.push(Tok::Close);
                return Ok(());
            }
            let Some(c) = self.peek() else {
                return Err("unclosed action".into());
            };
            self.at += c.len_utf8();
            let digit_next = self.rest().starts_with(|c: char| c.is_ascii_digit());
            let tok = match c {
                c if SPACES.contains(&c) => {
                    // The last space may belong to a ` -}}`.
                    while self.peek().is_some_and(|c| SPACES.contains(&c))
                        && !self.rest()[1..].starts_with("-}}")
                    {
                        self.at += 1;
                    }
                    Tok::Space
                }
                '=' => Tok::Assign,
                ':' if self.accept("=") => Tok::Declare,
                ':' => return Err("expected :=".into()),
                '|' => Tok::Pipe,
                ',' => Tok::Comma,
                '(' => {
                    open += 1;
                    Tok::Open1
                }
                ')' => {
                    open = open.checked_sub(1).ok_or("unexpected right paren")?;
                    Tok::Close1
                }
                '"' | '\'' | '`' => {
                    self.quoted(c)?;
                    let text = &self.text[start..self.at];
                    if c == '\'' {
                        Tok::Char(text)
                    } else {
                        Tok::Quoted(text)
                    }
                }
                '$' => {
                    if !self.at_end_of_name() {
                        self.name()?;
                    }
                    Tok::Variable(&self.text[start..self.at])
                }
                '.' if !digit_next => {
                    if self.at_end_of_name() {
                        Tok::Dot
                    } else {
                        self.name()?;
                        Tok::Field(&self.text[start + 1..self.at])
                    }
                }
                '+' | '-' | '.' | '0'..='9' => {
                    self.at = start;
                    self.number()?;
                    Tok::Number(&self.text[start..self.at])
                }
                c if in_name(c) => {
                    self.name()?;
                    match &self.text[start..self.at] {
                        "true" => Tok::Bool(true),
                        "false" => Tok::Bool(false),
                        name => Tok::Name(name),
                    }
                }
                c => return Err(format!("unexpected {c:?} in an action")),
            };
            self.out.push(tok);
        }
    }

    /// Reads the rest of a quoted text or character.
    fn quoted(&mut self, quote: char) -> Result<(), String> {
        let mut escaped = false;
        for (at, c) in self.rest().char_indices() {
            if quote != '`' && c == '\n' {
                break;
            }
            if c == quote && !escaped {
                self.at += at + 1;
                return Ok(());
            }
            escaped = c == '\\' && !escaped && quote != '`';
        }
        Err("unterminated quoted string".into())
    }

    fn number(&mut self) -> Result<(), String> {
        let start = self.at;
        let mut fine = self.scan_number();
        if fine && self.rest().starts_with(['+', '-']) {
            // A complex number, such as `1+2i`.
            fine = self.scan_number() && self.text[..self.at].ends_with('i');
        }
        if fine {
            return Ok(());
        }
        Err(format!("bad number syntax: {}", &self.text[start..self.at]))
    }

    fn scan_number(&mut self) -> bool {
        let run = |lexer: &mut Self, digits: &str| while lexer.accept(digits) {};
        self.accept("+-");
        let mut digits = "0123456789_";
        if self.accept("0") {
            if self.accept("xX") {
                digits = "0123456789abcdefABCDEF_";
            } else if self.accept("oO") {
                digits = "01234567_";
            } else if self.accept("bB") {
                digits = "01_";
            }
        }
        run(self, digits);
        if self.accept(".") {
            run(self, digits);
        }
        if (digits.len() == 11 && self.accept("eE")) || (digits.len() == 23 && self.accept("pP")) {
            self.accept("+-");
            run(self, "0123456789_");
        }
        self.accept("i");
        !self.peek().is_some_and(in_name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    Int(i64),
    Float(f64),
    /// A complex number, such as `2i`, which this engine doesn't support.
    Complex,
}

/// Returns whether each `_` is between two digits, or between a prefix and a
/// digit.
fn well_spaced(text: &str) -> bool {
    let digits = text.trim_start_matches(['+', '-']);
    let prefixed = digits.len() > 1
        && digits.starts_with('0')
        && digits[1..].starts_with(['x', 'X', 'o', 'O', 'b', 'B']);
    let digits = if prefixed { &digits[2..] } else { digits };
    let bytes = digits.as_bytes();
    let hexadecimal = prefixed && text.contains(['x', 'X']);
    let digit = |b: &u8| b.is_ascii_digit() || hexadecimal && b.is_ascii_hexdigit();
    (0..bytes.len()).filter(|i| bytes[*i] == b'_').all(|i| {
        let before = i.checked_sub(1).map_or(prefixed, |i| digit(&bytes[i]));
        before && bytes.get(i + 1).is_some_and(digit)
    })
}

/// Returns the number that Go reads from the text, or an error message if the
/// text isn't a number. A text that ends in `i` gives a complex number without
/// further checks.
pub fn number(text: &str) -> Result<Number, String> {
    if text.ends_with('i') {
        return Ok(Number::Complex);
    }
    let bad = || format!("illegal number syntax: {text}");
    if !well_spaced(text) {
        return Err(bad());
    }
    let plain = text.replace('_', "");
    let (negative, digits) = match plain.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, plain.strip_prefix('+').unwrap_or(&plain)),
    };
    let lower = digits.to_ascii_lowercase();
    let (base, whole) = match lower.get(..2) {
        Some("0x") => (16, &lower[2..]),
        Some("0o") => (8, &lower[2..]),
        Some("0b") => (2, &lower[2..]),
        Some(_) if lower.starts_with('0') => (8, &lower[1..]),
        _ => (10, &*lower),
    };
    let signed = if negative {
        format!("-{whole}")
    } else {
        whole.into()
    };
    if let Ok(n) = i64::from_str_radix(&signed, base) {
        return Ok(Number::Int(n));
    }
    if !lower.contains(['.', 'p']) && (base == 16 || !lower.contains('e')) {
        return Err(bad());
    }
    let float = if base == 16 {
        hexadecimal(whole)
    } else {
        lower.parse().ok()
    };
    match float.filter(|f: &f64| f.is_finite()) {
        Some(f) => Ok(Number::Float(if negative { -f } else { f })),
        None => Err(bad()),
    }
}

/// Reads a hexadecimal fraction with a binary exponent, such as `1.8p-3`.
fn hexadecimal(text: &str) -> Option<f64> {
    let (digits, power) = text.split_once('p')?;
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let all = format!("{whole}{part}");
    if all.is_empty() || !all.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // The first 15 digits have more bits than an `f64` holds. The last bit of `value` says
    // whether a later digit isn't zero, so that the number is rounded correctly.
    let digits = all.trim_start_matches('0');
    let (first, more) = digits.split_at(digits.len().min(15));
    let value = u64::from_str_radix(first, 16).unwrap_or(0) * 2;
    let value = value | u64::from(more.bytes().any(|b| b != b'0'));
    let power: i32 = power.parse().ok()?;
    let bits = |digits: &str| i32::try_from(digits.len()).ok()?.checked_mul(4);
    let power = power.checked_sub(bits(part)?)?.checked_add(bits(more)?)?;
    #[allow(clippy::cast_precision_loss)]
    Some(value as f64 * 2f64.powi(power.checked_sub(1)?))
}

/// Returns the text inside Go's quotation marks, as `strconv.Unquote` does.
/// Returns `None` if the text isn't quoted correctly. The result may not be UTF-8.
pub fn unquoted(text: &str) -> Option<Vec<u8>> {
    let quote = text.chars().next()?;
    let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
    if quote == '`' {
        return Some(inner.replace('\r', "").into_bytes());
    }
    let mut out = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        let mut buffer = [0; 4];
        if c != '\\' {
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        let kind = chars.next()?;
        let mut code = |first: &str, length: usize, base: u32| {
            let mut digits = String::from(first);
            while digits.len() < length {
                digits.push(chars.next()?);
            }
            u32::from_str_radix(&digits, base)
                .ok()
                .filter(|_| !digits.starts_with('+'))
        };
        match kind {
            'a' => out.push(7),
            'b' => out.push(8),
            'f' => out.push(12),
            'n' => out.push(b'\n'),
            'r' => out.push(b'\r'),
            't' => out.push(b'\t'),
            'v' => out.push(11),
            '\\' => out.push(b'\\'),
            c if c == quote => out.push(u8::try_from(c).ok()?),
            'x' => out.push(u8::try_from(code("", 2, 16)?).ok()?),
            '0'..='7' => out.push(u8::try_from(code(kind.encode_utf8(&mut buffer), 3, 8)?).ok()?),
            'u' | 'U' => {
                let length = if kind == 'u' { 4 } else { 8 };
                let c = char::from_u32(code("", length, 16)?)?;
                out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            }
            _ => return None,
        }
    }
    Some(out)
}
