//! Splits the text of a policy into tokens.
//! <https://www.openpolicyagent.org/docs/policy-reference#grammar>

use crate::error::{LoadCode, LoadError, Location};
use crate::number::{NoNumber, Number};
use crate::stop::Watch;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(Arc<str>),
    /// A number's text and value. The value is `None` if OPA wouldn't accept the number,
    /// for example because it is out of range. The lexer computes the value once, because
    /// the parser can read a token many times.
    Number(Arc<str>, Option<Number>),
    String(Arc<str>),
    Template(Arc<[Part]>),
    /// Punctuation and operators, by their text.
    Sym(&'static str),
    End,
}

/// A piece of a template string.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    Text(String),
    Tokens(Arc<[Token]>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub row: u32,
    pub col: u32,
    /// The row on which the token ends. It can differ from `row` for a raw string.
    pub end_row: u32,
    /// Whether white space (or the start of the text) comes before it.
    pub spaced: bool,
}

/// The maximum nesting depth of template strings.
const MAX_TEMPLATE_DEPTH: u32 = 16;

const SYMBOLS: [&str; 26] = [
    ":=", "==", "!=", "<=", ">=", "<", ">", "=", "+", "-", "*", "/", "%", "&", "|", "(", ")", "[",
    "]", "{", "}", ",", ";", ":", ".", "$",
];

pub struct Lexer<'a> {
    file: &'a Arc<str>,
    text: &'a str,
    at: usize,
    row: u32,
    line_start: usize,
    comments: Vec<Comment<'a>>,
    watch: Option<&'a Watch>,
}

/// A comment. `text` doesn't include the `#`.
#[derive(Clone, Copy, Debug)]
pub struct Comment<'a> {
    pub text: &'a str,
    pub row: u32,
    pub col: u32,
}

/// Returns the tokens of a text. Fails if `watch` ends the load before the text does.
pub fn tokens(file: &Arc<str>, text: &str, watch: &Watch) -> Result<Vec<Token>, LoadError> {
    Lexer::new(file, text, Some(watch)).run(false, 0)
}

pub fn tokens_and_comments<'a>(
    file: &'a Arc<str>,
    text: &'a str,
) -> Result<(Vec<Token>, Vec<Comment<'a>>), LoadError> {
    let mut lexer = Lexer::new(file, text, None);
    let tokens = lexer.run(false, 0)?;
    Ok((tokens, lexer.comments))
}

impl<'a> Lexer<'a> {
    fn new(file: &'a Arc<str>, text: &'a str, watch: Option<&'a Watch>) -> Lexer<'a> {
        Lexer {
            file,
            text,
            at: 0,
            row: 1,
            line_start: 0,
            comments: Vec::new(),
            watch,
        }
    }

    fn error(&self, message: impl Into<String>) -> LoadError {
        LoadError::new(
            LoadCode::Parse,
            &Location {
                file: self.file.clone(),
                row: self.row,
                col: self.col(self.at),
            },
            message,
        )
    }

    fn col(&self, at: usize) -> u32 {
        u32::try_from(at - self.line_start + 1).unwrap_or(u32::MAX)
    }

    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += c.len_utf8();
        if c == '\n' {
            self.row += 1;
            self.line_start = self.at;
        }
        Some(c)
    }

    /// Returns the tokens up to the end of the text or, if `in_template` is true, up to
    /// the `}` that closes an expression in a template string.
    fn run(&mut self, in_template: bool, depth: u32) -> Result<Vec<Token>, LoadError> {
        let mut out = Vec::new();
        let mut open = 0usize;
        loop {
            self.watch.map_or(Ok(()), Watch::check)?;
            let spaced = self.skip_space() || out.is_empty();
            let (row, col) = (self.row, self.col(self.at));
            let tok = match self.peek() {
                None if in_template => return Err(self.error("unterminated template expression")),
                None => Tok::End,
                Some('}') if in_template && open == 0 => {
                    self.bump();
                    Tok::End
                }
                Some(_) => self.token(depth)?,
            };
            match tok {
                Tok::Sym("{") => open += 1,
                Tok::Sym("}") => open = open.saturating_sub(1),
                _ => {}
            }
            let last = tok == Tok::End;
            out.push(Token {
                tok,
                row,
                col,
                end_row: self.row,
                spaced,
            });
            if last {
                return Ok(out);
            }
        }
    }

    fn skip_space(&mut self) -> bool {
        let start = self.at;
        while let Some(c) = self.peek() {
            match c {
                ' ' | '\t' | '\r' | '\n' => {
                    self.bump();
                }
                '#' => {
                    let text: &'a str = self.text;
                    let (start, col) = (self.at, self.col(self.at));
                    self.at = text[start..].find('\n').map_or(text.len(), |n| start + n);
                    let line = &text[start + 1..self.at];
                    self.comments.push(Comment {
                        text: line.strip_suffix('\r').unwrap_or(line),
                        row: self.row,
                        col,
                    });
                }
                _ => break,
            }
        }
        self.at > start
    }

    fn token(&mut self, depth: u32) -> Result<Tok, LoadError> {
        let rest = &self.text[self.at..];
        let first = rest.chars().next().unwrap_or('\0');
        if first.is_ascii_alphabetic() || first == '_' {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            self.at += end;
            return Ok(Tok::Ident(rest[..end].into()));
        }
        // `.5` is a number, but directly after a term, `.` starts a key.
        let bare = first == '.'
            && rest[1..].starts_with(|c: char| c.is_ascii_digit())
            && !self.text[..self.at]
                .ends_with(|c: char| c.is_alphanumeric() || "_])}\"`".contains(c));
        if first.is_ascii_digit() || bare {
            return self.number();
        }
        if first == '"' {
            self.bump();
            return Ok(Tok::String(self.quoted()?.into()));
        }
        if first == '`' {
            self.bump();
            let Some(end) = rest[1..].find('`') else {
                return Err(self.error("non-terminated string"));
            };
            for _ in rest[1..=end].chars() {
                self.bump();
            }
            self.bump();
            return Ok(Tok::String(rest[1..=end].into()));
        }
        if rest.starts_with("$\"") || rest.starts_with("$`") {
            return self.template(depth);
        }
        for symbol in SYMBOLS {
            if symbol != "$" && rest.starts_with(symbol) {
                self.at += symbol.len();
                return Ok(Tok::Sym(symbol));
            }
        }
        Err(self.error(format!("illegal token: {first:?}")))
    }

    fn number(&mut self) -> Result<Tok, LoadError> {
        let bytes = self.text.as_bytes();
        let start = self.at;
        let mut at = self.at;
        let digits = |mut at: usize| {
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            at
        };
        at = digits(at);
        if bytes.get(at) == Some(&b'.') && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
            at = digits(at + 1);
        }
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            let mut after = at + 1;
            if matches!(bytes.get(after), Some(b'+' | b'-')) {
                after += 1;
            }
            at = digits(after);
        }
        self.at = at;
        if bytes
            .get(at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return Err(self.error("illegal number format"));
        }
        let text = &self.text[start..at];
        let whole = if text.starts_with('.') { "0" } else { "" };
        {
            let text = format!("{whole}{text}");
            let value = match Number::literal(&text) {
                Err(NoNumber::Unknown) => {
                    let mut error = self.error(NoNumber::UNKNOWN);
                    error.code = LoadCode::TooLarge;
                    return Err(error);
                }
                value => value.ok(),
            };
            Ok(Tok::Number(text.into(), value))
        }
    }

    /// Reads the rest of a string in double quotes, which has the escapes of JSON.
    fn quoted(&mut self) -> Result<String, LoadError> {
        let mut out = String::new();
        loop {
            match self.bump() {
                Some('"') => return Ok(out),
                Some('\\') => self.escape(&mut out)?,
                Some('\n') | None => return Err(self.error("non-terminated string")),
                Some(c) => out.push(c),
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), LoadError> {
        let c = match self.bump() {
            Some(c @ ('"' | '\\' | '/')) => c,
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('u') => {
                let high = self.hex4()?;
                if (0xd800..0xdc00).contains(&high) && self.text[self.at..].starts_with("\\u") {
                    let back = self.at;
                    self.at += 2;
                    let low = self.hex4()?;
                    if (0xdc00..0xe000).contains(&low) {
                        let code = 0x1_0000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        return Ok(());
                    }
                    self.at = back;
                }
                char::from_u32(high).unwrap_or('\u{fffd}')
            }
            _ => return Err(self.error("illegal escape sequence")),
        };
        out.push(c);
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, LoadError> {
        let digits = self.text.get(self.at..self.at + 4);
        let code = digits
            .filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|d| u32::from_str_radix(d, 16).ok());
        let Some(code) = code else {
            return Err(self.error("illegal \\u escape"));
        };
        self.at += 4;
        Ok(code)
    }

    /// Reads a template string: `$"... {term} ..."`, or the same in backticks, which can
    /// have several lines.
    /// <https://www.openpolicyagent.org/docs/policy-language#string-interpolation>
    fn template(&mut self, depth: u32) -> Result<Tok, LoadError> {
        if depth >= MAX_TEMPLATE_DEPTH {
            return Err(self.error("template strings nest too deep"));
        }
        self.bump();
        let raw = self.bump() == Some('`');
        let mut parts = Vec::new();
        let mut text = String::new();
        loop {
            match self.peek() {
                Some('`') if raw => break,
                Some('"') if !raw => break,
                Some('\\') if self.text[self.at + 1..].starts_with('{') => {
                    self.bump();
                    self.bump();
                    text.push('{');
                }
                Some('\\') if !raw => {
                    self.bump();
                    self.escape(&mut text)?;
                }
                Some('{') => {
                    self.bump();
                    if !text.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut text)));
                    }
                    parts.push(Part::Tokens(self.run(true, depth + 1)?.into()));
                }
                None => return Err(self.error("non-terminated template string")),
                Some('\n') if !raw => return Err(self.error("non-terminated template string")),
                Some(c) => {
                    self.bump();
                    text.push(c);
                }
            }
        }
        self.bump();
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Tok::Template(parts.into()))
    }
}
