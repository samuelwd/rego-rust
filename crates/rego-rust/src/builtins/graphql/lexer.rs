//! The GraphQL lexer, which returns the same tokens as gqlparser, OPA's parser.
//!
//! apollo-parser's lexer isn't used, because it refuses some text that gqlparser
//! accepts, such as a block string that ends in four quotes, and because it reads
//! some escapes differently.
//! <https://spec.graphql.org/October2021/#sec-Language.Source-Text>

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    End,
    /// Punctuation, by its first byte: `...` is `.`.
    Mark(u8),
    Name,
    Int,
    Float,
    Text,
    Block,
    Comment,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Kind,
    /// The text of a name, a number, a comment with its `#`, or a string with
    /// its escapes decoded. Empty for punctuation.
    pub text: String,
}

pub struct Lexer<'t> {
    text: &'t str,
    at: usize,
}

impl<'t> Lexer<'t> {
    pub fn new(text: &'t str) -> Lexer<'t> {
        Lexer { text, at: 0 }
    }

    fn byte(&self, ahead: usize) -> u8 {
        let byte = self.text.as_bytes().get(self.at + ahead);
        byte.copied().unwrap_or(0)
    }

    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    pub fn next(&mut self) -> Result<Token, String> {
        let blank = ['\t', ' ', ',', '\n', '\r', '\u{feff}'];
        self.at = self.text.len() - self.rest().trim_start_matches(blank).len();
        let start = self.at;
        let rest = self.rest();
        let Some(first) = rest.bytes().next() else {
            return Ok(token(Kind::End, ""));
        };
        let kind = match first {
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'}'
            | b'|' => {
                self.at += 1;
                return Ok(token(Kind::Mark(first), ""));
            }
            b'.' if rest.starts_with("...") => {
                self.at += 3;
                return Ok(token(Kind::Mark(b'.'), ""));
            }
            b'#' => {
                let end = rest.find(|c: char| c < ' ' && c != '\t');
                self.at += end.unwrap_or(rest.len());
                Kind::Comment
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
                self.at += end.unwrap_or(rest.len());
                Kind::Name
            }
            b'-' | b'0'..=b'9' => self.number()?,
            b'"' if rest.starts_with("\"\"\"") => {
                return Ok(token(Kind::Block, &self.block()?));
            }
            b'"' => return Ok(token(Kind::Text, &self.string()?)),
            _ => {
                let first = rest.chars().next().unwrap_or_default();
                return Err(format!("Cannot parse the unexpected character {first:?}"));
            }
        };
        Ok(token(kind, &self.text[start..self.at]))
    }

    fn digits(&mut self) -> Result<(), String> {
        let start = self.at;
        while self.byte(0).is_ascii_digit() {
            self.at += 1;
        }
        if start == self.at {
            return Err("Invalid number, expected digit".into());
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Kind, String> {
        self.at += usize::from(self.byte(0) == b'-');
        if self.byte(0) == b'0' {
            self.at += 1;
            if self.byte(0).is_ascii_digit() {
                return Err("Invalid number, unexpected digit after 0".into());
            }
        } else {
            self.digits()?;
        }
        let mut kind = Kind::Int;
        if self.byte(0) == b'.' {
            self.at += 1;
            self.digits()?;
            kind = Kind::Float;
        }
        if matches!(self.byte(0), b'e' | b'E') {
            self.at += 1;
            self.at += usize::from(matches!(self.byte(0), b'-' | b'+'));
            self.digits()?;
            kind = Kind::Float;
        }
        Ok(kind)
    }

    fn string(&mut self) -> Result<String, String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let rest = self.rest();
            let c = rest.chars().next();
            match c {
                None | Some('\n' | '\r') => return Err("Unterminated string".into()),
                Some('"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some('\\') => self.escape(&mut out)?,
                Some(c) if c < ' ' && c != '\t' => {
                    return Err("Invalid character within String".into());
                }
                Some(c) => {
                    out.push(c);
                    self.at += c.len_utf8();
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), String> {
        let wrong = || Err("Invalid character escape sequence".to_owned());
        out.push(match self.byte(1) {
            c @ (b'"' | b'/' | b'\\') => char::from(c),
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let digits = self.rest().get(2..6).filter(|_| self.rest().len() > 6);
                let digits = digits.filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
                let Some(code) = digits.and_then(|d| u32::from_str_radix(d, 16).ok()) else {
                    return wrong();
                };
                self.at += 4;
                // Half of a surrogate pair becomes U+FFFD, even if the other
                // half follows.
                char::from_u32(code).unwrap_or('\u{fffd}')
            }
            _ => return wrong(),
        });
        self.at += 2;
        Ok(())
    }

    fn block(&mut self) -> Result<String, String> {
        self.at += 3;
        let mut out = String::new();
        loop {
            let rest = self.rest();
            let quotes = rest.len() - rest.trim_start_matches('"').len();
            if quotes >= 3 {
                // If there are more than three quotes, the last three close the
                // string.
                out.extend(std::iter::repeat_n('"', quotes - 3));
                self.at += quotes;
                return Ok(unindented(&out));
            }
            if rest.starts_with("\\\"\"\"") {
                out.push_str("\"\"\"");
                self.at += 4;
                continue;
            }
            match rest.chars().next() {
                None => return Err("Unterminated string".into()),
                Some('\r') => {
                    self.at += 1 + usize::from(rest.starts_with("\r\n"));
                    out.push('\n');
                }
                Some(c) if c < ' ' && !matches!(c, '\t' | '\n') => {
                    return Err("Invalid character within String".into());
                }
                Some(c) => {
                    out.push(c);
                    self.at += c.len_utf8();
                }
            }
        }
    }
}

fn token(kind: Kind, text: &str) -> Token {
    Token {
        kind,
        text: text.into(),
    }
}

/// Returns a block string without the common indent of its lines, and without
/// the blank lines around the text. As in gqlparser, the first line's indent
/// counts for the common indent but isn't removed.
fn unindented(text: &str) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    let indent = |line: &str| line.find(|c| c != ' ' && c != '\t');
    if let Some(shared) = lines.iter().filter_map(|line| indent(line)).min() {
        for line in &mut lines[1..] {
            *line = line.get(shared..).unwrap_or("");
        }
    }
    let is_text = |line: &str| indent(line).is_some();
    let start = lines.iter().position(|line| is_text(line));
    let end = lines.iter().rposition(|line| is_text(line));
    match (start, end) {
        (Some(start), Some(end)) => lines[start..=end].join("\n"),
        _ => String::new(),
    }
}
