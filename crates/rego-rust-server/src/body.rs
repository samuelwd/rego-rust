//! Request bodies: gzip, and the JSON or YAML in them.

use std::io::{ErrorKind, Read as _};

use flate2::read::MultiGzDecoder;
use hyper::HeaderMap;
use hyper::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderName};
use rego_rust::{Value, json, parse_yaml};

use crate::answer::end_of_text;
use crate::buffers::Held;
use crate::target::text_of;

/// How a body is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Written {
    pub gzip: bool,
    pub yaml: bool,
}

impl Written {
    /// OPA looks for these words in the headers, whatever is around them.
    pub fn of(headers: &HeaderMap) -> Self {
        let has = |name: HeaderName, word: &[u8]| {
            let value = headers
                .get(name)
                .map(|value| value.as_bytes())
                .unwrap_or_default();
            value.windows(word.len()).any(|part| part == word)
        };
        Written {
            gzip: has(CONTENT_ENCODING, b"gzip"),
            yaml: has(CONTENT_TYPE, b"yaml"),
        }
    }
}

/// Whether the charset of a content type, if it names one, is the one that
/// bodies are read in.
pub(crate) fn has_known_charset(headers: &HeaderMap) -> bool {
    let types = headers.get_all(CONTENT_TYPE).iter();
    types.into_iter().all(|value| {
        let Ok(text) = value.to_str() else {
            return false;
        };
        text.split(';')
            .skip(1)
            .all(|parameter| match parameter.split_once('=') {
                Some((name, value)) if name.trim().eq_ignore_ascii_case("charset") => {
                    let value = value.trim().trim_matches('"');
                    value.eq_ignore_ascii_case("utf-8") || value.eq_ignore_ascii_case("us-ascii")
                }
                _ => true,
            })
    })
}

/// What came of a gzip body.
pub(crate) enum Unpacked {
    Whole(Vec<u8>),
    Invalid(String),
    /// The buffers are in use.
    NoMemory,
}

/// Unpacks a gzip body into at most so many bytes, whose memory is `held`.
pub(crate) fn unpacked(body: &[u8], most: usize, held: &mut Held) -> Unpacked {
    let mut out = Vec::new();
    let mut from = MultiGzDecoder::new(body);
    let mut piece = [0; 4 << 10];
    loop {
        let piece = match from.read(&mut piece) {
            Ok(0) => return Unpacked::Whole(out),
            Ok(length) => &piece[..length],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return Unpacked::Invalid(format!("could not decompress the body: {error}"));
            }
        };
        if piece.len() > most - out.len() {
            return Unpacked::Invalid(format!(
                "request body too large: decompressed size exceeds limit of {most} bytes"
            ));
        }
        if held.make_room(&mut out, piece.len(), most).is_err() {
            return Unpacked::NoMemory;
        }
        out.extend_from_slice(piece);
    }
}

/// About what a value takes in memory while it's read, for each of the bytes that begin
/// one in JSON.
const BYTES_OF_VALUE: usize = 24;
const BYTES_OF_TEXT: usize = 32;
const BYTES_OF_CONTAINER: usize = 120;
/// The same for the bytes of YAML that begin or end one.
const BYTES_OF_LINE: usize = 24;
const BYTES_OF_MEMBER: usize = 80;

/// A JSON text, and how far its first value goes.
struct First<'t> {
    text: &'t str,
    /// About how many bytes the value takes in memory, at the most.
    weight: usize,
}

/// Finds where the first value ends. Whether it's valid is for the parser.
fn first(text: &str) -> First<'_> {
    let bytes = text.as_bytes();
    let (mut depth, mut weight, mut at) = (0_usize, BYTES_OF_VALUE, 0);
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    at += start;
    while let Some(byte) = bytes.get(at) {
        at += 1;
        match byte {
            b'"' => {
                at += end_of_text(&text[at..]);
                weight += BYTES_OF_TEXT;
            }
            b'{' | b'[' => {
                depth += 1;
                weight += BYTES_OF_CONTAINER;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => weight += BYTES_OF_VALUE,
            _ if depth > 0 => {}
            // A number or a word goes on to what can't be in it.
            _ => {
                let ends = |byte: &u8| byte.is_ascii_whitespace() || b",:[]{}\"".contains(byte);
                at += bytes[at..]
                    .iter()
                    .position(ends)
                    .unwrap_or(bytes.len() - at);
            }
        }
        if depth == 0 {
            break;
        }
    }
    First {
        text: &text[start..at],
        weight: weight + at - start,
    }
}

/// About how much memory the values of a text take while they're read.
pub(crate) fn weight(text: &str, is_yaml: bool) -> usize {
    if !is_yaml {
        return first(text).weight;
    }
    // Each value has a character of its own, and an alias stands for a value that the
    // parser counts.
    let of = |byte| match byte {
        b'-' | b'[' | b'{' => BYTES_OF_CONTAINER,
        b':' | b',' | b'*' => BYTES_OF_MEMBER,
        b'\n' => BYTES_OF_LINE,
        _ => 1,
    };
    text.bytes().map(of).fold(0, usize::saturating_add)
}

/// Reads the first JSON value of a body, as OPA does, and ignores what follows.
/// Gives `None` for a body with nothing but space.
pub(crate) fn json_of(body: Vec<u8>, most: usize) -> Result<Option<Value>, String> {
    let text = text_of(body);
    let first = first(&text);
    if first.text.is_empty() {
        return Ok(None);
    }
    if first.weight > most {
        return Err("the values in the request are over the size limit".into());
    }
    json::parse(first.text)
        .map(Some)
        .map_err(|error| error.message)
}

/// Reads a JSON text that must be one value and nothing else.
pub(crate) fn whole_json(text: &str, most: usize) -> Result<Value, String> {
    if first(text).weight > most {
        return Err("the values in the request are over the size limit".into());
    }
    json::parse(text).map_err(|error| error.message)
}

/// Reads the first document of a YAML body.
pub(crate) fn yaml_of(body: Vec<u8>, most: usize) -> Result<Option<Value>, String> {
    let text = text_of(body);
    if weight(&text, true) > most {
        return Err("the values in the request are over the size limit".into());
    }
    parse_yaml(&text).map(Some).map_err(|error| error.message)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use hyper::header::HeaderValue;

    use super::*;
    use crate::buffers::{Buffers, Payer};

    const MOST: usize = 1 << 20;

    fn read(text: &str) -> Result<Option<String>, ()> {
        json_of(text.into(), MOST)
            .map(|value| value.map(|value| json::to_json(&value)))
            .map_err(|_| ())
    }

    #[test]
    fn the_first_value_counts() {
        for (text, want) in [
            ("", None),
            (" \n\t", None),
            ("1 2", Some("1")),
            ("{\"a\":[1,\"}\\\"]\"]} x", Some("{\"a\":[1,\"}\\\"]\"]}")),
            ("{}{", Some("{}")),
            ("\"a\"b", Some("\"a\"")),
            ("null,", Some("null")),
            ("  [ ] ]", Some("[]")),
            ("true{", Some("true")),
        ] {
            assert_eq!(read(text), Ok(want.map(str::to_owned)), "{text}");
        }
        for bad in [
            "{",
            "[1",
            "]",
            "}",
            ":",
            ",",
            "{\"a\"",
            "\"a",
            "x",
            "[}",
            "{]",
            "01",
            "1x",
            "'a'",
            "é",
            "\u{feff}{}",
        ] {
            assert_eq!(read(bad), Err(()), "{bad}");
        }
        assert!(whole_json("1 2", MOST).is_err() && whole_json("", MOST).is_err());
        assert!(whole_json(" 1 ", MOST).is_ok());
    }

    #[test]
    fn many_small_values_are_refused() {
        let many = format!("[{}0]", "[],".repeat(10_000));
        assert!(json_of(many.clone().into(), MOST).is_err());
        assert!(whole_json(&many, MOST).is_err());
        assert!(yaml_of(many.clone().into(), MOST).is_err());
        assert!(json_of(many.into(), 100 * MOST).is_ok());
        assert!(json_of(format!("\"{}\"", "a".repeat(MOST / 2)).into(), MOST).is_ok());
    }

    fn packed(text: &[u8]) -> Vec<u8> {
        let mut to = GzEncoder::new(Vec::new(), Compression::fast());
        to.write_all(text).unwrap();
        to.finish().unwrap()
    }

    fn unpack(body: &[u8], most: usize) -> Result<Vec<u8>, ()> {
        let mut held = Buffers::new(1 << 20, 2).open(&Payer::Admin);
        match unpacked(body, most, &mut held) {
            Unpacked::Whole(whole) => Ok(whole),
            Unpacked::Invalid(_) => Err(()),
            Unpacked::NoMemory => panic!("there's enough"),
        }
    }

    #[test]
    fn gzip_has_a_limit_and_is_checked() {
        let small = packed(b"hello");
        assert_eq!(unpack(&small, 5).unwrap(), b"hello");
        assert!(unpack(&small, 4).is_err());
        assert_eq!(
            unpack(&[small.clone(), small.clone()].concat(), 10).unwrap(),
            b"hellohello"
        );
        for wrong in [
            &small[..small.len() - 1],
            b"hello",
            b"",
            &[&small[..], b"x"].concat(),
        ] {
            assert!(unpack(wrong, 10).is_err());
        }
        let bomb = packed(&vec![0; 50 << 20]);
        assert!(bomb.len() < 1_000_000 && unpack(&bomb, 1000).is_err());
        let mut held = Buffers::new(1 << 20, 2).open(&Payer::Admin);
        let result = unpacked(&bomb, 50 << 20, &mut held);
        assert!(matches!(result, Unpacked::NoMemory));
    }

    #[test]
    fn a_charset_must_be_the_one_that_is_read() {
        let known = |text: &'static str| {
            has_known_charset(&HeaderMap::from_iter([(
                CONTENT_TYPE,
                HeaderValue::from_static(text),
            )]))
        };
        assert!(has_known_charset(&HeaderMap::new()));
        for good in [
            "application/json",
            "application/json; charset=utf-8",
            "a/b;x=1; Charset=\"UTF-8\"",
            "",
        ] {
            assert!(known(good), "{good}");
        }
        for bad in [
            "application/json; charset=utf-16",
            "a/b; charset=\"latin1\"",
        ] {
            assert!(!known(bad), "{bad}");
        }
    }
}
