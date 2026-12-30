//! The check for each `format`. An unknown format accepts every text.

use super::mail;
use crate::builtins::gourl::Url;
use crate::builtins::time::layout;
use crate::builtins::{Context, Failure, regexes};
use std::net::IpAddr;

pub fn fits(context: &mut Context, format: &str, text: &str) -> Result<bool, Failure> {
    context.tick(1 + text.len() as u64 / 16)?;
    let time = |layouts: &[&str]| layouts.iter().any(|l| layout::parse(l, text).is_ok());
    let ip = |mark: char| text.contains(mark) && text.parse::<IpAddr>().is_ok();
    Ok(match format {
        "date" => time(&["2006-01-02"]),
        "time" => time(&["15:04:05Z07:00", "15:04:05"]),
        "date-time" => time(&[
            "15:04:05",
            "15:04:05Z07:00",
            "2006-01-02",
            "2006-01-02T15:04:05Z07:00",
            "2006-01-02T15:04:05.999999999Z07:00",
        ]),
        "hostname" => hostname(text),
        "email" | "idn-email" => mail::is_address(text),
        "ipv4" => ip('.'),
        "ipv6" => ip(':'),
        "uri" | "iri" => {
            !text.contains('\\') && Url::parse(text).is_ok_and(|u| !u.scheme.is_empty())
        }
        "uri-reference" | "iri-reference" => !text.contains('\\') && Url::parse(text).is_ok(),
        "uri-template" => {
            !text.contains('\\') && Url::parse(text).is_ok_and(|u| braces_close(&u.path))
        }
        "uuid" => {
            let parts: Vec<&str> = text.split('-').collect();
            parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
                && parts
                    .iter()
                    .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        "regex" => regexes::reads(context, text)?,
        "json-pointer" => pointer(text),
        "relative-json-pointer" => {
            let digits = text.bytes().take_while(u8::is_ascii_digit).count();
            let whole = digits == 1 || (digits > 1 && !text.starts_with('0'));
            whole && (&text[digits..] == "#" || pointer(&text[digits..]))
        }
        _ => true,
    })
}

fn hostname(text: &str) -> bool {
    text.len() < 256
        && text.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Returns whether each `{` has a `}` after it.
fn braces_close(path: &[u8]) -> bool {
    let mut open = false;
    for byte in path {
        match byte {
            b'{' => open = true,
            b'}' => open = false,
            _ => {}
        }
    }
    !open
}

/// Returns whether the text is a JSON pointer such as `/a/b`. In a name, `~` is
/// written `~0`, and `/` is written `~1`.
fn pointer(text: &str) -> bool {
    (text.is_empty() || text.starts_with('/'))
        && text
            .split('~')
            .skip(1)
            .all(|after| after.starts_with(['0', '1']))
}
