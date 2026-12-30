//! URLs and their queries, parsed and written as in Go's `net/url`. `gourl`
//! parses whole URLs.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/encoding>

use super::gourl::Url;
use super::raw::bytes;
use super::{Context, Failure, Out, failed, object, text};
use crate::runes;
use crate::value::Value;

/// Returns whether a byte isn't escaped in a query.
fn plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

pub(super) fn encoded(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_length(bytes));
    encode_to(bytes, &mut out);
    out
}

fn encoded_length(bytes: &[u8]) -> usize {
    let short = |byte: &&u8| plain(**byte) || **byte == b' ';
    let short = bytes.iter().filter(short).count();
    short.saturating_add((bytes.len() - short).saturating_mul(3))
}

fn encode_to(bytes: &[u8], out: &mut String) {
    let digit = |four: u8| char::from(b"0123456789ABCDEF"[usize::from(four)]);
    for byte in bytes {
        match *byte {
            b' ' => out.push('+'),
            byte if plain(byte) => out.push(byte.into()),
            byte => out.extend(['%', digit(byte >> 4), digit(byte & 15)]),
        }
    }
}

/// Decodes each `%xx` in a part of a query, and each `+` as a space.
fn decoded(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let digits = bytes.get(at + 1..at + 3);
                let digits = digits.filter(|d| d.iter().all(u8::is_ascii_hexdigit));
                let digits = digits.and_then(|d| std::str::from_utf8(d).ok());
                let byte = digits.and_then(|d| u8::from_str_radix(d, 16).ok());
                out.push(byte.ok_or_else(|| {
                    let bad: String = runes::runes(&bytes[at..]).map(|(c, _)| c).take(3).collect();
                    format!("invalid URL escape {bad:?}")
                })?);
                at += 3;
            }
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    Ok(out)
}

pub fn encode(context: &mut Context, args: &[Value]) -> Out {
    let bytes = bytes(args, 0)?;
    context.tick(bytes.len() as u64 / 16)?;
    context.room(encoded_length(bytes))?;
    Ok(encoded(bytes).into())
}

pub fn decode(context: &mut Context, args: &[Value]) -> Out {
    let bytes = bytes(args, 0)?;
    context.tick(bytes.len() as u64 / 16)?;
    let bytes = decoded(bytes).map_err(Failure::Failed)?;
    Ok(Value::from_bytes(bytes))
}

pub fn encode_object(context: &mut Context, args: &[Value]) -> Out {
    let bad = || {
        Failure::Type("operand 1 must be an object of strings, or arrays or sets of them".into())
    };
    let all = object(args, 0)?;
    context.within(args)?;
    // A key is written once for each of its items, so the length is computed
    // before anything is written.
    let mut length = 0_usize;
    for (key, value) in all {
        let key = encoded_length(key.as_bytes().ok_or_else(bad)?);
        let one = std::slice::from_ref(value);
        for item in value.items().unwrap_or(one) {
            let item = encoded_length(item.as_bytes().ok_or_else(bad)?);
            length = length.saturating_add(key.saturating_add(item).saturating_add(2));
        }
    }
    context.room(length)?;
    context.tick(length as u64 / 16)?;
    let mut out = String::with_capacity(length);
    for (key, value) in all {
        let key = encoded(key.as_bytes().ok_or_else(bad)?);
        let one = std::slice::from_ref(value);
        for item in value.items().unwrap_or(one) {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&key);
            out.push('=');
            encode_to(item.as_bytes().ok_or_else(bad)?, &mut out);
        }
    }
    Ok(out.into())
}

/// The size of a query's pair in bytes, with a list of its own and without its
/// two texts.
const PAIR: usize = 256;

pub fn decode_object(context: &mut Context, args: &[Value]) -> Out {
    let all = bytes(args, 0)?;
    context.tick(all.len() as u64 / 16)?;
    let mut out: Vec<(Value, Value)> = Vec::new();
    let pairs = all.split(|b| *b == b'&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        if pair.contains(&b';') {
            return failed("invalid semicolon separator in query");
        }
        let (key, value) = match pair.iter().position(|b| *b == b'=') {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &b""[..]),
        };
        let read = |part: &[u8]| {
            let bytes = decoded(part).map_err(Failure::Failed)?;
            Ok::<_, Failure>(Value::from_bytes(bytes))
        };
        context.tick(1)?;
        if out.len() == out.capacity() {
            context.room(out.len().saturating_mul(PAIR))?;
        }
        out.push((read(key)?, read(value)?));
    }
    context.tick(Value::sorting(out.iter().map(|(key, _)| key)))?;
    // The values of a key keep their order.
    out.sort_by(|a, b| a.0.cmp(&b.0));
    let groups = out.chunk_by(|a, b| a.0 == b.0);
    let entries = groups.map(|group| {
        let values = group.iter().map(|(_, value)| value.clone());
        (group[0].0.clone(), Value::array(values.collect()))
    });
    Ok(Value::object(entries.collect()))
}

pub fn parse(context: &mut Context, args: &[Value]) -> Out {
    let text = text(args, 0)?;
    context.tick(text.len() as u64 / 4)?;
    let url = Url::parse(text).map_err(Failure::Failed)?;
    let (host, port) = url.host_and_port_bytes();
    let raw_path = match url.raw_path.as_str() {
        "" => Value::from_bytes(url.path.clone()),
        raw => raw.into(),
    };
    let parts = [
        ("scheme", url.scheme.as_str().into()),
        ("hostname", Value::from_bytes(host.to_vec())),
        ("port", Value::from_bytes(port.to_vec())),
        ("path", Value::from_bytes(url.path)),
        ("raw_path", raw_path),
        ("raw_query", url.query.into()),
        ("fragment", Value::from_bytes(url.fragment)),
    ];
    let there = parts.into_iter().filter(|(_, v)| v.as_str() != Some(""));
    Ok(Value::object(there.map(|(k, v)| (k.into(), v)).collect()))
}

pub fn is_valid(context: &mut Context, args: &[Value]) -> Out {
    let Some(text) = args[0].as_str() else {
        return Ok(false.into());
    };
    context.tick(text.len() as u64 / 4)?;
    Ok((!text.is_empty() && Url::parse(text).is_ok()).into())
}
