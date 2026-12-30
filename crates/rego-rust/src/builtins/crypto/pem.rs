//! Reads PEM like Go's `encoding/pem`: malformed blocks and text outside blocks
//! are ignored.

use super::secret::{self, Secret};
use super::{Context, Failure, STANDARD};

const START: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"\n-----END ";
const DASHES: &[u8] = b"-----";

pub struct Block<'a> {
    pub kind: &'a [u8],
    pub bytes: Secret,
}

/// Returns the first line without its line end and trailing blanks, and the
/// text after it.
fn line(data: &[u8]) -> (&[u8], &[u8]) {
    let (line, rest) = match data.iter().position(|b| *b == b'\n') {
        Some(at) => {
            let line = &data[..at];
            (line.strip_suffix(b"\r").unwrap_or(line), &data[at + 1..])
        }
        None => (data, &data[data.len()..]),
    };
    let kept = line.iter().rposition(|b| !matches!(b, b' ' | b'\t'));
    (&line[..kept.map_or(0, |at| at + 1)], rest)
}

/// Returns the next block and the text after it, or `None` if there's no
/// further block.
pub fn decode<'a>(
    context: &mut Context,
    data: &'a [u8],
) -> Result<Option<(Block<'a>, &'a [u8])>, Failure> {
    let mut rest = data;
    while let Some(end) = rest.windows(END.len()).position(|w| w == END) {
        context.tick(1 + end as u64 / 16)?;
        let begin = rest[..end].windows(START.len()).rposition(|w| w == START);
        if let Some(begin) = begin.filter(|at| *at == 0 || rest[at - 1] == b'\n')
            && let Some(found) = block(&rest[begin..], end - begin)
        {
            return Ok(Some(found));
        }
        rest = &rest[end + END.len()..];
    }
    Ok(None)
}

/// Parses a block that starts with `-----BEGIN ` and has its `\n-----END ` at
/// `end`.
fn block(data: &[u8], end: usize) -> Option<(Block<'_>, &[u8])> {
    let (first, mut rest) = line(&data[START.len()..]);
    let kind = first.strip_suffix(DASHES)?;
    let mut headers = false;
    while data.len() - rest.len() <= end {
        let (text, next) = line(rest);
        if !text.contains(&b':') {
            break;
        }
        headers = true;
        rest = next;
    }
    let from = data.len() - rest.len();
    // If a block has no lines, the line end after its first line is also the
    // start of the end marker. After a header, the end marker needs a line end
    // of its own.
    if from > end && headers {
        return None;
    }
    let body = data.get(from..end).unwrap_or_default();
    let trailer = data[end + END.len()..].strip_prefix(kind)?;
    let (left, after) = line(trailer.strip_prefix(DASHES)?);
    if !left.is_empty() {
        return None;
    }
    let bytes = secret::decode(&STANDARD, &secret::joined(body, b" \t\r\n"))?;
    Some((Block { kind, bytes }, after))
}
