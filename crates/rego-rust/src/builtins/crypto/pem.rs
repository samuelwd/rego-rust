//! PEM as Go's `encoding/pem` reads it: a block that is malformed is passed
//! over, and so is any text outside a block.

use super::secret::{self, Secret};
use super::{Context, Failure, STANDARD};

const START: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"\n-----END ";
const DASHES: &[u8] = b"-----";

pub struct Block<'a> {
    pub kind: &'a [u8],
    pub bytes: Secret,
}

/// The first line without its end or the blanks before it, and the rest.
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

/// The next block, and what follows it. `None` when there is none.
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

/// A block from its `-----BEGIN `; its `\n-----END ` is at `end`.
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
    // A block with no lines ends where its first line does.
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
