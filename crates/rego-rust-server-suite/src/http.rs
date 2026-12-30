//! An HTTP/1.1 client that sends exactly what a case says, and returns what the
//! server sent. It reads the answer's framing as RFC 9112 describes.

use crate::case::{Answer, Body, HEADERS, Request};
use crate::gzip;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// The maximum size of an answer's body in bytes. A body that ends only with
/// the connection can be up to twice as large.
const LARGEST: usize = 64 << 20;

/// How long to wait for the server to close a connection, or to send bytes that
/// no request asked for.
const QUIET: Duration = Duration::from_millis(300);

pub struct Connection {
    stream: TcpStream,
    /// Bytes that were read and don't belong to an answer yet.
    waiting: Vec<u8>,
    host: String,
    patience: Duration,
}

/// An answer as it was received, with its body decompressed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Received {
    pub status: u16,
    /// The headers in [`HEADERS`] that the answer has. Several headers of one
    /// name are joined with a comma.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// Whether the connection can't be used again.
    pub ends: bool,
}

/// Returns the `host:port` part of `http://host:port`.
///
/// # Errors
/// If the address has another form.
pub fn host(url: &str) -> Result<String, String> {
    let host = url.strip_prefix("http://").map(|h| h.trim_end_matches('/'));
    match host.and_then(|h| h.rsplit_once(':')) {
        Some((name, port)) if !name.is_empty() && port.parse::<u16>().is_ok() => {
            Ok(format!("{name}:{port}"))
        }
        _ => Err(format!(
            "{url} isn't an address such as http://127.0.0.1:8181"
        )),
    }
}

/// Returns the bytes of a request.
///
/// # Errors
/// If the body has invalid hexadecimal digits.
pub fn bytes(request: &Request, host: &str) -> Result<Vec<u8>, String> {
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        request.method, request.target
    );
    for header in &request.headers {
        head += header;
        head += "\r\n";
    }
    let body = request.body.as_ref().map(body).transpose()?;
    let mut out = head.into_bytes();
    let writes = ["POST", "PUT", "PATCH"].contains(&request.method.as_str());
    match body {
        Some(body) if request.chunked => {
            out.extend(b"Transfer-Encoding: chunked\r\n\r\n");
            for chunk in body.chunks(1000) {
                out.extend(format!("{:x}\r\n", chunk.len()).bytes());
                out.extend(chunk);
                out.extend(b"\r\n");
            }
            out.extend(b"0\r\n\r\n");
        }
        Some(body) => {
            out.extend(format!("Content-Length: {}\r\n\r\n", body.len()).bytes());
            out.extend(body);
        }
        None if writes => out.extend(b"Content-Length: 0\r\n\r\n"),
        None => out.extend(b"\r\n"),
    }
    Ok(out)
}

fn body(body: &Body) -> Result<Vec<u8>, String> {
    Ok(match body {
        Body::Json(value) => value.to_string().into_bytes(),
        Body::Text(text) => text.clone().into_bytes(),
        Body::Hex(digits) => from_hex(digits)?,
        Body::Gzip(text) => gzip::wrap(text.as_bytes()),
        Body::Filled {
            before,
            unit,
            times,
            after,
            gzip,
        } => {
            let text = format!("{before}{}{after}", unit.repeat(*times));
            if *gzip {
                gzip::wrap(text.as_bytes())
            } else {
                text.into_bytes()
            }
        }
    })
}

fn from_hex(digits: &str) -> Result<Vec<u8>, String> {
    let wrong = || format!("{digits} isn't hexadecimal");
    if !digits.is_ascii() || !digits.len().is_multiple_of(2) {
        return Err(wrong());
    }
    let pairs = (0..digits.len()).step_by(2).map(|i| &digits[i..i + 2]);
    pairs
        .map(|pair| u8::from_str_radix(pair, 16).map_err(|_| wrong()))
        .collect()
}

impl Connection {
    /// Connects to a server.
    ///
    /// # Errors
    /// If the connection fails.
    pub fn open(host: &str, patience: Duration) -> Result<Connection, String> {
        let stream = TcpStream::connect(host).map_err(|e| format!("can't connect: {e}"))?;
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(patience))
            .map_err(|e| e.to_string())?;
        Ok(Connection {
            stream,
            waiting: Vec::new(),
            host: host.into(),
            patience,
        })
    }

    /// Sends a request and reads its answer.
    ///
    /// # Errors
    /// If no complete answer arrives in time.
    pub fn ask(&mut self, request: &Request) -> Result<Received, String> {
        self.send(&bytes(request, &self.host)?);
        self.answer(&request.method)
    }

    /// Sends bytes and ignores a failure. A server may answer and close the
    /// connection before it has read everything. If there is no answer either,
    /// `answer` returns the error.
    pub fn send(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes);
    }

    /// Reads the next answer. The method and the status decide whether the
    /// answer has a body.
    ///
    /// # Errors
    /// If no complete answer arrives in time, if the answer isn't valid
    /// HTTP/1.0 or HTTP/1.1, if it is too large, or if the client doesn't
    /// support its encoding.
    pub fn answer(&mut self, method: &str) -> Result<Received, String> {
        let until = Instant::now() + self.patience;
        let head = loop {
            let head = self.line_end(b"\r\n\r\n", until)?;
            // `100 Continue` comes before the real answer, so it is skipped.
            if !head.starts_with("HTTP/1.1 100 ") {
                break head;
            }
        };
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or_default();
        let (version, status) = match first.split(' ').collect::<Vec<_>>()[..] {
            [version @ ("HTTP/1.0" | "HTTP/1.1"), status, ..] if status.len() == 3 => (
                version,
                status
                    .parse()
                    .map_err(|_| format!("the status line is {first:?}"))?,
            ),
            _ => return Err(format!("the status line is {first:?}")),
        };
        let mut all: BTreeMap<String, String> = BTreeMap::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or(format!("a header is {line:?}"))?;
            let value = value.trim();
            all.entry(name.to_ascii_lowercase())
                .and_modify(|all| *all = format!("{all}, {value}"))
                .or_insert_with(|| value.into());
        }
        let mut ends = version == "HTTP/1.0"
            || all
                .get("connection")
                .is_some_and(|c| c.eq_ignore_ascii_case("close"));
        let body = if method == "HEAD" || status < 200 || status == 204 || status == 304 {
            Vec::new()
        } else if let Some(coding) = all.get("transfer-encoding") {
            if !coding.eq_ignore_ascii_case("chunked") || all.contains_key("content-length") {
                return Err(format!(
                    "the transfer coding {coding:?}, or a length beside it"
                ));
            }
            self.chunks(until)?
        } else if let Some(length) = all.get("content-length") {
            let length = length
                .parse()
                .map_err(|_| format!("the length is {length:?}"))?;
            self.take(length, until)?
        } else {
            ends = true;
            while self.more(until)? {}
            std::mem::take(&mut self.waiting)
        };
        let body = match all.get("content-encoding").map(String::as_str) {
            Some("gzip") if !body.is_empty() => gzip::unwrap(&body)?,
            _ => body,
        };
        all.retain(|name, _| HEADERS.contains(&name.as_str()));
        Ok(Received {
            status,
            headers: all,
            body,
            ends,
        })
    }

    /// Returns whether the server closes the connection within `QUIET`, or
    /// `None` if the server sent bytes that no request asked for.
    pub fn closes(&mut self) -> Option<bool> {
        let until = Instant::now() + QUIET;
        if !self.waiting.is_empty() {
            return None;
        }
        match self.more(until) {
            Ok(true) => None,
            Ok(false) => Some(true),
            Err(_) => Some(false),
        }
    }

    /// Returns whether bytes were read that belong to no answer.
    #[must_use]
    pub fn has_more(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn chunks(&mut self, until: Instant) -> Result<Vec<u8>, String> {
        let mut body = Vec::new();
        loop {
            let line = self.line_end(b"\r\n", until)?;
            let digits = line.split(';').next().unwrap_or_default().trim();
            let length = usize::from_str_radix(digits, 16)
                .map_err(|_| format!("the length of a chunk is {line:?}"))?;
            if length == 0 {
                while !self.line_end(b"\r\n", until)?.is_empty() {}
                return Ok(body);
            }
            if body.len() + length.min(LARGEST) > LARGEST {
                return Err("an answer of more than 64 MiB".into());
            }
            body.extend(self.take(length, until)?);
            if self.take(2, until)? != b"\r\n" {
                return Err("a chunk that is longer than it says".into());
            }
        }
    }

    /// Returns the text before `mark`, and removes both from the bytes that
    /// were read.
    fn line_end(&mut self, mark: &[u8], until: Instant) -> Result<String, String> {
        loop {
            if let Some(end) = self.waiting.windows(mark.len()).position(|w| w == mark) {
                let mut line: Vec<u8> = self.waiting.drain(..end + mark.len()).collect();
                line.truncate(end);
                return String::from_utf8(line).map_err(|_| "a header isn't text".into());
            }
            if self.waiting.len() > 1 << 20 {
                return Err("a header of more than 1 MiB".into());
            }
            if !self.more(until)? {
                return Err(match self.waiting.len() {
                    0 => "the connection was closed without an answer".into(),
                    _ => "the connection was closed within an answer".into(),
                });
            }
        }
    }

    fn take(&mut self, length: usize, until: Instant) -> Result<Vec<u8>, String> {
        if length > LARGEST {
            return Err("an answer of more than 64 MiB".into());
        }
        while self.waiting.len() < length {
            if !self.more(until)? {
                return Err("the connection was closed within a body".into());
            }
        }
        Ok(self.waiting.drain(..length).collect())
    }

    /// Reads the bytes that are available. Returns `false` at the end of the
    /// connection.
    fn more(&mut self, until: Instant) -> Result<bool, String> {
        let left = until.saturating_duration_since(Instant::now());
        let late = || "no whole answer in time".to_string();
        if left.is_zero() {
            return Err(late());
        }
        self.stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        let mut some = [0; 0x4000];
        match self.stream.read(&mut some) {
            Ok(0) => Ok(false),
            Ok(length) => {
                self.waiting.extend(&some[..length]);
                if self.waiting.len() > 2 * LARGEST {
                    return Err("an answer of more than 64 MiB".into());
                }
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::ConnectionReset => Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(true),
            Err(_) => Err(late()),
        }
    }
}

impl Received {
    /// Returns the answer in the format of a case, with every value recorded.
    #[must_use]
    pub fn answer(&self, exact_bytes: bool) -> Answer {
        let mut answer = Answer {
            status: self.status,
            headers: self.headers.clone(),
            ..Answer::default()
        };
        let is_json = self
            .headers
            .get("content-type")
            .is_some_and(|t| t.contains("json"));
        let json = serde_json::from_slice(&self.body);
        if self.body.is_empty() {
            return answer;
        }
        match (json, String::from_utf8(self.body.clone())) {
            (Ok(json), _) if is_json && !exact_bytes => answer.json = Some(json),
            (_, Ok(text)) => answer.text = Some(text),
            (_, Err(error)) => {
                let digits = error.as_bytes().iter().map(|b| format!("{b:02x}"));
                answer.hex = Some(digits.collect());
            }
        }
        answer
    }
}
