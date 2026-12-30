//! Builds responses, with errors in the form of OPA's API.

use crate::texts::{Texts, cut};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use hyper::{Response, StatusCode};
use rego_rust::{EvalCode, EvalError, LoadCode, LoadError, Location, Value, json};

pub(crate) type Answer = Response<Full<Bytes>>;

const JSON: &str = "application/json";

pub(crate) fn answer(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    answer
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    // A decision is only valid for the moment it was made, so responses must not be
    // cached.
    answer
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    answer
}

pub(crate) fn json_answer(status: StatusCode, body: impl Into<Bytes>) -> Answer {
    answer(status, JSON, body)
}

/// Returns an answer that has only a status.
pub(crate) fn empty(status: StatusCode) -> Answer {
    let mut answer = Response::new(Full::default());
    *answer.status_mut() = status;
    answer
}

/// Makes the server close the connection after the answer.
pub(crate) fn closing(mut answer: Answer) -> Answer {
    answer
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    answer
}

/// The maximum number of characters that are kept of a message. [`LONGEST_NAME`] is the
/// maximum for a line or a name in an error. A text that was cut ends with `...` in
/// addition. With these limits, an error isn't longer than
/// [`SMALL`](crate::buffers::SMALL), so no memory is counted for it.
const LONGEST_MESSAGE: usize = 400;
const LONGEST_NAME: usize = 200;

/// Why a request has no result, in the form of OPA's errors.
#[derive(Debug)]
pub(crate) struct Refused {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// The items of `errors`, each as JSON.
    errors: Vec<String>,
}

pub(crate) const INVALID: &str = "invalid_parameter";
pub(crate) const INTERNAL: &str = "internal_error";
pub(crate) const UNAUTHORIZED: &str = "unauthorized";
const EVALUATING: &str = "error(s) occurred while evaluating query";

/// The package with the policies about the server itself, such as who may use it.
pub(crate) const OWN_PACKAGE: &str = "system";
/// The server can't take the request now. OPA has no such code.
pub(crate) const BUSY: &str = "too_many_requests";
/// This server doesn't have the requested feature. OPA has no such code.
pub(crate) const UNSUPPORTED: &str = "unsupported";

impl Refused {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Refused {
            status,
            code,
            message: message.into(),
            errors: Vec::new(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Refused::new(StatusCode::BAD_REQUEST, INVALID, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Refused::new(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, message)
    }

    pub fn undefined(message: impl Into<String>) -> Self {
        Refused::new(StatusCode::NOT_FOUND, "undefined_document", message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Refused::new(StatusCode::UNAUTHORIZED, UNAUTHORIZED, message)
    }

    pub fn busy(message: impl Into<String>) -> Self {
        Refused::new(StatusCode::SERVICE_UNAVAILABLE, BUSY, message)
    }

    /// The error before every bundle has been downloaded for the first time.
    pub fn incomplete() -> Self {
        Refused::busy("Not every bundle has been downloaded yet")
    }

    /// The error for an evaluation that failed, which is different from an undefined
    /// result. `query` is the text of the query.
    pub fn of_evaluation(error: &EvalError, texts: &Texts, query: &str) -> Self {
        let mut refused = match error.code {
            EvalCode::Busy => Refused::busy("Too many long calls are running"),
            _ => Refused::internal(EVALUATING),
        };
        let place = error.location.as_ref().map(|at| texts.place(at, query));
        refused.errors.push(item(
            error.code.as_str(),
            &error.message,
            place.as_ref(),
            None,
        ));
        refused
    }

    /// The error for an evaluation that wasn't started. It is the same as for an
    /// evaluation that was cancelled.
    pub fn cancelled() -> Self {
        let mut refused = Refused::internal(EVALUATING);
        let code = EvalCode::Cancelled.as_str();
        refused
            .errors
            .push(item(code, "caller cancelled query execution", None, None));
        refused
    }

    /// The error for a client's query that doesn't compile.
    pub fn of_query(error: &LoadError, text: &str) -> Self {
        let invalid = |doing| Refused::invalid(format!("error(s) occurred while {doing} query"));
        let (mut refused, details) = match error.code {
            LoadCode::Parse => (invalid("parsing"), place_in(text, &error.location)),
            // The error is the same as when the time ends during the evaluation.
            LoadCode::Cancelled => (Refused::internal(EVALUATING), None),
            _ => (invalid("compiling"), None),
        };
        refused.errors.push(item(
            error.code.as_str(),
            &error.message,
            Some(&Texts::default().place(&error.location, text)),
            details,
        ));
        refused
    }

    /// The error for a client's policy that doesn't compile, by itself or together with
    /// the others. `text` is the text of the policy `id`.
    pub fn of_policy(error: &LoadError, place: &Location, id: &str, text: Option<&str>) -> Self {
        let mut refused = Refused::of_modules();
        let text = text.filter(|_| error.code == LoadCode::Parse && *error.location.file == *id);
        let details = text.and_then(|text| place_in(text, &error.location));
        refused.errors.push(item(
            error.code.as_str(),
            &error.message,
            Some(place),
            details,
        ));
        refused
    }

    /// The error for a request that would change `data.system`, which decides about the
    /// server itself.
    pub fn own() -> Self {
        Refused::new(
            StatusCode::FORBIDDEN,
            UNAUTHORIZED,
            "Requests can't change data.system. Change the policies and data files instead",
        )
    }

    /// The error for a client's policy that has a rule at a place where there is data.
    pub fn of_conflict(message: &str) -> Self {
        let mut refused = Refused::of_modules();
        let error = item("rego_compile_error", message, None, None);
        refused.errors.push(error);
        refused
    }

    fn of_modules() -> Self {
        Refused::invalid("error(s) occurred while compiling module(s)")
    }

    /// Returns the error for the decision log. As in OPA, it is the first item of
    /// `errors` if there is one.
    pub fn cause(&self) -> Value {
        let cause = self
            .errors
            .first()
            .and_then(|cause| json::parse(cause).ok());
        cause.unwrap_or_else(|| {
            Value::object(vec![
                ("code".into(), self.code.into()),
                ("message".into(), self.message.as_str().into()),
            ])
        })
    }

    pub fn answer(&self) -> Answer {
        let mut text = format!(
            "{{\"code\":{},\"message\":{}",
            quoted(self.code),
            quoted(&cut(&self.message, LONGEST_MESSAGE))
        );
        if !self.errors.is_empty() {
            text += &format!(",\"errors\":[{}]", self.errors.join(","));
        }
        text.push('}');
        let text = indented(&text, usize::MAX).unwrap_or_default();
        let mut answer = json_answer(self.status, text);
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            answer
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        }
        answer
    }
}

fn item(code: &str, message: &str, location: Option<&Location>, details: Option<String>) -> String {
    let mut text = format!(
        "{{\"code\":{},\"message\":{}",
        quoted(code),
        quoted(&cut(message, LONGEST_MESSAGE))
    );
    if let Some(at) = location {
        text += &format!(
            ",\"location\":{{\"file\":{},\"row\":{},\"col\":{}}}",
            quoted(&cut(&at.file, LONGEST_NAME)),
            at.row,
            at.col
        );
    }
    if let Some(details) = details {
        text += &format!(",\"details\":{details}");
    }
    text + "}"
}

/// Returns the line of a query that has an error, and the position of the error in it. If
/// the line is long, only the part around the error is returned.
fn place_in(text: &str, location: &Location) -> Option<String> {
    let line = text.lines().nth(location.row.checked_sub(1)? as usize)?;
    let at = location.col.saturating_sub(1) as usize;
    // To choose the part of the line, a position inside a character counts as the start
    // of that character.
    let before = (0..=at.min(line.len()))
        .rev()
        .find_map(|end| line.get(..end))
        .unwrap_or_default();
    let start = match line.char_indices().nth(LONGEST_NAME) {
        None => 0,
        Some(_) => before
            .char_indices()
            .rev()
            .nth(LONGEST_NAME / 2)
            .map_or(0, |(start, _)| start),
    };
    let part: String = line[start..].chars().take(LONGEST_NAME).collect();
    Some(format!(
        "{{\"line\":{},\"idx\":{}}}",
        quoted(&part),
        at - start
    ))
}

/// Returns an answer with status 405. Its `Allow` header is required by RFC 9110 (section
/// 15.5.6), but OPA's answer doesn't have it.
pub(crate) fn wrong_method(allowed: &'static str) -> Answer {
    let refused = Refused::new(
        StatusCode::METHOD_NOT_ALLOWED,
        INVALID,
        "This method isn't supported here",
    );
    let mut answer = refused.answer();
    answer
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allowed));
    answer
}

/// Returns a text as a JSON string.
pub(crate) fn quoted(text: &str) -> String {
    json::to_json(&Value::from(text))
}

/// Formats compact JSON as OPA does with `pretty`. Returns `None` if the result is longer
/// than `most` bytes.
pub(crate) fn indented(compact: &str, most: usize) -> Option<String> {
    let mut out = String::with_capacity(compact.len() + compact.len() / 4);
    let mut depth = 0_usize;
    let mut rest = compact;
    let line = |out: &mut String, depth: usize| {
        out.push('\n');
        (0..depth).for_each(|_| out.push_str("  "));
    };
    while let Some(at) = rest.find(['"', '{', '}', '[', ']', ',', ':']) {
        out.push_str(&rest[..at]);
        let found = rest.as_bytes()[at];
        rest = &rest[at + 1..];
        match found {
            b'"' => {
                out.push('"');
                let end = end_of_text(rest);
                out.push_str(&rest[..end]);
                rest = &rest[end..];
            }
            b'{' | b'[' => {
                out.push(char::from(found));
                match rest.as_bytes().first() {
                    // An empty object or array stays on one line.
                    Some(end @ (b'}' | b']')) => {
                        out.push(char::from(*end));
                        rest = &rest[1..];
                    }
                    _ => {
                        depth += 1;
                        line(&mut out, depth);
                    }
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                line(&mut out, depth);
                out.push(char::from(found));
            }
            b',' => {
                out.push(',');
                line(&mut out, depth);
            }
            _ => out.push_str(": "),
        }
        if out.len() > most {
            return None;
        }
    }
    out.push_str(rest);
    out.push('\n');
    (out.len() <= most).then_some(out)
}

/// Returns the position after the closing quotation mark of a JSON string. `text` begins
/// after the opening one.
pub(crate) fn end_of_text(text: &str) -> usize {
    let mut bytes = text.bytes().enumerate();
    while let Some((at, byte)) = bytes.next() {
        match byte {
            b'"' => return at + 1,
            b'\\' => drop(bytes.next()),
            _ => {}
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffers::SMALL;

    fn place(file: &str, row: u32, col: u32) -> Location {
        let mut place = Location::default();
        (place.file, place.row, place.col) = (file.into(), row, col);
        place
    }

    #[test]
    fn an_error_is_short() {
        let long = "<\u{1}".repeat(10_000);
        let place = place(&long, 1, 9001);
        let details = place_in(&long, &place);
        let mut refused = Refused::invalid(long.clone());
        refused
            .errors
            .push(item("rego_parse_error", &long, Some(&place), details));
        let body = refused.answer().into_body();
        let length = hyper::body::Body::size_hint(&body).exact().unwrap();
        assert!((1000..=SMALL as u64).contains(&length), "{length}");
        assert!(refused.cause().to_string().len() < SMALL);
    }

    #[test]
    fn a_long_line_is_shown_around_the_error() {
        let shown = |line: &str, col: u32| {
            let place = place("query", 2, col);
            let details = json::parse(&place_in(&format!("x\n{line}\ny"), &place).unwrap());
            let details = details.unwrap();
            let line = details.get_str("line").and_then(Value::as_str).unwrap();
            let at = json::to_json(details.get_str("idx").unwrap());
            (line.to_owned(), at.parse::<usize>().unwrap())
        };
        assert_eq!(shown("a ! b", 3), ("a ! b".into(), 2));
        let long = format!("{}!{}", "\u{e9}".repeat(300), "b".repeat(5000));
        let (line, at) = shown(&long, 601);
        assert_eq!((line.chars().count(), &line[at..=at]), (200, "!"));
        // Errors at the start, at the end, and outside of the line.
        let long = format!("!{}?", "b".repeat(5000));
        assert_eq!(shown(&long, 1).1, 0);
        let (line, at) = shown(&long, 5002);
        assert_eq!(&line[at..], "?");
        assert_eq!(shown(&long, 0).1, 0);
        shown(&long, 9999);
        shown("\u{e9}", 2);
        shown(&"\u{e9}".repeat(5000), 602);
    }

    #[test]
    fn json_is_laid_out_as_opa_does() {
        let lay = |text| indented(text, 1000).unwrap();
        assert_eq!(lay("{}"), "{}\n");
        assert_eq!(lay("true"), "true\n");
        assert_eq!(lay(r#""a{,:\"}""#), "\"a{,:\\\"}\"\n");
        assert_eq!(
            lay(r#"{"a":[1,[],{}],"b":{"c":"\\"}}"#),
            "{\n  \"a\": [\n    1,\n    [],\n    {}\n  ],\n  \"b\": {\n    \"c\": \"\\\\\"\n  }\n}\n"
        );
        // The indentation of nested arrays makes this text more than 100 times as long.
        assert!(indented(&format!("{}{}", "[".repeat(500), "]".repeat(500)), 100_000).is_none());
    }
}
