//! Converts a response into OPA's response object, and decides how long it may
//! be cached.

use super::request::{Keep, Request};
use super::{Made, Unsent};
use crate::builtins::{Context, Failure, jsons};
use crate::error::EvalCode;
use crate::value::{Repr, Value};
use std::collections::BTreeMap;

pub struct Response {
    pub code: u16,
    /// The status code with its standard reason phrase. The phrase that the
    /// server sent isn't available.
    pub status: String,
    /// The values of each header in their original order, by the header's name
    /// in lowercase.
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> &str {
        let values = self.headers.get(name);
        values.and_then(|v| v.first()).map_or("", |v| &**v)
    }

    /// Returns the response as an object. For JSON, only the first value of the
    /// body is read. For YAML, the body is first tried as JSON. If the body is
    /// invalid or has another type, the field `body` is `null`. The limits of
    /// the evaluation apply.
    pub fn value(&self, context: &mut Context, request: &Request) -> Result<Made<Value>, Failure> {
        let Ok(raw) = std::str::from_utf8(&self.body) else {
            return Ok(Err(Unsent::limit(
                EvalCode::Internal,
                "the body of the response is not text, which this engine cannot hold",
            )));
        };
        let kind = self.header("content-type");
        let is_yaml = ["application/yaml", "application/x-yaml"];
        let body = if request.as_json || is_json(kind) {
            // As in OPA, anything after the first JSON value is ignored.
            jsons::body(context, raw)
        } else if request.as_yaml || is_yaml.iter().any(|name| kind.contains(name)) {
            jsons::yaml_body(context, raw)
        } else {
            Ok(None)
        };
        let body = match body {
            Err(Failure::Failed(why)) => return Ok(Err(Unsent::refused(why))),
            body => body?,
        };
        let headers = self.headers.iter().map(|(name, values)| {
            let values = values.iter().map(|value| (&**value).into()).collect();
            ((&**name).into(), Value::array(values))
        });
        Ok(Ok(Value::object(vec![
            ("body".into(), body.unwrap_or(Value(Repr::Null))),
            ("headers".into(), Value::object(headers.collect())),
            ("raw_body".into(), raw.into()),
            ("status".into(), (&*self.status).into()),
            ("status_code".into(), Value::int(self.code.into())),
        ])))
    }

    /// Returns whether OPA caches responses with this status code.
    /// <https://www.rfc-editor.org/rfc/rfc7231#section-6.1>
    pub fn may_be_kept(&self) -> bool {
        const KEPT: [u16; 11] = [200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501];
        KEPT.contains(&self.code)
    }

    /// Returns the time until which the response may be reused, or `None` if it
    /// must not be cached.
    pub fn expiry(&self, keep: Keep, now: i64) -> Option<i64> {
        const SECOND: i64 = 1_000_000_000;
        if let Keep::Seconds(seconds) = keep {
            return now.checked_add(i64::from(seconds) * SECOND);
        }
        let mut max_age = None;
        for part in self.header("cache-control").split(',') {
            match part.trim().split_once('=') {
                None if part.trim() == "no-store" => return None,
                Some((name, value)) if name.trim() == "max-age" => max_age = Some(value.trim()),
                _ => {}
            }
        }
        let time = |name: &str| {
            let read = jiff::fmt::rfc2822::parse(self.header(name)).ok()?;
            i64::try_from(read.timestamp().as_nanosecond()).ok()
        };
        let Some(max_age) = max_age else {
            return time("expires");
        };
        let is_number = !max_age.is_empty() && max_age.bytes().all(|b| b.is_ascii_digit());
        let max_age = is_number.then(|| max_age.parse::<i32>().unwrap_or(i32::MAX))?;
        time("date")?.checked_add(i64::from(max_age) * SECOND)
    }
}

/// Returns whether the type is `application/json` or `application/…+json`.
fn is_json(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or("").trim();
    let kind = kind.to_ascii_lowercase();
    kind.strip_prefix("application/")
        .is_some_and(|name| !name.contains('/') && (name == "json" || name.ends_with("+json")))
}
