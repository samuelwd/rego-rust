//! Reads the request object of `http.send` as OPA does.

use super::{Kind, Made, Unsent};
use crate::builtins::{Context, Failure, time};
use crate::error::{EvalCode, Fault};
use crate::host::Network;
use crate::json;
use crate::value::{Repr, Value};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

const KEYS: [&str; 28] = [
    "body",
    "cache",
    "cache_ignored_headers",
    "caching_mode",
    "enable_redirect",
    "force_cache",
    "force_cache_duration_seconds",
    "force_json_decode",
    "force_yaml_decode",
    "headers",
    "max_retry_attempts",
    "method",
    "raise_error",
    "raw_body",
    "timeout",
    "tls_ca_cert",
    "tls_ca_cert_env_variable",
    "tls_ca_cert_file",
    "tls_client_cert",
    "tls_client_cert_env_variable",
    "tls_client_cert_file",
    "tls_client_key",
    "tls_client_key_env_variable",
    "tls_client_key_file",
    "tls_insecure_skip_verify",
    "tls_server_name",
    "tls_use_system_certs",
    "url",
];

/// OPA's default timeout for one request.
const TIME: Duration = Duration::from_secs(5);

/// How long an engine caches a response.
#[derive(Clone, Copy, Debug)]
pub enum Keep {
    /// As long as the response's headers allow.
    ByHeaders,
    Seconds(i32),
}

pub struct Request {
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// `None` means that only the evaluation's own limit applies.
    pub time: Option<Duration>,
    pub retries: u32,
    pub follows: bool,
    pub as_json: bool,
    pub as_yaml: bool,
    pub keep: Option<Keep>,
    pub tls: Tls,
}

#[derive(Default)]
pub struct Tls {
    pub unverified: bool,
    pub server_name: String,
    /// The certificate authorities that the policy trusts. `with_usual` adds
    /// the default ones.
    pub authorities: String,
    pub with_usual: bool,
    pub certificate: String,
    pub key: String,
}

fn invalid<T>(message: impl Into<String>) -> Made<T> {
    Err(Unsent::refused(message))
}

fn operand<T>(message: &str, names: &str) -> Made<T> {
    Err(Unsent {
        kind: Kind::Operand,
        ..Unsent::refused(format!("operand 1 {message}: {{{names}}}"))
    })
}

/// Returns the request as a cache key, without the headers that
/// `cache_ignored_headers` lists.
pub fn key(given: &Value) -> Made<Value> {
    let mut fields = given.pairs().unwrap_or_default().to_vec();
    fields.retain(|(name, _)| name.as_str() != Some("cache_ignored_headers"));
    let ignored = given.get_str("cache_ignored_headers");
    if let (Some(ignored), Some(headers)) = (ignored, given.get_str("headers")) {
        let names = match ignored {
            Value(Repr::Array(_)) => ignored.items().unwrap_or_default(),
            _ => return invalid("cache_ignored_headers must be an array of strings"),
        };
        if names.iter().any(|name| name.as_str().is_none()) {
            return invalid("cache_ignored_headers must be an array of strings");
        }
        let names: HashSet<&Value> = names.iter().collect();
        let mut headers = headers.pairs().unwrap_or_default().to_vec();
        headers.retain(|(name, _)| !names.contains(name));
        fields.retain(|(name, _)| name.as_str() != Some("headers"));
        fields.push(("headers".into(), Value::object(headers)));
    }
    Ok(Value::object(fields))
}

/// Writes a value as Rego does. Fails if the text exceeds the size that the
/// evaluation has left.
fn written(context: &Context, value: &Value) -> Made<String> {
    let mut out = context.buffer();
    let done = value.write_term(&mut out).map(|()| out.done());
    done.map_err(too_long)
}

/// Writes a value as JSON, with the same limit.
fn as_json(context: &Context, value: &Value) -> Made<String> {
    json::write(value, &json::Layout::default(), context.buffer()).map_err(too_long)
}

fn too_long(error: Fault) -> Unsent {
    Unsent::limit(error.code, error.message)
}

/// Applies Go's `strconv.ParseBool` to the value as Rego writes it.
fn switch(context: &Context, value: &Value) -> Made<bool> {
    let text = written(context, value)?;
    match (value, &*text) {
        (Value(Repr::Bool(on)), _) => Ok(*on),
        (Value(Repr::Number(_)), "0" | "1") => Ok(text == "1"),
        _ => invalid(format!(
            "strconv.ParseBool: parsing {text:?}: invalid syntax"
        )),
    }
}

fn field(value: &Value, name: &str) -> Made<bool> {
    match value {
        Value(Repr::Bool(on)) => Ok(*on),
        _ => invalid(format!("invalid value for {name:?} field")),
    }
}

/// Returns a header's name as Go writes it: `x-api-key` becomes `X-Api-Key`.
fn canonical(name: &str) -> String {
    let is_token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || !name.bytes().all(is_token) {
        return name.into();
    }
    let word = |part: &str| {
        let mut part = part.to_ascii_lowercase();
        if let Some(first) = part.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        part
    };
    name.split('-').map(word).collect::<Vec<_>>().join("-")
}

fn headers(context: &Context, value: &Value) -> Made<BTreeMap<String, String>> {
    let Some(fields) = value.pairs() else {
        return invalid("invalid type for headers key");
    };
    let mut out = BTreeMap::new();
    for (name, value) in fields {
        let Some(value) = value.as_str() else {
            let value = written(context, value)?;
            return invalid(format!("invalid type for headers value {value}"));
        };
        let name = canonical(&match name.as_str() {
            Some(name) => name.to_owned(),
            None => as_json(context, name)?,
        });
        // Go sets these headers itself, whatever the policy says.
        if !["Content-Length", "Transfer-Encoding", "Trailer"].contains(&&*name) {
            out.insert(name, value.into());
        }
    }
    Ok(out)
}

impl Request {
    pub fn read(context: &mut Context, given: &Value, network: &Network) -> Made<Request> {
        let fields = given.pairs().unwrap_or_default();
        let unknown = fields.iter().map(|(name, _)| name);
        let unknown = unknown.filter(|name| !name.as_str().is_some_and(|n| KEYS.contains(&n)));
        let mut names = context.buffer();
        for name in unknown {
            if names.len() > 0 {
                names.push_str(", ").map_err(too_long)?;
            }
            name.write_term(&mut names).map_err(too_long)?;
        }
        if names.len() > 0 {
            return operand("invalid request parameters(s)", &names.done());
        }
        let missing = ["method", "url"].into_iter();
        let missing = missing.filter(|name| given.get_str(name).is_none());
        let missing: Vec<String> = missing.map(|name| format!("{name:?}")).collect();
        if !missing.is_empty() {
            return operand(
                "missing required request parameters(s)",
                &missing.join(", "),
            );
        }
        let mut request = Request {
            url: String::new(),
            method: String::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            time: Some(TIME),
            retries: 0,
            follows: false,
            as_json: false,
            as_yaml: false,
            keep: None,
            tls: Tls::default(),
        };
        for (name, value) in fields {
            request.set(context, name.as_str().unwrap_or_default(), value)?;
        }
        request.keep = keep(context, given)?;
        if request.body.len() > network.max_body {
            let why = "the body of the request is too large";
            return Err(Unsent::limit(EvalCode::Size, why));
        }
        if request.tls.unverified && !network.allow_unverified_tls {
            return invalid("tls_insecure_skip_verify is not allowed here");
        }
        Ok(request)
    }

    fn set(&mut self, context: &mut Context, name: &str, value: &Value) -> Made<()> {
        // As in OPA, quotation marks around a string are removed.
        let text = value.as_str().map(|text| text.trim_matches('"'));
        let must_be_text = matches!(name, "method" | "url" | "raw_body")
            || name.starts_with("tls_")
                && !matches!(name, "tls_use_system_certs" | "tls_insecure_skip_verify");
        if must_be_text && text.is_none() {
            return invalid(format!("{name:?} must be a string"));
        }
        let text = || text.unwrap_or_default().to_owned();
        match name {
            "method" => self.method = text().to_uppercase(),
            "url" => self.url = text(),
            "enable_redirect" => self.follows = switch(context, value)?,
            // The fields are sorted, so `raw_body` comes later and replaces
            // `body`.
            "body" => self.body = as_json(context, value)?.into_bytes(),
            "raw_body" => self.body = text().into_bytes(),
            "headers" => self.headers = headers(context, value)?,
            "timeout" => self.time = timeout(context, value)?,
            "force_json_decode" => self.as_json = field(value, name)?,
            "force_yaml_decode" => self.as_yaml = field(value, name)?,
            "max_retry_attempts" => {
                let count = match value {
                    Value(Repr::Number(count)) => count.to_i64(),
                    _ => None,
                };
                let count = count.and_then(|count| u32::try_from(count).ok());
                let Some(count) = count else {
                    let value = written(context, value)?;
                    return invalid(format!("invalid value {value} for field {name:?}"));
                };
                self.retries = count;
            }
            "tls_use_system_certs" => self.tls.with_usual = switch(context, value)?,
            "tls_insecure_skip_verify" => self.tls.unverified = switch(context, value)?,
            "tls_server_name" => self.tls.server_name = text(),
            "tls_ca_cert" => self.tls.authorities = text().replace("\\n", "\n"),
            "tls_client_cert" => self.tls.certificate = text(),
            "tls_client_key" => self.tls.key = text(),
            _ if name.starts_with("tls_") => {
                let why = "is not supported: a policy reads no file and no environment here";
                return Err(Unsent::limit(EvalCode::Internal, format!("{name:?} {why}")));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Returns whether the engine caches the response, and for how long.
fn keep(context: &Context, given: &Value) -> Made<Option<Keep>> {
    let is_on = |name: &str| given.get_str(name).map_or(Ok(false), |v| field(v, name));
    let cache = is_on("cache")?;
    let forced = is_on("force_cache")?;
    if !cache && !forced {
        return Ok(None);
    }
    if let Some(mode) = given.get_str("caching_mode") {
        let Some("serialized" | "deserialized") = mode.as_str() else {
            return invalid("invalid value for \"caching_mode\" field");
        };
    }
    if !forced {
        return Ok(Some(Keep::ByHeaders));
    }
    let Some(seconds) = given.get_str("force_cache_duration_seconds") else {
        return invalid(
            "'force_cache' set but 'force_cache_duration_seconds' parameter is missing",
        );
    };
    let text = written(context, seconds)?;
    match text.parse::<i32>() {
        Ok(seconds) if seconds > 0 => Ok(Some(Keep::Seconds(seconds))),
        Ok(_) => Ok(Some(Keep::ByHeaders)),
        Err(_) => invalid(format!(
            "strconv.ParseInt: parsing {text:?}: invalid syntax"
        )),
    }
}

/// Reads a timeout, in nanoseconds or as a Go duration. As in OPA, 0 means no
/// timeout.
fn timeout(context: &mut Context, value: &Value) -> Made<Option<Duration>> {
    let ns = match value {
        Value(Repr::Number(number)) => number.to_i64(),
        _ => match value.as_str() {
            Some(text) => match text.parse::<i64>() {
                Ok(ns) => Some(ns),
                Err(_) => match time::parse_duration_ns(context, std::slice::from_ref(value)) {
                    Ok(Value(Repr::Number(ns))) => ns.to_i64(),
                    Err(Failure::Failed(why)) => {
                        let value = written(context, value)?;
                        return invalid(format!("invalid timeout value {value}: {why}"));
                    }
                    _ => None,
                },
            },
            None => {
                let got = value.type_name();
                return invalid(format!(
                    "'timeout' must be one of {{string, number}} but got {got}"
                ));
            }
        },
    };
    match ns {
        None => {
            let value = written(context, value)?;
            invalid(format!("invalid timeout value {value}"))
        }
        Some(0) => Ok(None),
        // A negative timeout has already expired.
        Some(ns) => Ok(Some(Duration::from_nanos(u64::try_from(ns).unwrap_or(0)))),
    }
}
