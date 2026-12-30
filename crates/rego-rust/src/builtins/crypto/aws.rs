//! `providers.aws.sign_req`: AWS Signature Version 4.
//! <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html>
//! Follows OPA 1.22.2's `internal/providers/aws/signing_v4.go` and
//! `v1/topdown/providers.go`.

use super::{Context, Failure, MAX_TEXT, Out, failed, hex, object, too_large};
use crate::builtins::gourl::Url;
use crate::builtins::primitives::signatures::{mac, sha256};
use crate::builtins::primitives::{Hash, Work, extra};
use crate::builtins::{jsons, whole};
use crate::value::{Repr, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The members that a request can have, as for `http.send`.
const REQUEST: [&str; 28] = [
    "method",
    "url",
    "body",
    "enable_redirect",
    "force_json_decode",
    "force_yaml_decode",
    "headers",
    "raw_body",
    "tls_use_system_certs",
    "tls_ca_cert",
    "tls_ca_cert_file",
    "tls_ca_cert_env_variable",
    "tls_client_cert",
    "tls_client_cert_file",
    "tls_client_cert_env_variable",
    "tls_client_key",
    "tls_client_key_file",
    "tls_client_key_env_variable",
    "tls_insecure_skip_verify",
    "tls_server_name",
    "timeout",
    "cache",
    "force_cache",
    "force_cache_duration_seconds",
    "raise_error",
    "caching_mode",
    "max_retry_attempts",
    "cache_ignored_headers",
];

fn kind<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Type(message.into()))
}

/// Returns a setting that must exist and be a string. Errors never contain its
/// value.
fn setting<'a>(config: &'a Value, name: &str) -> Result<&'a str, Failure> {
    match config.get_str(name) {
        Some(Value(Repr::String(text, _))) => Ok(text),
        Some(_) => kind(format!("operand 2 has an invalid value for {name:?}")),
        None => kind(format!("operand 2 lacks {name:?}")),
    }
}

/// Returns the date and the time of signing, in UTC.
fn stamps(now: i64) -> Result<(String, String), Failure> {
    let Ok(time) = jiff::Timestamp::from_nanosecond(i128::from(now)) else {
        return failed("the time to sign at is out of range");
    };
    let time = time.strftime("%Y%m%dT%H%M%SZ").to_string();
    Ok((time[..8].to_string(), time))
}

pub fn sign_req(context: &mut Context, args: &[Value]) -> Out {
    let request = object(args, 0)?;
    object(args, 1)?;
    let config = &args[1];
    context.within(&args[..2])?;
    let access_key = setting(config, "aws_access_key")?;
    let secret_key = setting(config, "aws_secret_access_key")?;
    let service = setting(config, "aws_service")?;
    let region = setting(config, "aws_region")?;
    let (date, time) = stamps(whole(args, 2)?)?;

    let known = |key: &Value| key.as_str().is_some_and(|key| REQUEST.contains(&key));
    if !request.iter().all(|(key, _)| known(key)) {
        return kind("operand 1 has invalid request parameters");
    }
    let (Some(target), Some(method)) = (args[0].get_str("url"), args[0].get_str("method")) else {
        return kind("operand 1 lacks \"method\" or \"url\"");
    };
    let given = match args[0].get_str("headers") {
        None => &[],
        Some(headers) => match headers.pairs() {
            Some(headers) => headers,
            None => return kind("the headers of operand 1 must be an object"),
        },
    };
    let (Some(target), Some(method)) = (target.as_str(), method.as_str()) else {
        return kind("operand 1 has an invalid \"method\" or \"url\"");
    };
    context.tick(target.len() as u64)?;
    let Ok(target) = Url::parse(target) else {
        return failed("the URL of the request cannot be parsed");
    };
    let body = match (args[0].get_str("raw_body"), args[0].get_str("body")) {
        (Some(raw), _) => raw.clone(),
        (None, Some(body)) => jsons::marshal(context, std::slice::from_ref(body))?,
        (None, None) => "".into(),
    };
    let body = body.as_str().unwrap_or_default();
    if body.len() > MAX_TEXT {
        return too_large("the body of the request");
    }
    let texts = [secret_key, access_key, service, region, method, body];
    let texts: usize = texts.iter().map(|text| text.len()).sum();
    context.tick(50 + extra(Work::Aws) + texts as u64 / 16 + 40 * given.len() as u64)?;
    let content = match config.get_str("disable_payload_signing") {
        None | Some(Value(Repr::Bool(false))) => hex(&sha256(body.as_bytes())?),
        Some(Value(Repr::Bool(true))) => "UNSIGNED-PAYLOAD".to_string(),
        Some(_) => return kind("operand 2 has an invalid value for \"disable_payload_signing\""),
    };

    // The host may not be UTF-8. OPA signs its bytes and returns them.
    let host = Cow::Borrowed(&*target.host);
    let stamp = Cow::Borrowed(time.as_bytes());
    let mut own = BTreeMap::from([("host", host), ("x-amz-date", stamp)]);
    if matches!(service, "s3" | "glacier") {
        own.insert("x-amz-content-sha256", content.as_bytes().into());
    }
    let session = config.get_str("aws_session_token").and_then(Value::as_str);
    if let Some(session) = session.filter(|session| !session.is_empty()) {
        own.insert("x-amz-security-token", session.as_bytes().into());
    }

    // In the signature, the headers of the request take precedence over the
    // ones added here. In the result, the added headers do. Headers that a
    // proxy may change aren't signed.
    let mut signed: BTreeMap<String, &[u8]> =
        own.iter().map(|(k, v)| (k.to_string(), &v[..])).collect();
    for (name, value) in given {
        // As in Go, each character is converted to lowercase separately, and to
        // a single character.
        let name = name.as_str().unwrap_or_default().chars();
        let name: String = name.map(|c| c.to_lowercase().next().unwrap_or(c)).collect();
        if !matches!(&*name, "authorization" | "user-agent" | "x-amzn-trace-id") {
            signed.insert(name, value.as_str().unwrap_or_default().as_bytes());
        }
    }
    let names: Vec<&str> = signed.keys().map(String::as_str).collect();
    let names = names.join(";");
    let path = target.escaped_path();
    let mut canonical = format!("{method}\n{path}\n{}\n", target.query).into_bytes();
    for (name, value) in &signed {
        canonical.extend([name.as_bytes(), b":", value, b"\n"].concat());
    }
    canonical.extend(format!("\n{names}\n{content}").into_bytes());
    context.tick(canonical.len() as u64 / 16)?;
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let canonical = hex(&sha256(&canonical)?);
    let message = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{canonical}");

    let mut key = Zeroizing::new(format!("AWS4{secret_key}").into_bytes());
    for part in [
        date.as_str(),
        region,
        service,
        "aws4_request",
        message.as_str(),
    ] {
        key = Zeroizing::new(mac(Hash::Sha256, &key, part.as_bytes())?);
    }
    let signature = hex(&key);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders={names},Signature={signature}"
    );

    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for (name, value) in given {
        let name = name.as_str().unwrap_or_default().to_string();
        out.insert(name, value.as_str().unwrap_or_default().into());
    }
    out.insert("Authorization".into(), authorization.into());
    out.extend(
        own.into_iter()
            .map(|(name, value)| (name.to_string(), Value::from_bytes(value.into_owned()))),
    );
    let headers = Value::object(out.into_iter().map(|(k, v)| (k.into(), v)).collect());

    let kept = request
        .iter()
        .filter(|(key, _)| key.as_str() != Some("headers"));
    let mut request: Vec<(Value, Value)> = kept.cloned().collect();
    request.push(("headers".into(), headers));
    Ok(Value::object(request))
}
