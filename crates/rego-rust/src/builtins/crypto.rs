//! Tokens, certificates, keys, and AWS signatures.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/tokensign>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/crypto>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/providers.aws>
//!
//! `primitives` creates and checks every signature and MAC. The files here
//! contain what OPA adds to that: which algorithm can be used with which key,
//! how tokens, keys, and certificates are read, and the rules for a certificate
//! chain. OPA takes these from Go's standard library and `lestrrat-go/jwx`, and
//! this engine does the same. Each file names the source that it follows.

mod aws;
mod cert;
mod cert_json;
mod chain;
mod constraints;
mod der;
mod extensions;
mod jwk;
mod jwt;
mod keys;
mod pem;
mod policies;
mod secret;
mod sign;
mod x509;

use super::{Builtin, Context, Failure, Out, failed, object, text};
use crate::error::{EvalCode, Fault};
use crate::value::Value;
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use secret::Secret;

pub static TABLE: &[Builtin] = table! {
    "io.jwt.decode" 1 jwt::decode;
    "io.jwt.decode_verify" 2 jwt::decode_verify;
    "io.jwt.encode_sign" 3 jwt::encode_sign;
    "io.jwt.encode_sign_raw" 3 jwt::encode_sign_raw;
    "io.jwt.verify_hs256" 2 jwt::verify_hs256;
    "io.jwt.verify_hs384" 2 jwt::verify_hs384;
    "io.jwt.verify_hs512" 2 jwt::verify_hs512;
    "io.jwt.verify_rs256" 2 jwt::verify_rs256;
    "io.jwt.verify_rs384" 2 jwt::verify_rs384;
    "io.jwt.verify_rs512" 2 jwt::verify_rs512;
    "io.jwt.verify_ps256" 2 jwt::verify_ps256;
    "io.jwt.verify_ps384" 2 jwt::verify_ps384;
    "io.jwt.verify_ps512" 2 jwt::verify_ps512;
    "io.jwt.verify_es256" 2 jwt::verify_es256;
    "io.jwt.verify_es384" 2 jwt::verify_es384;
    "io.jwt.verify_es512" 2 jwt::verify_es512;
    "io.jwt.verify_eddsa" 2 jwt::verify_eddsa;
    "crypto.parse_private_keys" 1 x509::parse_private_keys;
    "crypto.x509.parse_certificates" 1 x509::parse_certificates;
    "crypto.x509.parse_and_verify_certificates" 1 x509::parse_and_verify;
    "crypto.x509.parse_and_verify_certificates_with_options" 2 x509::parse_and_verify_with_options;
    "crypto.x509.parse_certificate_request" 1 x509::parse_certificate_request;
    "crypto.x509.parse_keypair" 2 x509::parse_keypair;
    "crypto.x509.parse_rsa_private_key" 1 x509::parse_rsa_private_key;
    "providers.aws.sign_req" 3 aws::sign_req;
};

/// The maximum length in bytes of a token, a key, a certificate, or the body of
/// an AWS request.
const MAX_TEXT: usize = 1 << 20;
/// The maximum size of a whole number in a key or a certificate, in bits. This
/// is also the maximum length of the base64 text of a part of a JWK, in bytes.
const MAX_BITS: usize = 16_384;

/// Ends the evaluation, because OPA has a result here that this engine can't
/// compute. With an ordinary failure, `not` could turn the missing result into
/// true.
pub fn unable<T>(what: &str) -> Result<T, Failure> {
    let message = format!("this engine cannot do what OPA would: {what}");
    Err(Fault::new(EvalCode::Internal, message).into())
}

/// Returns whether this failure comes from `unable`.
fn is_unable(failure: &Failure) -> bool {
    matches!(failure, Failure::Limit(error) if error.code == EvalCode::Internal)
}

fn too_large<T>(what: &str) -> Result<T, Failure> {
    let message = format!("{what} is too large for this engine");
    Err(Fault::new(EvalCode::Size, message).into())
}

/// Returns an argument that must be a string of at most `MAX_TEXT` bytes.
fn bounded(args: &[Value], at: usize) -> Result<&str, Failure> {
    let text = text(args, at)?;
    if text.len() > MAX_TEXT {
        return too_large("the token, key, certificate or request");
    }
    Ok(text)
}

const LOOSE: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LOOSE);
const URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    LOOSE.with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Removes line ends, which Go ignores in base64.
fn joined(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains(['\r', '\n']) {
        text.replace(['\r', '\n'], "").into()
    } else {
        text.into()
    }
}

/// `base64.StdEncoding.DecodeString`.
fn from_base64(text: &str) -> Result<Vec<u8>, Failure> {
    // The library's own message would contain a byte of the text, which may be
    // a key.
    match STANDARD.decode(joined(text).as_bytes()) {
        Ok(bytes) => Ok(bytes),
        Err(_) => failed("illegal base64 data"),
    }
}

/// Like `from_base64`, for text that may contain a private key.
fn secret_from_base64(text: &str) -> Result<Secret, Failure> {
    match secret::decode(&STANDARD, &secret::joined(text.as_bytes(), b"\r\n")) {
        Some(bytes) => Ok(bytes),
        None => failed("illegal base64 data"),
    }
}

/// Decodes like OPA's `base64url.decode`, but returns bytes.
fn from_base64url(text: &str) -> Result<Vec<u8>, Failure> {
    // OPA computes the padding from the length of the text including line ends.
    let padding = match text.len() % 4 {
        2 if !text.ends_with('=') => 2,
        3 if !text.ends_with('=') => 1,
        1 if !text.ends_with('=') => return failed("illegal base64 data"),
        _ => 0,
    };
    let joined = joined(text);
    match URL.decode(joined.as_bytes()) {
        Ok(bytes) if (joined.len() + padding).is_multiple_of(4) => Ok(bytes),
        _ => failed("illegal base64 data"),
    }
}

/// Encodes to base64url without padding, as in every part of a token.
fn to_base64url(bytes: &[u8]) -> String {
    URL.encode(bytes).trim_end_matches('=').into()
}

fn to_base64(bytes: &[u8]) -> Value {
    STANDARD.encode(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
