#![no_main]
//! Tests certificates, certificate requests, and private keys from raw bytes:
//! as PEM of each kind, as DER in Base64, and as text. The first byte selects
//! the form.
#[path = "common.rs"]
mod common;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Query, Value};
use std::sync::LazyLock;

static ENGINE: LazyLock<(Engine, Query)> = LazyLock::new(|| {
    common::load(
        "package fuzz
certs := crypto.x509.parse_certificates(input.a)
chain := crypto.x509.parse_and_verify_certificates(input.a)
request := crypto.x509.parse_certificate_request(input.a)
rsa := crypto.x509.parse_rsa_private_key(input.a)
keys := crypto.parse_private_keys(input.a)
pair := crypto.x509.parse_keypair(input.a, input.a)
token := io.jwt.verify_rs256(\"eyJhbGciOiJSUzI1NiJ9.e30.AAAA\", input.a)
token2 := io.jwt.verify_es256(\"eyJhbGciOiJFUzI1NiJ9.e30.AAAA\", input.a)",
    )
});
const KINDS: [&str; 6] = [
    "CERTIFICATE",
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "PUBLIC KEY",
    "CERTIFICATE REQUEST",
];

fuzz_target!(|data: &[u8]| {
    let Some((how, data)) = data.split_first() else {
        return;
    };
    let text = match how % 8 {
        6 => B64.encode(data),
        7 => match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => return,
        },
        k => {
            let kind = KINDS[k as usize];
            format!(
                "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
                B64.encode(data)
            )
        }
    };
    common::run(&ENGINE, &[("a", Value::from(text.as_str()))]);
});
