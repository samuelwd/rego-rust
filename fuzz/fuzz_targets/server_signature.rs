#![no_main]
//! Tests the signature of a bundle. The result must be an error or the signer's
//! list of files. The input is a `.signatures.json`. It is also read as lines
//! with a token's header, its payload, and a file's name, followed by the
//! file's contents. The token is then signed.

include!("server.rs");

#[allow(dead_code)]
#[path = "../../crates/rego-rust-server/tests/it/signing.rs"]
mod signing;

use std::path::Path;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static SIGNER: LazyLock<signing::Signer> = LazyLock::new(signing::Signer::new);
static KEYS: LazyLock<signature::Keys> = LazyLock::new(|| {
    let key = ("main".into(), Path::new("main.pem"), SIGNER.public.clone());
    signature::Keys::new(vec![key], String::new()).expect("a key")
});

fuzz_target!(|text: &str| {
    // The signer hasn't signed this text, so it must not be accepted.
    assert!(KEYS.verify(text, 1_800_000_000).is_err());

    let mut lines = text.splitn(4, '\n').map(str::to_owned);
    let mut next = || lines.next().unwrap_or_default();
    let (header, payload, name) = (next(), next(), next());
    let token = signing::signatures(&SIGNER.token(&header, &payload));
    let Ok(mut listed) = KEYS.verify(&token, 1_800_000_000) else {
        return;
    };
    let names: Vec<_> = name.split('/').map(str::to_owned).collect();
    let is_listed = listed.check(&names, next().as_bytes()).is_ok();
    // JSON can also write the name of a hash algorithm with escapes, so the
    // assertion reads the strings of the payload.
    let names_a_hash = || {
        let read = rego_rust::json::parse(&payload).expect("it has been read");
        rego_rust::json::to_json(&read).contains("SHA-")
    };
    assert!(!is_listed || names_a_hash());
});
