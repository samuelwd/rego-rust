#![no_main]
//! The signature of a bundle: an error, or the signer's list of files. The input is a
//! `.signatures.json`, or else lines with the header and the payload of a token, which
//! is then signed, a name and a file.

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
    // Nothing that the signer didn't sign is one of its lists.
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
    assert!(!is_listed || payload.contains("SHA-"));
});
