#![no_main]
//! Tokens and keys. A zero byte parts three texts: a header, a payload, a key.
//! They are read as they stand, and also signed with a made-up secret, so that
//! a mutation gets past the signature.
#[path = "common.rs"]
mod common;
use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Query, Value};
use std::sync::LazyLock;

static ENGINE: LazyLock<(Engine, Query)> = LazyLock::new(|| {
    let mut policy = String::from(
        "package fuzz
key := {\"kty\": \"oct\", \"k\": \"bWFkZS11cA\"}
raw := io.jwt.encode_sign_raw(input.a, input.b, json.marshal(key))
given := io.jwt.encode_sign_raw(input.a, input.b, input.c)
head := json.unmarshal(input.a)
signed := io.jwt.encode_sign(head, json.unmarshal(input.b), json.unmarshal(input.c))
back := io.jwt.decode_verify(raw, {\"secret\": \"made-up\"})
back_any := io.jwt.decode_verify(raw, {\"cert\": input.c})
back_given := io.jwt.decode_verify(given, {\"cert\": input.c})
back_iss := io.jwt.decode_verify(raw, {\"secret\": \"made-up\", \"iss\": \"a\", \"aud\": \"b\", \"time\": 5e9})
nested := io.jwt.decode_verify(io.jwt.encode_sign_raw(`{\"alg\":\"HS256\",\"cty\":\"JWT\"}`, raw, json.marshal(key)), {\"secret\": \"made-up\"})
read := io.jwt.decode(raw)
text := io.jwt.decode(input.b)
free := io.jwt.decode_verify(input.b, {\"cert\": input.c})
",
    );
    for alg in [
        "hs256", "rs256", "rs512", "ps256", "ps384", "es256", "es384", "es512", "eddsa",
    ] {
        policy += &format!(
            "v_{alg} := io.jwt.verify_{alg}(raw, input.c)\nw_{alg} := io.jwt.verify_{alg}(input.b, input.c)\n"
        );
    }
    common::load(&policy)
});

fuzz_target!(|all: &str| {
    let mut parts = all.splitn(3, '\0');
    let mut next = || Value::from(parts.next().unwrap_or_default());
    common::run(&ENGINE, &[("a", next()), ("b", next()), ("c", next())]);
});
