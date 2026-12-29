#![no_main]
//! AWS signing: a method, an address, a header's name and value, a body, a
//! region and a session token, parted by zero bytes. The secret is made up,
//! and must be in no answer.
#[path = "common.rs"]
mod common;
use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Query, Value, json};
use std::sync::LazyLock;

const SECRET: &str = "MADE+UP/SECRET=OF-THE-HARNESS";
static ENGINE: LazyLock<(Engine, Query)> = LazyLock::new(|| {
    common::load(&format!(
        "package fuzz
conf := {{\"aws_access_key\": \"A\", \"aws_secret_access_key\": \"{SECRET}\", \"aws_service\": \"s3\", \"aws_region\": input.f, \"aws_session_token\": input.g}}
req := {{\"method\": input.a, \"url\": input.b, \"headers\": {{input.c: input.d, \"X-Two\": input.d}}, \"raw_body\": input.e}}
one := providers.aws.sign_req(req, conf, 1451311705000000000)
two := providers.aws.sign_req({{\"method\": input.a, \"url\": input.b, \"body\": json.unmarshal(input.e)}}, object.union(conf, {{\"disable_payload_signing\": true}}), 0)",
    ))
});

fuzz_target!(|all: &str| {
    let mut parts = all.split('\0');
    let pairs = ["a", "b", "c", "d", "e", "f", "g"]
        .map(|k| (k, Value::from(parts.next().unwrap_or_default())));
    if let Some(mut out) = common::run(&ENGINE, &pairs).map(|x| json::to_json(&x)) {
        if !all.contains(&SECRET[..12]) {
            out = out.replacen(SECRET, "", 1); // `conf` itself is a rule of this policy
            assert!(!out.contains(SECRET), "the secret is in an answer");
        }
    }
});
