#![no_main]
//! Parses any text as a policy, a query, JSON, and YAML. Each must return a
//! result or an error, and must never panic, hang, or overflow the stack.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, json, parse_yaml};

fuzz_target!(|text: &str| {
    let _ = Engine::load(&[("fuzz.rego", text)]);
    if let Ok(engine) = Engine::load(&[]) {
        let _ = engine.query(text);
    }
    if let Ok(value) = json::parse(text) {
        // JSON that was written must be parsed as the same value.
        assert_eq!(json::parse(&json::to_json(&value)).as_ref(), Ok(&value));
    }
    let _ = parse_yaml(text);
});
