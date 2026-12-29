#![no_main]
//! Any text at all, as a policy, a query, JSON and YAML: an answer or an
//! error, never a panic, a hang or a stack that runs out.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, json, parse_yaml};

fuzz_target!(|text: &str| {
    let _ = Engine::load(&[("fuzz.rego", text)]);
    if let Ok(engine) = Engine::load(&[]) {
        let _ = engine.query(text);
    }
    if let Ok(value) = json::parse(text) {
        // What was written reads back as the same value.
        assert_eq!(json::parse(&json::to_json(&value)).as_ref(), Ok(&value));
    }
    let _ = parse_yaml(text);
});
