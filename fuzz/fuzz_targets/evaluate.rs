#![no_main]
//! Evaluates a policy body from the fuzzer twice, with small limits. Both
//! evaluations must end. If neither ends with an error, and the policy uses no
//! random numbers or UUIDs, their results must be the same.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Limits, Options, json};

fuzz_target!(|body: &str| {
    let policy = format!("package fuzz\n{body}");
    let Ok(engine) = Engine::load(&[("fuzz.rego", &policy)]) else {
        return;
    };
    let Ok(query) = engine.query("data.fuzz = x") else {
        return;
    };
    let given = |text| json::parse(text).expect("the document is JSON");
    let data = given(r#"{"list": [1, 2.5, "a", null], "users": {"ann": {"role": "admin"}}}"#);
    let input = given(r#"{"user": "ann", "roles": ["admin", "dev"], "n": 3}"#);
    let options = Options::default()
        .with_limits(
            Limits::default()
                .with_steps(20_000)
                .with_size(1024 * 1024)
                .with_depth(100),
        )
        .with_strict(false)
        .with_now_ns(0);
    // Random numbers and UUIDs differ between evaluations.
    let drawn = body.contains("rand") || body.contains("uuid");
    let first = engine.eval(&query, &data, Some(&input), &options);
    let second = engine.eval(&query, &data, Some(&input), &options);
    if let (Ok(first), Ok(second), false) = (&first, &second, drawn) {
        assert_eq!(first, second);
    }
});
