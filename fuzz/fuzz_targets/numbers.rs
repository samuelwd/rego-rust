#![no_main]
//! Tests functions that compute with numbers, with two values from the fuzzer.
//! A zero byte separates their texts, which are read as JSON, as numbers, or as
//! YAML. Each call must return a result or an error, and no calculation may
//! overflow.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Limits, Options, Query, Value};
use std::sync::LazyLock;

/// Each of these has a query of its own, because an error that ends the
/// evaluation would hide the others.
const CALLS: [&str; 28] = [
    "x + y",
    "x - y",
    "x * y",
    "x / y",
    "x % y",
    "[x < y, x == y, {x, y}, sort([x, y])]",
    "sum([x, y])",
    "product([x, y])",
    "[abs(x), round(x)]",
    "[ceil(x), floor(x)]",
    "bits.lsh(x, y)",
    "bits.rsh(x, y)",
    "[bits.and(x, y), bits.xor(x, y), bits.negate(x)]",
    "numbers.range(x, y)",
    "numbers.range_step(x, y, 7)",
    "[format_int(x, 16), format_int(x, 10)]",
    "array.slice([1, 2], x, y)",
    "substring(input.a, x, y)",
    "[time.date(x), time.clock(x), time.format(x)]",
    "time.add_date(x, y, y, y)",
    "time.diff(x, y)",
    "[sprintf(\"%d %v %e %x\", [x, y, x, y]), sprintf(\"%*.*d\", [x, y, x])]",
    "yaml.unmarshal(yaml.marshal([x, y]))",
    "json.match_schema({\"a\": x}, {\"properties\": {\"a\": {\"maximum\": y, \"multipleOf\": y}}})",
    "units.parse(input.a)",
    "units.parse_bytes(input.a)",
    "time.parse_duration_ns(input.a)",
    "sprintf(input.a, [input.b, 1.5, -7])",
];

static ENGINE: LazyLock<(Engine, Vec<Query>)> = LazyLock::new(|| {
    let mut policy = String::from("package fuzz\n");
    for (at, call) in CALLS.iter().enumerate() {
        policy += &format!(
            "c{at} := [f | some x in read(input.a); some y in read(input.b); f := {call}]\n"
        );
    }
    policy += "read(text) := [json.unmarshal(text)] if true
else := [to_number(text)] if true
else := [yaml.unmarshal(text)]";
    let engine = Engine::load(&[("fuzz.rego", &policy)]).expect("the policy loads");
    let queries = (0..CALLS.len())
        .map(|at| engine.query(&format!("data.fuzz.c{at} = x")))
        .collect::<Result<_, _>>()
        .expect("the queries load");
    (engine, queries)
});

fuzz_target!(|both: &str| {
    let texts = both.split_once('\0').unwrap_or((both, both));
    let (engine, queries) = &*ENGINE;
    let input = Value::object(vec![
        ("a".into(), texts.0.into()),
        ("b".into(), texts.1.into()),
    ]);
    let options = Options::default()
        .with_limits(
            Limits::default()
                .with_steps(1_000_000)
                .with_size(1024 * 1024)
                .with_depth(100),
        )
        .with_now_ns(0);
    for query in queries {
        let _ = engine.eval(query, &Value::object(Vec::new()), Some(&input), &options);
    }
});
