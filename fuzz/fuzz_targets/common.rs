//! What the targets for tokens, certificates and keys share.

use rego_rust::{Engine, Limits, Options, Query, Value};

/// The policy, and the query for all of it.
pub fn load(policy: &str) -> (Engine, Query) {
    let engine = Engine::load(&[("fuzz.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.fuzz = x").expect("the query loads");
    (engine, query)
}

/// Evaluates it with these texts as the input. A chain that takes long in spite
/// of the step limit is a fault too: libFuzzer's `-timeout` finds it.
pub fn run(both: &(Engine, Query), pairs: &[(&str, Value)]) -> Option<Value> {
    let input = Value::object(
        pairs
            .iter()
            .map(|(k, v)| (Value::from(*k), v.clone()))
            .collect(),
    );
    let options = Options::default()
        .with_limits(
            Limits::default()
                .with_steps(2_000_000)
                .with_size(32 * 1024 * 1024)
                .with_depth(100),
        )
        .with_strict(false)
        .with_now_ns(1_800_000_000_000_000_000);
    let out = both
        .0
        .eval(&both.1, &Value::object(Vec::new()), Some(&input), &options)
        .ok()?;
    Some(out.first()?["x"].clone())
}
