//! Tests of data at the path of a rule. The expected refusals and results are
//! those of `opa eval` 1.22.2.

use crate::agree;
use rego_rust::{Engine, EvalCode, Options, Value, json};

/// Checks that data that conflicts with a rule at `path` is refused with a
/// message that names the path, whatever the query is.
#[track_caller]
fn refused(rules: &str, data: &str, path: &str) {
    let data = json::parse(data).expect("the data is JSON");
    let policy = format!("package t\n{rules}\n");
    let modules = [("t.rego", policy.as_str())];
    for engine in [Engine::load(&modules), Engine::load_unindexed(&modules)] {
        let engine = engine.expect("the policy loads");
        for query in [
            "x = data",
            "x = data.t",
            "data.t[k] = x",
            "x = 1",
            "x = data.t with data.t as {}",
        ] {
            let query = engine.query(query).expect("the query loads");
            let error = engine
                .eval(&query, &data, None, &Options::default())
                .expect_err(rules);
            assert_eq!(error.code, EvalCode::DataConflict, "{rules}");
            let message = format!("conflicting rule for data path {path} found");
            assert_eq!(error.message, message, "{rules}");
        }
    }
}

#[test]
fn data_never_takes_the_place_of_a_rule() {
    let allow = "default allow := false\nb := 1";
    refused(allow, r#"{"t": {"allow": true}}"#, "t/allow");
    // Any value is refused, even if the rule has no value.
    for value in ["{}", "[]", "null", "false", "2", r#"{"b": 1}"#] {
        let data = format!(r#"{{"u": 1, "t": {{"a": {value}, "c": 3}}}}"#);
        refused("a := 1", &data, "t/a");
        refused("a := 1 if input.no", &data, "t/a");
        refused("a contains 1", &data, "t/a");
        refused("a[x] := 1 if some x in [\"k\"]", &data, "t/a");
        refused("a[x].b := 1 if some x in [\"k\"]", &data, "t/a");
        refused("a(x) := x", &data, "t/a");
    }
    let data = r#"{"t": {"a": {"b": {"c": 2}}}}"#;
    refused("a.b := 1", data, "t/a/b");
    refused("a.b(x) := x", data, "t/a/b");
    // A value above the rule that isn't an object is refused too.
    for value in ["[]", "[1]", "null", "3"] {
        refused("a := 1", &format!(r#"{{"t": {value}}}"#), "t/a");
        let data = format!(r#"{{"t": {{"a": {value}}}}}"#);
        refused("a.b.c := 1", &data, "t/a/b/c");
        refused("a[\"0\"] := 1", &data, "t/a/0");
        // The key `1` isn't a string, so this check passes over its rule and
        // reports the next one.
        refused("a[1] := 1\na.b := 1", &data, "t/a/b");
    }
}

#[test]
fn data_beside_a_rule_is_joined_with_it() {
    let rules = "a.b := 1\nf(x) := x";
    let data = r#"{"t": {"a": {"c": 2}, "d": 3}, "u": 4}"#;
    let cases = [
        ("p := data.t.a", r#"{"b": 1, "c": 2}"#),
        ("p := data.t.d", "3"),
        ("p := data.u", "4"),
    ];
    agree(rules, data, "{}", &cases);
    for data in ["{}", r#"{"t": {}}"#, r#"{"t": {"a": {}}}"#] {
        agree(
            rules,
            data,
            "{}",
            &[("p := data.t.a", r#"{"b": 1}"#), ("p := f(2)", "2")],
        );
    }
    // A package without rules doesn't conflict with data.
    let engine = Engine::load(&[("t.rego", "package t.u")]).expect("it loads");
    let query = engine.query("x = data.t").expect("the query loads");
    let data = json::parse(r#"{"t": 5}"#).expect("the data is JSON");
    let answers = engine.eval(&query, &data, None, &Options::default());
    assert_eq!(answers.expect("no conflict")[0]["x"], Value::from(5));
}

#[test]
fn a_number_as_a_rules_key_is_beside_the_datas_text() {
    let rules = "a[1] := 1";
    agree(
        rules,
        r#"{"t": {"a": {"1": 2}}}"#,
        "{}",
        &[
            ("p := data.t.a[1]", "1"),
            ("p := data.t.a[\"1\"]", "2"),
            ("p := data.t.a", r#"{1: 1, "1": 2}"#),
        ],
    );
    agree(
        rules,
        r#"{"t": {"a": [1, 2]}}"#,
        "{}",
        &[("p := data.t.a[1]", "1"), ("p := data.t.a", "[1, 2]")],
    );
    // Data that a host builds can have the number itself as a key.
    let object = |key: Value, value| Value::object(vec![(key, value)]);
    let below = object("a".into(), object(1.into(), 2.into()));
    let engine = Engine::load(&[("t.rego", "package t\na[1] := 1")]).expect("it loads");
    let query = engine.query("x = data.t.a[1]").expect("the query loads");
    let answers = engine.eval(
        &query,
        &object("t".into(), below),
        None,
        &Options::default(),
    );
    let error = answers.expect_err("a conflict");
    assert_eq!(error.message, "conflicting rule for data path t/a/1 found");
}

#[test]
fn a_replacement_takes_the_place_of_a_rule() {
    let rules = "default allow := false\nallow if input.admin\nq := 1";
    let data = r#"{"t": {"b": 3}, "w": {"allow": true}}"#;
    let cases = [
        ("p := v if v := allow with data.t.allow as true", "true"),
        (
            "p := v if v := allow with data.t.allow as data.w.allow",
            "true",
        ),
        ("p := allow", "false"),
    ];
    agree(rules, data, "{}", &cases);
    let engine = Engine::load(&[("t.rego", "package t\nallow := false")]).expect("it loads");
    let query = engine
        .query("x = data.t with data.t as data.w")
        .expect("the query loads");
    let data = json::parse(data).expect("the data is JSON");
    let answers = engine.eval(&query, &data, None, &Options::default());
    let want = r#"{"allow": true}"#;
    assert_eq!(answers.expect("no conflict")[0]["x"].to_string(), want);
}

#[test]
fn a_deep_rule_is_looked_for_as_deep_as_the_data_goes() {
    let path = "a.".repeat(20_000) + "b := 1";
    let data = "{\"a\":".repeat(990) + "3" + &"}".repeat(990);
    let data = json::parse(&format!(r#"{{"t": {data}}}"#)).expect("the data is JSON");
    let policy = format!("package t\n{path}\n");
    if let Ok(engine) = Engine::load(&[("t.rego", policy.as_str())]) {
        let query = engine.query("x = data.u").expect("the query loads");
        let answers = engine.eval(&query, &data, None, &Options::default());
        assert_eq!(
            answers.expect_err("a conflict").code,
            EvalCode::DataConflict
        );
    }
}
