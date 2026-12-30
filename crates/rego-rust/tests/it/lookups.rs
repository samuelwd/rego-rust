//! Tests of loops that the engine answers from a lookup table.
//! `rego-rust-bench` compares generated loops with the plain loop and with OPA.
//! These tests cover what a host relies on.

use rego_rust::{Engine, Options, Value, json};

const POLICY: &str = r#"
package t

roles := [b.role | some b in data.bindings; b.user == input.user]

guest := x if x := roles with data.bindings as [{"user": "ann", "role": "guest"}]

part := x if x := roles with data.bindings as array.slice(data.bindings, 0, 40)
"#;

fn data(role: &str) -> Value {
    let bindings: Vec<String> = (0..200)
        .map(|n| {
            let user = if n % 50 == 1 { "ann" } else { "bob" };
            format!(r#"{{"user": "{user}", "role": "{role}-{n}"}}"#)
        })
        .collect();
    let text = format!(r#"{{"bindings": [{}]}}"#, bindings.join(", "));
    json::parse(&text).expect("the data is JSON")
}

fn ask(engine: &Engine, name: &str, data: &Value) -> String {
    let query = engine
        .query(&format!("data.t.{name} = x"))
        .expect("the query loads");
    let input = json::parse(r#"{"user": "ann"}"#).expect("the input is JSON");
    let options = Options::default();
    let results = engine.eval(&query, data, Some(&input), &options);
    results.expect("it evaluates")[0]["x"].to_string()
}

#[test]
fn other_data_never_meets_the_table_of_the_data_before() {
    let engine = Engine::load(&[("t.rego", POLICY)]).expect("the policy loads");
    let (old, new) = (data("old"), data("new"));
    for _ in 0..20 {
        let want = r#"["old-1", "old-51", "old-101", "old-151"]"#;
        assert_eq!(ask(&engine, "roles", &old), want);
    }
    assert!(old.lookup_bytes() > 0);
    assert_eq!(new.lookup_bytes(), 0);
    for _ in 0..20 {
        let want = r#"["new-1", "new-51", "new-101", "new-151"]"#;
        assert_eq!(ask(&engine, "roles", &new), want);
        // A `with` replaces a list that has a table.
        assert_eq!(ask(&engine, "guest", &new), r#"["guest"]"#);
        assert_eq!(ask(&engine, "part", &new), r#"["new-1"]"#);
    }
}

#[test]
fn a_loop_that_stopped_early_makes_a_whole_table() {
    let policy = r#"
        package t
        found if { some n in data.list; n == input.n }
    "#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.found = x").expect("the query loads");
    let list = Value::object(vec![(
        "list".into(),
        Value::array((0..200).map(Value::from).collect()),
    )]);
    let found = |n: i64| {
        let input = Value::object(vec![("n".into(), Value::from(n))]);
        let results = engine.eval(&query, &list, Some(&input), &Options::default());
        !results.expect("it evaluates").is_empty()
    };
    for _ in 0..100 {
        assert!(found(40));
    }
    assert!(found(190) && !found(200));
    assert!(list.lookup_bytes() > 1000);
}

#[test]
fn a_text_long_beside_its_list_is_found_too() {
    let policy = r#"
        package t
        found if { some n in data.list; n == input }
        member if input in data.list
    "#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let long = Value::from("x".repeat(1000));
    let short = (0..40).map(|n| Value::from(format!("text {n}")));
    let list = Value::array(short.chain([long.clone()]).collect());
    let data = Value::object(vec![("list".into(), list)]);
    for name in ["found", "member"] {
        let query = engine
            .query(&format!("data.t.{name} = x"))
            .expect("the query loads");
        for input in [&Value::from("text 39"), &long] {
            for _ in 0..20 {
                let results = engine.eval(&query, &data, Some(input), &Options::default());
                assert_eq!(results.expect("it evaluates").len(), 1);
            }
        }
    }
    assert!(data.lookup_bytes() > 0);
}

#[test]
fn an_input_read_once_gets_no_table() {
    let policy = r#"
        package t
        found if { some group in input.groups; group == "none" }
    "#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.found = x").expect("the query loads");
    let groups: Vec<String> = (0..1000).map(|n| format!("\"g{n}\"")).collect();
    let text = format!(r#"{{"groups": [{}]}}"#, groups.join(", "));
    let input = json::parse(&text).expect("the input is JSON");
    let none = Value::object(Vec::new());
    let results = engine.eval(&query, &none, Some(&input), &Options::default());
    assert!(results.expect("it evaluates").is_empty());
    assert!(input.lookup_bytes() < 1000, "{}", input.lookup_bytes());
}

#[test]
fn the_rule_index_hides_no_error_of_a_lookup() {
    let error = "x.r == clash; x.k == N";
    let none = "x.k == N; x.r == clash";
    let items: Vec<String> = (0..50)
        .map(|n| format!(r#"{{"k": "none {n}", "r": {n}}}"#))
        .collect();
    let input = format!(r#"{{"t": [{}]}}"#, items.join(", "));
    let input = json::parse(&input).expect("the input is JSON");
    for (body, fails) in [(error, true), (none, false)] {
        let mut policy = String::from("package t\nclash := 1 if true\nclash := 2 if true\n");
        for n in 0..5 {
            let body = body.replace('N', &n.to_string());
            policy += &format!("p contains {n} if {{ some x in input.t; {body} }}\n");
        }
        let modules = [("t.rego", policy.as_str())];
        for engine in [Engine::load(&modules), Engine::load_unindexed(&modules)] {
            let engine = engine.expect("the policy loads");
            let query = engine.query("data.t.p = x").expect("the query loads");
            for plain in [false, true] {
                let options = Options::default().with_plain(plain);
                let none = Value::object(Vec::new());
                let results = engine.eval(&query, &none, Some(&input), &options);
                assert_eq!(
                    results.is_err(),
                    fails,
                    "{body} {plain} {:?}",
                    engine.indexes()
                );
            }
        }
    }
}

#[test]
fn a_body_of_very_many_statements_loads_soon() {
    let mut policy = String::from("package t\np if {\n\tsome v in data.list\n");
    for n in 0..20_000 {
        policy += &format!("\tx{n} := v.a{n}\n\tx{n} == input.b\n");
    }
    policy.push('}');
    let start = crate::Clock::start();
    Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let took = start.elapsed().as_secs();
    assert!(took < 20, "{took} s");
}

/// `[1.0]` finds an item of an array and `[1e0]` doesn't, although the numbers
/// are equal. A table for one of them must not be used for the other.
#[test]
fn keys_that_are_equal_numbers_share_no_table() {
    let policy = r#"
        package t
        none := [r.id | some r in data.rows; r.t[1e0] == input.user]
        one := [r.id | some r in data.rows; r.t[1.0] == input.user]
        "#;
    let rows: Vec<String> = (0..200)
        .map(|n| {
            let user = if n % 50 == 1 { "ann" } else { "bob" };
            format!(r#"{{"id": {n}, "t": ["x", "{user}"]}}"#)
        })
        .collect();
    let data = json::parse(&format!(r#"{{"rows": [{}]}}"#, rows.join(", "))).expect("JSON");
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    for _ in 0..20 {
        assert_eq!(ask(&engine, "none", &data), "[]");
    }
    for _ in 0..20 {
        assert_eq!(ask(&engine, "one", &data), "[1, 51, 101, 151]");
    }
}
