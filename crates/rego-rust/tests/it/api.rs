//! Tests of the public API.

use crate::empty;
use rego_rust::{
    Engine, EvalCode, Host, LoadCode, Number, Options, ParseCode, ParseError, Query, Value,
    ValueRef, json, parse_yaml,
};
use std::thread;

#[test]
fn one_engine_serves_many_threads() {
    let engine = Engine::load(&[(
        "a.rego",
        "package a\np := input.n * 2 if regex.match(`^x+$`, input.s)",
    )])
    .expect("the policy loads");
    let query = engine.query("data.a.p = x").expect("the query loads");
    thread::scope(|scope| {
        for n in 0..8 {
            let (engine, query) = (&engine, &query);
            scope.spawn(move || {
                let input = json::parse(&format!(r#"{{"n": {n}, "s": "xx"}}"#)).expect("JSON");
                for _ in 0..100 {
                    let results = engine.eval(query, &empty(), Some(&input), &Options::default());
                    assert_eq!(results.expect("it evaluates")[0]["x"], Value::from(n * 2));
                }
            });
        }
    });
}

#[test]
fn a_query_gives_every_way_it_holds() {
    let engine = Engine::load(&[]).expect("no modules is a policy");
    let query = engine
        .query("some x in [3, 1, 2]; x > 1; y := x + 1")
        .expect("the query loads");
    let results = engine
        .eval(&query, &empty(), None, &Options::default())
        .expect("it evaluates");
    let ys: Vec<String> = results.iter().map(|r| r["y"].to_string()).collect();
    assert_eq!(ys, ["4", "3"]);
}

#[test]
fn no_input_is_undefined_and_null_is_not() {
    let engine = Engine::load(&[]).expect("no modules is a policy");
    let query = engine.query("x = input").expect("the query loads");
    let eval = |input| {
        engine
            .eval(&query, &empty(), input, &Options::default())
            .expect("it evaluates")
    };
    assert!(eval(None).is_empty());
    assert_eq!(eval(Some(&Value::null()))[0]["x"], Value::null());
}

#[test]
fn an_error_says_where() {
    let error = Engine::load(&[("a.rego", "package a\n\np := x")]).expect_err("x is unsafe");
    assert_eq!(error.code, LoadCode::UnsafeVar);
    assert_eq!(
        (error.location.file.as_ref(), error.location.row),
        ("a.rego", 3)
    );
}

#[test]
fn a_value_that_nests_too_deep_is_refused() {
    let mut deep = Value::from(1);
    for _ in 0..2000 {
        deep = Value::array(vec![deep]);
    }
    let engine = Engine::load(&[]).expect("no modules is a policy");
    let query = engine.query("x = data").expect("the query loads");
    let error = engine
        .eval(&query, &deep, None, &Options::default())
        .expect_err("too deep");
    assert_eq!(error.code.as_str(), "depth_exceeded");
}

#[test]
fn a_query_belongs_to_its_engine() {
    let one = Engine::load(&[("a.rego", "package a\np := 1\nq := 2")]).expect("the policy loads");
    let other = Engine::load(&[]).expect("no modules is a policy");
    let query = one.query("data.a.q = x").expect("the query loads");
    let error = other
        .eval(&query, &empty(), None, &Options::default())
        .expect_err("not its own");
    assert_eq!(error.code, EvalCode::WrongEngine);
    assert_eq!(error.code.as_str(), "wrong_engine");
}

/// A service shares an engine between its threads, and may log it with `Debug`.
#[test]
fn an_engine_crosses_threads_and_prints_no_policy() {
    fn crosses<T: Send + Sync + 'static>() {}
    crosses::<Engine>();
    crosses::<Query>();
    crosses::<Value>();
    crosses::<Options>();
    crosses::<Host>();
    let engine = Engine::load(&[("a.rego", "package a\np := \"hunter2\"")]).expect("it loads");
    let query = engine.query("x = data.a.p; x != \"hunter3\"");
    let shown = format!("{engine:?} {:?}", query.expect("the query loads"));
    assert_eq!(shown, "Engine { .. } Query { .. }");
}

#[test]
fn a_document_that_is_refused_says_why() {
    let code = |read: Result<Value, ParseError>| read.expect_err("it is refused").code;
    assert_eq!(code(json::parse("{")), ParseCode::Invalid);
    assert_eq!(code(json::parse(&"[".repeat(2_000))), ParseCode::Depth);
    assert_eq!(code(parse_yaml("a: [")), ParseCode::Invalid);
    assert_eq!(code(parse_yaml(&"[".repeat(2_000))), ParseCode::Depth);
    let bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n".to_string()
        + &('b'..='j')
            .zip('a'..)
            .map(|(to, from)| format!("{to}: &{to} [{}]\n", vec![format!("*{from}"); 9].join(", ")))
            .collect::<String>();
    // OPA also rejects this YAML text, because it has too many aliases. The
    // JSON number is 0 in OPA, but this parser refuses it.
    assert_eq!(code(parse_yaml(&bomb)), ParseCode::Invalid);
    assert_eq!(code(json::parse("1e-2147483647")), ParseCode::Size);
    let error = json::parse("{").expect_err("it is no JSON").to_string();
    assert!(error.starts_with("invalid_document: "), "{error}");
}

/// The parser needs more stack for each level, and must also work on a thread
/// with a small stack.
#[test]
fn a_document_is_read_as_deep_as_a_value_may_nest() {
    let read = || {
        for (open, close) in [("[", "]"), ("{\"a\": ", "}")] {
            let text = |levels: usize| format!("{}1{}", open.repeat(levels), close.repeat(levels));
            let value = json::parse(&text(1_000)).expect("1,000 levels");
            assert_eq!(json::to_json(&value).replace(':', ": "), text(1_000));
            let error = json::parse(&text(1_001)).expect_err("one more");
            assert_eq!(error.code, ParseCode::Depth);
        }
        assert!(json::parse(&format!("{}{}", "[".repeat(1_001), "]".repeat(1_001))).is_err());
        assert!(json::parse(&format!("{}{{}}{}", "[".repeat(1_000), "]".repeat(1_000))).is_err());
        assert!(json::parse(&format!("{}1.5{}", "[".repeat(1_000), "]".repeat(1_000))).is_ok());
    };
    let small = thread::Builder::new().stack_size(512 * 1024);
    small
        .spawn(read)
        .expect("a thread")
        .join()
        .expect("it reads all");
}

#[test]
fn half_a_surrogate_pair_is_read_as_go_reads_it() {
    let read = |text: &str| json::parse(text).map(|value| value.to_string());
    let (half, whole) = (r#"["\ud800", 1E2, "\\ud800"]"#, r#""\ud83d\ude00""#);
    assert_eq!(read(half).as_deref(), Ok(r#"["�", 1E2, "\\ud800"]"#));
    assert_eq!(read(whole).as_deref(), Ok("\"😀\""));
    assert!(read(r#"["\ud800""#).is_err());
}

/// Covers a small object and a large one, because small objects are sorted in
/// another way at first.
#[test]
fn an_object_keeps_a_name_once_with_its_last_value() {
    for more in [0, 20] {
        let names: String = (0..more).map(|n| format!(r#", "z{n:02}": 0"#)).collect();
        let text = format!(r#"{{"c": 1, "a": 2, "c": 3, "b": 4, "a": 5, "c": 6{names}}}"#);
        let sorted = format!(r#"{{"a": 5, "b": 4, "c": 6{names}}}"#);
        let value = json::parse(&text).map(|value| value.to_string());
        assert_eq!(value.as_deref(), Ok(sorted.as_str()));
    }
    let key = |text: &str| json::parse(text).expect("a number");
    let pairs = [("1.0", "1"), ("0", "2"), ("1", "3")];
    let object = Value::object(pairs.iter().map(|(k, v)| (key(k), key(v))).collect());
    assert_eq!(object.to_string(), "{0: 2, 1.0: 3}");
}

#[test]
fn a_value_is_looked_into_by_its_kind() {
    let value = json::parse(r#"{"b": [1, 2.50], "a": null, "c": true}"#).expect("JSON");
    let ValueRef::Object(entries) = value.view() else {
        panic!("it is an object");
    };
    assert_eq!(entries.len(), 3);
    let keys: Vec<_> = entries
        .map(|(key, _)| key.as_str().expect("text"))
        .collect();
    assert_eq!(keys, ["a", "b", "c"]);
    let items = value.get_str("b").and_then(Value::items).expect("an array");
    assert!(matches!(items[0].view(), ValueRef::Number(n) if n.to_i64() == Some(1)));
    assert_eq!(items[1].as_number().map(Number::to_f64), Some(2.5));
    assert_eq!(items[1].to_string(), "2.50");
    assert!(value.get_str("a").is_some_and(Value::is_null));
    assert_eq!(value.get_str("c").and_then(Value::as_bool), Some(true));
    // The value of one type is never converted to another type.
    assert_eq!(value.as_str(), None);
    assert_eq!(items[0].as_bool(), None);
    assert_eq!(
        format!("{value:?}"),
        r#"{"a": null, "b": [1, 2.50], "c": true}"#
    );
}

/// Tests that a nested body in a query can declare a name again, as OPA allows.
#[test]
fn a_nested_body_in_a_query_can_redeclare_a_name() {
    let engine = Engine::load(&[]).expect("no policies load");
    for (text, answer) in [
        ("x := 1; y := [x | x := 2]", "[2]"),
        ("x := 1; y := [z | some x in [2]; z := x]", "[2]"),
        ("x := 1; y := {k: x | some k, x in [5]}", r#"{"0":5}"#),
        ("x := 1; y := [z | z := [x | x := 3]]", "[[3]]"),
    ] {
        let query = engine.query(text).expect("the query loads");
        let results = engine
            .eval(&query, &Value::object(vec![]), None, &Options::default())
            .expect("the query is evaluated");
        assert_eq!(results.len(), 1, "{text}");
        let value = |name: &str| results[0].get(name).map(rego_rust::json::to_json);
        assert_eq!(value("x").as_deref(), Some("1"), "{text}");
        assert_eq!(value("y").as_deref(), Some(answer), "{text}");
    }
}
