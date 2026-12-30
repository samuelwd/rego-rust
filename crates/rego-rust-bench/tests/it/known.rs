//! Checks that the comparisons with OPA accept exactly the differences that are
//! known, and no others.

use rego_rust::{Engine, Value};
use rego_rust_bench::known;

/// Returns whether the engine's error for a query is a known difference. The
/// result must be the same with only the query's text, and with a policy before
/// it.
fn declared_after(query: &str) -> bool {
    let engine = Engine::load(&[("a.rego", "package a\n\np := 1")]).unwrap();
    let error = engine.query(query).unwrap_err();
    let after_policy = format!("package a\n\np := 1\nquery: {query}");
    let known = known::declared_after(&error, query);
    assert_eq!(known, known::declared_after(&error, &after_policy));
    known
}

#[test]
fn a_variable_is_known_only_if_a_later_some_declares_it_around_its_use() {
    let used = "[1 | input.a with input as x.b]; some x in [input.c]";
    assert!(declared_after(used));
    assert!(declared_after(
        "every x in {} { [1] with input as y.a; x }; some y in [input.c]"
    ));
    // The variable is declared by no `some`, only used in the `some`, or
    // declared by a `some` in an inner body.
    assert!(!declared_after("[1 | input.a with input as x.b]; input.c"));
    assert!(!declared_after(
        "[1 | input.a with input as x.b]; some y in [x]"
    ));
    assert!(!declared_after(
        "[1 | input.a with input as x.b; [2 | some x in [1]]]"
    ));
}

#[test]
fn a_function_is_known_to_be_missed_only_if_the_policy_has_it() {
    let missed = |message: &str| [("rego_type_error".to_owned(), message.to_owned())];
    let known = |errors: &[_]| known::call_before_in(errors, |name| name == "f");
    assert!(known(&missed("undefined function f")));
    assert!(!known(&missed("undefined function g")));
    assert!(!known(&missed("match error")));
    assert!(!known(
        &[missed("undefined function f"), missed("match error")].concat()
    ));
    assert!(!known(&[]));
}

#[test]
fn input_and_data_are_known_only_in_a_key_before_in() {
    let known = |policy: &str| {
        let policy = format!("package a\n\n{policy}");
        let error = Engine::load(&[("a.rego", &policy)]).unwrap_err();
        known::root_before_in(&error.message, &policy)
    };
    assert!(known("p if some data.b[_][input.n] in data.c"));
    assert!(known(
        "p if {\n\tsome data.b[_][input.n] in data.c\n\tdata.d with input.o as 5\n}"
    ));
    assert!(known("p if some input.b[_][data.n] in input.c"));
    // The same message for another reason, and another message.
    assert!(!known("p if {\n\tsome x in data.c\n\tx with x as 5\n}"));
    assert!(!known(
        "p if {\n\tsome data.b[input.n] in data.c\n}\n\np := }"
    ));
}

#[test]
fn an_exponent_is_known_only_if_it_is_long_and_ended_the_evaluation() {
    let ended = Value::from("ends with size_exceeded: a number's exponent is too large");
    let call = r#"to_number("1e9223372036854775806")"#;
    assert!(known::extreme_exponent(call, Some(&ended)));
    assert!(!known::extreme_exponent(
        r#"to_number("1e400")"#,
        Some(&ended)
    ));
    assert!(!known::extreme_exponent(call, Some(&Value::from("1"))));
    assert!(!known::extreme_exponent(call, None));
}

#[test]
fn a_listed_policy_is_known_by_its_whole_text() {
    let text = include_str!("../../src/known.txt");
    let all: Vec<&str> = text.split("---\n").skip(1).collect();
    assert!(!all.is_empty());
    for one in all {
        assert!(known::listed(one));
        assert!(!known::listed(&one.replacen(":=", "=", 1)));
    }
    assert!(!known::listed("package t\n"));
}
