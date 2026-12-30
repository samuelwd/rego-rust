//! Tests the order of evaluation within a statement, in cases where an error
//! shows it.
//!
//! The expected results are those of OPA 1.22.2 with `--disable-indexing`, so
//! that the index skips no rule. With the rules in `CLASH`, `error` stands for
//! the conflict of the rule `clash`.

use super::{agree, evaluated};
use rego_rust::{Engine, EvalCode, Options, json};

const DATA: &str = r#"{"e": [], "l": [{"n": 1}, {"n": 2}], "m": {"1": "one", "k": {"z": 1}}}"#;
const INPUT: &str =
    r#"{"one": true, "e": [], "xs": [1, 2], "s": "abc", "k": "admin", "o": {"a": 1}}"#;
const CLASH: &str =
    "clash := input.xs[0]\nclash := input.xs[1] if input.one\nf(a, b) := [a, b]\ng(a) := a if a\n";

/// If a statement evaluates `clash` before it iterates over an empty list, the
/// conflict ends the evaluation. The empty list doesn't hide the error.
#[test]
fn an_empty_list_hides_no_error() {
    agree(
        CLASH,
        DATA,
        INPUT,
        &[
            (
                "default p := \"allow\"\np := \"deny\" if clash >= data.e[_].n",
                "error",
            ),
            (
                "default p := \"allow\"\np := \"deny\" if clash == data.e[_]",
                "error",
            ),
            (
                "default p := \"allow\"\np := \"deny\" if clash = data.e[_]",
                "error",
            ),
            ("p if f(clash, input.e[_])", "error"),
            ("p if clash + input.e[_] > 0", "error"),
            ("p if [clash, input.e[_]]", "error"),
            ("p if { x := {input.e[_], clash}; x }", "error"),
            ("p if {\"a\": clash, \"b\": input.e[_]}", "error"),
            ("p if data.e[_][clash]", "error"),
            ("p if input.zz[clash]", "error"),
            ("p if data.m[clash][input.e[_]]", "error"),
            ("p if [1, clash] = [2, 3]", "error"),
            ("p if { [x, clash] = input.e; x }", "error"),
            ("p if clash in input.e", "error"),
            ("p if data.l[clash].n == input.e[_]", "error"),
            ("p if f(1, clash) == input.e[_]", "error"),
            ("p if not f(clash, input.zz)", "error"),
            ("p if every x in [clash, input.zz] { x }", "error"),
            ("p if input.zz with input.q as clash", "error"),
            ("p := 1 if clash == input.e[_]\nelse := 2", "error"),
            ("p := count([x | x := clash + input.e[_]])", "error"),
            ("p contains f(clash, input.e[_])", "error"),
            ("p[clash] := input.e[_]", "error"),
        ],
    );
}

/// If the first part of a statement has no value, the statement ends, and an
/// error in a later part doesn't occur.
#[test]
fn what_has_no_value_ends_the_statement_first() {
    agree(
        CLASH,
        DATA,
        INPUT,
        &[
            ("default p := 0\np := 1 if data.e[_] = clash", "0"),
            (
                "default p := 0\np := 1 if { x := {input.zz: clash}; x }",
                "0",
            ),
            ("default p := 0\np := 1 if [input.zz, clash]", "0"),
            ("default p := 0\np := 1 if input.e[_] == clash", "0"),
            ("default p := 0\np := 1 if f(input.e[_], clash)", "0"),
            ("default p := 0\np := 1 if g(input.zz) == clash", "0"),
            ("default p := 0\np := 1 if { input.e[_]; clash }", "0"),
            ("default p := 0\np := 1 if [input.zz, clash] = [1, 2]", "0"),
            ("p := count([x | input.e[_]; x := clash])", "0"),
            (
                "default p := 0\np := 1 if { some q, input.e[_] in clash; q }",
                "0",
            ),
            ("p if { {1: clash, 1: 2} == {1: 2} }", "true"),
        ],
    );
}

/// In `p[i] := input.xs[i]`, the references in the head act as a statement
/// after the body, and can give a variable its value.
#[test]
fn a_head_gives_its_variables_values() {
    agree(
        CLASH,
        DATA,
        INPUT,
        &[
            ("p[i] := input.xs[i]", "{0: 1, 1: 2}"),
            ("p contains data.l[_].n", "{1, 2}"),
            ("p contains [i, input.xs[i]]", "{[0, 1], [1, 2]}"),
            ("p[i].x := input.xs[i]", "{0: {\"x\": 1}, 1: {\"x\": 2}}"),
            ("p[i][j] := data.l[i][j]", "{0: {\"n\": 1}, 1: {\"n\": 2}}"),
            ("p := {i: input.xs[i] | true}", "{0: 1, 1: 2}"),
            ("p := [input.xs[i] | i > 0]", "[2]"),
            ("p := [i, input.xs[i]] if i == 0", "[0, 1]"),
            ("p[input.o[k]] := k", "{1: \"a\"}"),
        ],
    );
}

/// Tests `{"admin": false, input.k: true}`, where `input.k` is `"admin"`.
#[test]
fn a_computed_key_replaces_no_other() {
    let engine = Engine::load(&[(
        "t.rego",
        "package t
whole := {\"admin\": false, input.k: true}
one if { x := {\"admin\": false, input.k: true}; x.admin }
two := {input.k: 1, input.j: 2}
same := {input.k: 1, input.j: 1}
written := {input.k: 1, \"a\": 2, \"a\": 3}",
    )])
    .expect("it loads");
    let options = Options::default();
    let data = super::empty();
    let ask = |rule: &str, input: &str| {
        let input = json::parse(input).expect("the input is JSON");
        evaluated(&engine, rule, &data, Some(&input), &options)
    };
    let twice = r#"{"k": "admin", "j": "admin"}"#;
    assert_eq!(ask("whole", twice), "error");
    assert_eq!(ask("one", twice), "error");
    assert_eq!(ask("two", twice), "error");
    assert_eq!(ask("same", twice), "{\"admin\": 1}");
    assert_eq!(ask("written", twice), "{\"a\": 3, \"admin\": 1}");
    let once = r#"{"k": "a", "j": "b"}"#;
    assert_eq!(ask("whole", once), "{\"a\": true, \"admin\": false}");
    assert_eq!(ask("two", once), "{\"a\": 1, \"b\": 2}");
    assert_eq!(ask("written", once), "error");
}

/// If two keys are equal before the evaluation, the first key and the last
/// value are kept. Keys that only become equal during the evaluation can
/// conflict.
#[test]
fn a_key_written_twice() {
    agree(
        "",
        "{}",
        INPUT,
        &[
            ("p := {1: \"a\", 1.0: \"b\"}", "{1: \"b\"}"),
            ("p := {1.0: \"a\", 1: \"b\"}", "{1.0: \"b\"}"),
            ("p := {input.s: 1, input.s: 2}", "{\"abc\": 2}"),
        ],
    );
}

/// A name in the pattern of `some … in` doesn't refer to a rule.
#[test]
fn the_pattern_of_some_names_no_rule() {
    agree(
        "k := 1\nr := \"a\"\n",
        DATA,
        INPUT,
        &[
            ("p := [q | some q, input.xs[k] in [2, 1]]", "[1, 0]"),
            ("p := [k | some input.xs[k] in [2, 1]]", "[0, 1]"),
            (
                "p := [x | some [input.xs[k], x] in [[1, 7], [2, 8]]]",
                "[7, 8]",
            ),
        ],
    );
}

/// In strict mode, an error can end an evaluation here in cases where OPA
/// evaluates less (`docs/differences.md`, "Errors and order").
#[test]
fn an_error_that_opa_can_pass_over() {
    let options = Options::default().with_strict(true);
    for (policy, expected) in [
        ("p if { to_number(input.s) > 0; input.k == 1 }", None),
        ("p if to_number(input.s) > input.missing", None),
        ("p[input.missing] := 1 if to_number(input.s) > 0", None),
        (
            "r contains \"admin\" if to_number(input.s) > 0\np if not r.other",
            None,
        ),
        // If an earlier statement ends the rule before the call, the error
        // doesn't occur here either.
        ("p if { input.k == 1; to_number(input.s) > 0 }", Some(0)),
        (
            "p if { some x in [\"1\", \"x\"]; to_number(x) > 0 }",
            Some(1),
        ),
    ] {
        let module = format!("package t\n{policy}");
        let engine = Engine::load(&[("t.rego", &module)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let input = json::parse(INPUT).expect("the input is JSON");
        let empty = json::parse("{}").expect("it is JSON");
        let found = engine.eval(&query, &empty, Some(&input), &options);
        match expected {
            Some(count) => assert_eq!(found.expect(policy).len(), count, "{policy}"),
            None => assert_eq!(found.expect_err(policy).code, EvalCode::Builtin, "{policy}"),
        }
    }
}
