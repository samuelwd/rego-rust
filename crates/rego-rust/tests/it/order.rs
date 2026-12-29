//! What is evaluated first within a statement, where an error can show it.
//!
//! The answers are OPA 1.22.2's, with `--disable-indexing`, so that
//! every rule is evaluated in full. An `error` is the conflict of the rule
//! `clash`.

use super::{agree, evaluated};
use rego_rust::{Engine, EvalCode, Options, json};

const DATA: &str = r#"{"e": [], "l": [{"n": 1}, {"n": 2}], "m": {"1": "one", "k": {"z": 1}}}"#;
const INPUT: &str =
    r#"{"one": true, "e": [], "xs": [1, 2], "s": "abc", "k": "admin", "o": {"a": 1}}"#;
const CLASH: &str =
    "clash := input.xs[0]\nclash := input.xs[1] if input.one\nf(a, b) := [a, b]\ng(a) := a if a\n";

/// The calls and rules of a statement come before what it goes through, so
/// an empty list hides no error.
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

/// What comes first ends the statement when it has no value, and an error
/// behind it is not reached.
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

/// `p[i] := input.xs[i]`: what a rule's head reads is a statement behind its
/// body, and may give a variable its value.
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

/// `{"admin": false, input.k: true}`, where `input.k` is `"admin"`.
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

/// The first of two equal keys is kept, with the last value.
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

/// A name in the pattern of a `some … in` stands for no rule.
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

/// In strict mode an error can end an evaluation here where OPA evaluates less:
/// `docs/differences.md`, "Errors and order".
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
        // What ends the rule before the call hides it here too.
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
