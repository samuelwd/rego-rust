//! Examples of the language, each after a page of OPA's documentation.
//! <https://www.openpolicyagent.org/docs/policy-language>

use crate::{answers, p, p_with};
use rego_rust::Options;

#[test]
fn an_error_is_not_lost_when_the_other_side_has_no_value() {
    // The results are those of OPA 1.22.2. It evaluates the left side first,
    // and the list of a loop before the value that its members are compared
    // with.
    let rules = "c := 1 if true\nc := 2 if true\nr contains x if { some x in data.xs; c == 1 }\n";
    for (body, error) in [
        ("[x | some x in r; x == input.gone]", true),
        ("[x | some x in data.xs; c == x.gone]", true),
        ("[x | some x in data.xs; x.gone == c]", false),
        ("[x | some x in data.xs; x.gone = c]", false),
        ("[x | some x in data.xs; x == c]", true),
        ("[x | some x in input.xs; x == c]", false),
    ] {
        let answer = answers(
            &format!("{rules}p := {body}"),
            r#"{"xs": []}"#,
            &Options::default(),
        );
        assert_eq!(answer.is_err(), error, "{body}: {answer:?}");
    }
}

#[test]
fn an_undefined_rule_is_not_false() {
    assert_eq!(p("p if false"), "undefined");
    assert_eq!(p("p := false"), "false");
    assert_eq!(p("default p := false\np if input.missing"), "false");
}

#[test]
fn not_holds_for_false_and_for_undefined() {
    assert_eq!(p("p if not input.missing"), "true");
    assert_eq!(p("p if not q\nq := false"), "true");
    assert_eq!(p("p if not q\nq := null"), "undefined");
}

#[test]
fn statements_run_in_the_order_their_variables_need() {
    assert_eq!(p("p := z if { z = y + 1; y = x + 1; x = 1 }"), "3");
}

#[test]
fn else_is_tried_in_order() {
    let policy = "p := 1 if input.n > 10 else := 2 if input.n > 5 else := 3";
    assert_eq!(p_with(policy, r#"{"n": 11}"#), "1");
    assert_eq!(p_with(policy, r#"{"n": 6}"#), "2");
    assert_eq!(p_with(policy, r#"{"n": 1}"#), "3");
}

#[test]
fn partial_rules_add_up() {
    assert_eq!(p("p contains 2\np contains 1\np contains 2.0"), "{1, 2}");
    assert_eq!(p("p.a.b := 1\np.a.c := 2"), r#"{"a": {"b": 1, "c": 2}}"#);
    assert_eq!(p("p[x].n := y if some x, y in input.o"), "{}");
}

#[test]
fn comprehensions_every_and_some() {
    assert_eq!(
        p("p := [y | some x in data.xs; x > 1; y := x * 2]"),
        "[4, 6]"
    );
    assert_eq!(
        p("p := {v: k | some k, v in data.users}"),
        r#"{"admin": "ann", "dev": "bob"}"#
    );
    assert_eq!(p("p if every x in data.xs { x > 0 }"), "true");
    assert_eq!(p("p if every x in [] { x > 0 }"), "true");
    assert_eq!(p("p if every x in input.missing { x > 0 }"), "undefined");
}

#[test]
fn unification_goes_both_ways() {
    assert_eq!(
        p("p := [x, y] if [x, 2, {\"a\": y}] = [1, 2, {\"a\": 3}]"),
        "[1, 3]"
    );
    assert_eq!(
        p_with("p if [1, 2] = input.a", r#"{"a": [1]}"#),
        "undefined"
    );
}

#[test]
fn functions_match_their_arguments() {
    let policy = "f(\"a\", x) := x\nf(\"b\", x) := x * 10\np := [f(\"a\", 1), f(\"b\", 1)]";
    assert_eq!(p(policy), "[1, 10]");
    assert_eq!(
        p("default f(_) := 0\nf(x) := 1 if x > 5\np := [f(1), f(6)]"),
        "[0, 1]"
    );
}

#[test]
fn with_changes_the_world_for_one_statement() {
    assert_eq!(
        p("p := [a, b] if { a := q with input.n as 5; b := input.n }\nq := input.n + 1"),
        "undefined"
    );
    let policy = "p := [a, b] if { a := q with input.n as 5; b := q }\nq := input.n + 1";
    assert_eq!(p_with(policy, r#"{"n": 1}"#), "[6, 2]");
    assert_eq!(p("p := x if x := count(\"abc\") with count as 7"), "7");
    assert_eq!(
        p("f(_) := 9\np := x if x := count(\"abc\") with count as f"),
        "9"
    );
}

#[test]
fn a_number_in_a_path_into_data_is_a_key_there_alone() {
    assert_eq!(p("p := data.n[2]"), r#""two""#);
    assert_eq!(p("p := x[2] if x := data.n"), "undefined");
}

#[test]
fn numbers_keep_their_digits() {
    assert_eq!(p("p := 12345678901234567890 + 1"), "12345678901234567891");
    assert_eq!(p("p := 1.50"), "1.50");
    assert_eq!(p("p if 0.1 + 0.2 == 0.3"), "true");
}

#[test]
fn a_string_holds_expressions() {
    assert_eq!(
        p(r#"p := $"{1 + 1} of {input.missing}""#),
        r#""2 of <undefined>""#
    );
}

#[test]
fn a_rule_index_changes_no_answer() {
    let mut policy = String::from("p contains \"all\" if input.n > 0\n");
    for i in 0..20 {
        policy += &format!(
            "p contains {i} if {{ input.role == \"r{}\"; input.n > {i} }}\n",
            i % 3
        );
    }
    assert_eq!(
        p_with(&policy, r#"{"role": "r1", "n": 8}"#),
        r#"{1, 4, 7, "all"}"#
    );
    assert_eq!(p_with(&policy, r#"{"role": "none", "n": 8}"#), r#"{"all"}"#);
    assert_eq!(p_with(&policy, r#"{"n": 8}"#), r#"{"all"}"#);
}

/// The expected results are those of OPA 1.22.2. When OPA checks for unsafe
/// variables, an object pattern gets no values from a comprehension on its
/// right. But OPA accepts the statement if the comprehension reads a variable
/// of the same body and only the head uses the result.
#[test]
fn an_object_pattern_takes_its_values_from_a_comprehension() {
    const INPUT: &str = r#"{"x": {"name": "bob"}, "y": {"name": "bob", "z": 1}, "xs": [{"name": "a"}, {"name": "b"}]}"#;
    let of = |key: &str, rest: &str| {
        format!(
            "p := n if {{ x := input.{key}; {{\"name\": n}} := {{k: v | some k, v in x}}{rest} }}"
        )
    };
    for (policy, want) in [
        (of("x", ""), "\"bob\""),
        // An object with another key, and one with only `name`.
        (of("y", ""), "undefined"),
        (of("xs[0]", ""), "\"a\""),
        // The next statement compares the value of `n`.
        (of("x", "; n = \"bob\""), "\"bob\""),
        (of("x", "; n = \"eve\""), "undefined"),
        (of("x", "; {\"name\": n} = {k: \"eve\" | some k, _ in x}"), "undefined"),
        // A later statement gives the comprehension the value of `x`.
        (
            "p := n if { {\"name\": n} = {k: v | some k, v in x}; x = input.x }".into(),
            "\"bob\"",
        ),
        (
            "p := {n | some x in input.xs; {\"name\": n} = {k: v | some k, v in x}}".into(),
            "{\"a\", \"b\"}",
        ),
        (
            "p if { every o in input.xs { x := o; {\"name\": n} = {k: v | some k, v in x} } }".into(),
            "true",
        ),
        (
            "p := [n, z] if { x := input.y; {\"name\": n, \"z\": z} = {k: v | some k, v in x} }".into(),
            "[\"bob\", 1]",
        ),
        // A comprehension that contains another such statement.
        (
            "p := n if { x := input.x; {\"name\": n} = {k: v | y := x; k := \"name\"; {\"name\": v} = {j: u | some j, u in y}} }".into(),
            "\"bob\"",
        ),
    ] {
        assert_eq!(p_with(&policy, INPUT), want, "{policy}");
    }
}
