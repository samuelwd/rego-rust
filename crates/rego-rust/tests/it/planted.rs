//! Tests for faults that were planted on purpose and that no other test
//! detected (`docs/testing.md`, "Planted faults"). The expected results are
//! those of OPA 1.22.2, unless the test says that this engine differs. More
//! cases that OPA's own cases don't cover are in `cases/ours`, in the files
//! that start with `RR-planted`.

use crate::{agree, p_with, refusal};
use rego_rust::{Engine, EvalCode, Options, Value};

#[test]
fn not_takes_all_statements_in_its_braces() {
    for (input, held) in [
        (r#"{"a": true, "b": true}"#, "undefined"),
        (r#"{"a": true, "b": false}"#, "true"),
        (r#"{"a": false, "b": true}"#, "true"),
    ] {
        let rule = "p if { not { input.a; input.b } }";
        agree("import rego.v2", "{}", input, &[(rule, held)]);
        agree("import future.keywords.not", "{}", input, &[(rule, held)]);
    }
}

#[test]
fn and_binds_tighter_than_or() {
    let rules = [
        ("p if input.yes or input.yes and input.no", "true"),
        ("p if input.no and input.yes or input.yes", "true"),
        ("p if (input.yes or input.yes) and input.no", "undefined"),
    ];
    agree(
        "import rego.v2",
        "{}",
        r#"{"yes": true, "no": false}"#,
        &rules,
    );
}

#[test]
fn every_does_not_hold_over_what_has_no_members() {
    for input in ["7", "\"abc\"", "true", "null"] {
        let rules = [("p if { every x in input { x != 0 } }", "undefined")];
        agree("", "{}", input, &rules);
    }
}

#[test]
fn an_object_rule_gives_every_key_once() {
    let input = r#"{"k": "a", "ks": ["b", "c"], "js": ["x", "y"], "pairs": [["a", 1], ["a", 2]]}"#;
    let rules = [
        ("p[k] := 1 if some k in input.ks", r#"{"b": 1, "c": 1}"#),
        (
            "p[input.k] := 1\np[k] := 1 if some k in input.ks",
            r#"{"a": 1, "b": 1, "c": 1}"#,
        ),
        (
            "p[k][j] if { some k in input.ks; some j in input.js }",
            r#"{"b": {"x": true, "y": true}, "c": {"x": true, "y": true}}"#,
        ),
        // Two values for one key.
        ("p[k] := v if some [k, v] in input.pairs", "error"),
        (
            "default p := false\np if d.a == 1\nd[k] := v if some [k, v] in input.pairs",
            "error",
        ),
    ];
    agree("", "{}", input, &rules);
}

#[test]
fn a_rule_has_another_value_below_a_with() {
    let rules = [
        (
            "p := [a, b] if { a := q; b := q with input.n as 2 }",
            "[1, 2]",
        ),
        (
            "p := [a, b] if { a := q with input.n as 2; b := q }",
            "[2, 1]",
        ),
        (
            "p := [a, b, c] if { a := q; b := q with input.n as 2; c := q }",
            "[1, 2, 1]",
        ),
    ];
    agree("q := input.n", "{}", r#"{"n": 1}"#, &rules);
}

/// The function that replaces `count` calls the original `count`.
#[test]
fn a_replacement_does_not_call_itself() {
    let rules = [("p := x if x := count([1]) with count as more", "2")];
    agree("more(x) := count(x) + 1", "{}", "{}", &rules);
}

#[test]
fn rules_and_data_below_one_name_are_gone_through_together() {
    let rules = [
        ("p := [k | some k, _ in data.t.s]", r#"["a", "z"]"#),
        ("p := [k | data.t.s[k]]", r#"["a", "z"]"#),
        (
            "p := {[k, j] | data.t.s[k][j]}",
            r#"{["a", "b"], ["a", "c"], ["z", "y"]}"#,
        ),
        ("p if { some k; data.t.s[k].c }", "true"),
    ];
    let data = r#"{"t": {"s": {"a": {"b": 1}, "z": {"y": 2}}}}"#;
    agree("s.a.c := 1", data, "{}", &rules);
}

/// Both sides of the comparison come from the same step of the loop.
#[test]
fn a_member_is_compared_with_its_own_place() {
    let rules = [
        ("p := [i | some i, x in input.l; x == i]", "[0, 2]"),
        (
            "p := [x | some i; x := input.l[i]; input.l[i] == x]",
            "[0, 7, 2]",
        ),
    ];
    agree("", "{}", r#"{"l": [0, 7, 2]}"#, &rules);
}

#[test]
fn a_graph_is_followed_to_its_end() {
    let graph = r#"{"a": ["b"], "b": ["c"], "c": ["d"], "d": ["e"], "e": ["a"], "f": ["a"]}"#;
    let rule = r#"p := graph.reachable(input, {"a"})"#;
    assert_eq!(p_with(rule, graph), r#"{"a", "b", "c", "d", "e"}"#);
}

/// U+FFFD in a glob must not match an invalid byte. OPA returns `false`, and
/// this engine ends the evaluation because it doesn't support such a glob
/// (`docs/differences.md`).
#[test]
fn a_glob_with_a_replacement_character_does_not_match_a_bad_byte() {
    let rule = r#"p := glob.match("a\ufffd*", ["x"], base64.decode("Yf9i"))"#;
    agree("", "{}", "{}", &[(rule, "error")]);
}

#[test]
fn names_declared_twice_or_used_too_soon_are_refused() {
    for (policy, why) in [
        (
            "f(role) := true if { role := \"admin\" }",
            "arg role redeclared",
        ),
        ("p if { x := 1; x := 1 }", "var x assigned above"),
        ("p := x if { x := input.a; x := 5 }", "var x assigned above"),
        ("x := 1\np if { x == 1; x := 2 }", "var x referenced above"),
        ("f(x) := 1\nf(x, y) := 2\np := f(1)", "conflicting rules"),
    ] {
        let refused = refusal(policy);
        assert!(refused.contains(why), "{policy}: {refused}");
    }
}

#[test]
fn text_that_runs_together_is_refused() {
    for (policy, why) in [
        ("p if { input.a input.b }", "rego_parse_error"),
        ("p if { input.a not input.b }", "rego_parse_error"),
        ("p if { input.n == 1a }", "illegal number format"),
        ("p := [x | x := 1a]\na := 5", "illegal number format"),
    ] {
        let refused = refusal(policy);
        assert!(refused.contains(why), "{policy}: {refused}");
    }
}

/// See `docs/differences.md`.
#[test]
fn a_with_that_would_hide_another_is_refused() {
    let refused = refusal(
        "import rego.v2\nq if input.a\n\
         p if { (q and true with input.a as false) with input.a as true }",
    );
    assert!(refused.contains("rego_parse_error"), "{refused}");
    assert!(refused.contains("`with`"), "{refused}");
}

/// OPA has no such limit. Here a value can have 1,000 levels, whether it is
/// input or created by the policy.
#[test]
fn neither_an_input_nor_a_made_value_nests_too_deep() {
    let nested =
        |levels: usize| (0..levels).fold(Value::from(1), |inner, _| Value::array(vec![inner]));
    let ends = |rule: &str, input: &Value| {
        let engine = Engine::load(&[("t.rego", &format!("package t\n{rule}"))]);
        let engine = engine.expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let ended = engine.eval(&query, &Value::null(), Some(input), &Options::default());
        ended.map(|all| all.len()).map_err(|error| error.code)
    };
    assert_eq!(ends("p := 1", &nested(1000)), Ok(1));
    assert_eq!(ends("p := 1", &nested(1001)), Err(EvalCode::Depth));
    assert_eq!(ends("p := [input]", &nested(999)), Ok(1));
    assert_eq!(ends("p := [input]", &nested(1000)), Err(EvalCode::Depth));
    assert_eq!(
        ends("p := count([input])", &nested(1000)),
        Err(EvalCode::Depth)
    );
}

/// RFC 6902, section 4.4: a value can't be moved to a place inside itself.
#[test]
fn json_patch_moves_nothing_into_itself() {
    let policy = r#"p := json.patch([1, [2]], [{"op": "move", "from": "/0", "path": "/0/0"}])"#;
    let error = crate::answers(policy, "{}", &rego_rust::Options::default()).expect_err(policy);
    assert_eq!(error.code, rego_rust::EvalCode::Internal);
}
