//! Tests which documents exist if no rule defines a value. A document that
//! exists without a rule can grant access by accident, for example in `p if
//! grants[input.user]`. The expected results are those of OPA 1.22.2.

use crate::{agree, empty, evaluated};
use rego_rust::{Engine, Options};

const NO_GRANTS: &str = r#"{"user": "root"}"#;

#[test]
fn a_fixed_key_beside_a_variable_one_is_there_only_when_a_rule_gives_it() {
    let grants = "grants[g.user] contains g.perm if some g in input.grants\n\
        grants.root contains \"all\" if input.breakglass\n\
        default p := false";
    let cases = [
        ("p if grants[input.user]", "false"),
        ("p if grants.root", "false"),
        ("p if \"root\" in object.keys(grants)", "false"),
        ("p if some \"root\", _ in grants", "false"),
        ("p if { some user; grants[user] }", "false"),
        ("p := count(grants)", "0"),
        ("p := data.t.grants", "{}"),
        (
            "p := x if x := grants with input.breakglass as true",
            r#"{"root": {"all"}}"#,
        ),
    ];
    agree(grants, "{}", NO_GRANTS, &cases);
    let given = r#"{"user": "root", "grants": [{"user": "root", "perm": "r"}]}"#;
    agree(
        grants,
        "{}",
        given,
        &[("p := grants", r#"{"root": {"r"}}"#)],
    );
}

#[test]
fn an_empty_document_deep_below_a_variable_key_is_not_there() {
    let rules = "u[a].b := 1 if some a in input.as\nu.x.y.z contains 1 if input.no";
    let cases = [
        ("p := u", "{}"),
        ("p if u.x", "undefined"),
        ("p if u.x.y", "undefined"),
    ];
    agree(rules, "{}", "{}", &cases);
    // A value that a rule defines exists, even if it is empty.
    let rules = "u[a] := {} if some a in [\"k\"]\nu.x := {}\nu.y := set()\nu.z := [] if input.no";
    agree(
        rules,
        "{}",
        "{}",
        &[("p := u", r#"{"k": {}, "x": {}, "y": set()}"#)],
    );
}

#[test]
fn a_fixed_key_alone_is_an_empty_set() {
    let rules = "grants.root contains 1 if input.no\ngrants.b.c contains 1 if input.no";
    let cases = [
        ("p := grants", r#"{"b": {"c": set()}, "root": set()}"#),
        ("p if grants.root", "true"),
    ];
    agree(rules, "{}", "{}", &cases);
}

#[test]
fn a_default_below_a_variable_key_is_never_used() {
    let agreed = |entry: &str, cases: &[(&str, &str)]| {
        let rules = format!("u[k] := v if some k, v in {entry}\ndefault u.abc := true");
        agree(&rules, "{}", "{}", cases);
    };
    agreed(
        r#"{"b": 1}"#,
        &[("p := u.abc", "undefined"), ("p := u", r#"{"b": 1}"#)],
    );
    agreed(
        r#"{"abc": 1}"#,
        &[("p := u.abc", "1"), ("p := u", r#"{"abc": 1}"#)],
    );
}

#[test]
fn a_function_is_in_no_document() {
    let rules = "roles.abc(u) := 1\nroles.x := 1\ndefault p := false";
    let cases = [
        ("p if data.t.roles[input.s]", "false"),
        ("p if data.t.roles[input.s].x", "false"),
        ("p := [k | some k, _ in data.t.roles]", "[\"x\"]"),
        ("p := [k | some k; data.t.roles[k]]", "[\"x\"]"),
        ("p := roles", r#"{"x": 1}"#),
        ("p if not roles[input.s]", "true"),
    ];
    agree(rules, "{}", r#"{"s": "abc"}"#, &cases);
}

/// Like OPA, the engine evaluates an object only for the key that the reference
/// asks for.
#[test]
fn a_key_that_rules_disagree_about_ends_no_question_about_the_others() {
    let input = r#"{"k": "b", "a": "a", "b": "b", "xs": [["a", 1], ["b", 2], ["b", 3]]}"#;
    let owners = "owner[k] := v if { some x in input.xs; k := x[0]; v := x[1] }";
    let answered = [
        ("p := owner.a", "1"),
        ("p := owner[input.a]", "1"),
        ("p if not owner.zz", "true"),
        ("p if owner.a.m", "undefined"),
        ("p := [o | some k in [\"a\", \"z\"]; o := owner[k]]", "[1]"),
        ("p := owner.b", "error"),
        ("p := owner[input.b]", "error"),
        ("p if owner.b.m", "error"),
        ("p if not owner.b", "error"),
        ("p := owner", "error"),
        ("p := [o | o := owner[_]]", "error"),
        ("p if \"a\" in object.keys(owner)", "error"),
        ("p := [owner.b, owner.a]", "error"),
        // `owner.a` has a value, but `owner.zz` doesn't, so the call has no
        // result.
        (
            "p := object.union({\"a\": owner.a}, {\"b\": owner.zz})",
            "undefined",
        ),
    ];
    agree(owners, "{}", input, &answered);
    let deep = "u[k][j] := v if { some x in input.xs; k := x[0]; j := x[1]; v := x[2] }";
    let input = r#"{"xs": [["a", "x", 1], ["a", "x", 2], ["a", "y", 1], ["b", "x", 3]]}"#;
    let answered = [
        ("p := u.b", r#"{"x": 3}"#),
        ("p := u.a.y", "1"),
        ("p := [v | v := u.b[_]]", "[3]"),
        ("p := u.a", "error"),
        ("p := u.a.x", "error"),
        ("p := [v | v := u.a[_]]", "error"),
        ("p := [v | v := u[_].x]", "error"),
    ];
    agree(deep, "{}", input, &answered);
    // Conflicts between the rule and a rule with a fixed key, and between a set
    // and a value.
    let rules =
        "u[k] := v if { some x in input.xs; k := x[0]; v := x[1] }\nu.a := 2\nu.c contains 1";
    let input = r#"{"xs": [["a", 1], ["c", 1], ["z", 5]]}"#;
    let answered = [
        ("p := u.z", "5"),
        ("p := u.a", "error"),
        ("p := u.c", "error"),
    ];
    agree(rules, "{}", input, &answered);
}

#[test]
fn a_package_below_a_variable_key() {
    let load = |keys: &str| {
        let above =
            format!("package t\nu[k] := k if some k in {keys}\np := u.c.a\nq := u.c.d\nr := u");
        let below = "package t.u.c\na := 1\nb contains 2 if false\ndefault d := 3";
        Engine::load(&[("a.rego", &above), ("b.rego", below)]).expect("the policies load")
    };
    let rule =
        |engine: &Engine, rule: &str| evaluated(engine, rule, &empty(), None, &Options::default());
    let engine = load(r#"["x"]"#);
    assert_eq!(rule(&engine, "p"), "1");
    assert_eq!(rule(&engine, "q"), "undefined");
    assert_eq!(rule(&engine, "r"), r#"{"c": {"a": 1}, "x": "x"}"#);
    assert_eq!(rule(&engine, "u.c.d"), "undefined");
    assert_eq!(rule(&load(r#"["c"]"#), "p"), "error");
}

/// OPA's results. If a `with` replaces a document that contains rules with an
/// object, reading a document above it still shows the objects that lead to the
/// rules. This doesn't apply if the new value isn't an object, or if the
/// replaced document itself is read.
#[test]
fn what_stands_above_a_replaced_document_keeps_its_packages() {
    let rules = "u.a.b.c := 1\nu.d.e := 1 if false\nu.f(x) := x\nv.a := 1\n";
    for (read, want) in [
        (
            r#"data.t with data.t.u as {"a": {"b": 9}}"#,
            r#"{"u": {"a": {"b": 9}, "d": {}}, "v": {"a": 1}}"#,
        ),
        (
            r#"data.t with data.t.u as {"z": 1}"#,
            r#"{"u": {"a": {"b": {}}, "d": {}, "z": 1}, "v": {"a": 1}}"#,
        ),
        ("data.t with data.t.u as 5", r#"{"u": 5, "v": {"a": 1}}"#),
        (r#"data.t.u with data.t.u as {"z": 1}"#, r#"{"z": 1}"#),
        (r#"data.t["u"].a with data.t.u as {"z": 1}"#, "undefined"),
    ] {
        let modules = [
            ("t.rego", format!("package t\n{rules}")),
            (
                "q.rego",
                format!("package q\np := x if {{ x := {read} }}\n"),
            ),
        ];
        let modules = modules.each_ref().map(|(name, text)| (*name, &**text));
        let engine = Engine::load(&modules).expect("it loads");
        let query = engine.query("data.q.p = x").expect("the query loads");
        let results = engine.eval(&query, &empty(), None, &Options::default());
        let results = results.expect("an answer");
        let value = results.first().map(|result| result["x"].to_string());
        assert_eq!(value.as_deref().unwrap_or("undefined"), want, "{read}");
    }
}
