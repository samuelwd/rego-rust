//! Tests of `Engine::input_paths`: the result for each kind of use of `input`,
//! and generated policies whose results must stay the same when everything
//! outside the paths changes.

mod made;

use crate::p_with;
use rego_rust::{Engine, Host, Value};

/// Returns the paths of a query as text, such as `a.b 1`, or the reason why
/// they can't be determined.
fn paths(modules: &[(&str, &str)], host: Host, query: &str) -> String {
    let engine = Engine::load_with_host(modules, host).unwrap_or_else(|e| panic!("{e}"));
    let query = engine.query(query).unwrap_or_else(|e| panic!("{e}"));
    match engine.input_paths(&query) {
        Ok(paths) => {
            let text = |path: &Vec<Value>| {
                let keys = path.iter().map(|key| match key.as_str() {
                    Some(key) => key.to_owned(),
                    None => key.to_string(),
                });
                keys.collect::<Vec<_>>().join(".")
            };
            paths.iter().map(text).collect::<Vec<_>>().join(" ")
        }
        Err(unknown) => unknown.to_string(),
    }
}

#[track_caller]
fn check(cases: &[(&str, &str)]) {
    for (policy, want) in cases {
        let text = format!("package t\n{policy}\n");
        let found = paths(&[("t.rego", &text)], Host::default(), "data.t.p = x");
        assert_eq!(&found, want, "{policy}");
    }
}

#[test]
fn a_path_of_constant_keys_is_given() {
    check(&[
        ("p := 1", ""),
        ("p := input.a", "a"),
        ("p := input.a.b[\"c d\"][0]", "a.b.c d.0"),
        ("p if input.a.b == input.c", "a.b c"),
        ("p if { input.a; input.a.b }", "a a.b"),
        ("p if not input.a.b", "a.b"),
        ("p := 1 if input.a\nelse := input.b if input.c", "a b c"),
        ("p[input.a] := input.b", "a b"),
        ("p contains input.a if input.b", "a b"),
        (
            "p := {\"k\": [input.a, {input.b}], \"l\": input.c}",
            "a b c",
        ),
        ("p := {input.a: 1}", "a"),
        ("p := input.a + count(input.b)", "a b"),
        ("p := $\"x{input.a}\"", "a"),
        ("import input.a.b as c\np := c.d", "a.b.d"),
        ("p if { x := input.a; x.b == 1 }", "a"),
        ("p if { [x, 1] = input.a; x }", "a"),
        ("p if { {\"k\": x} = input.a; x }", "a"),
        ("p if { x := \"b\"; data.d[x] == input.a }", "a"),
        ("p if { 1 == 1 with data.d as input.a }", "a"),
        ("p if { count([]) with count as input.a }", "a"),
        ("p if walk(input.a, [_, 1])", "a"),
        ("p if { count([1]) with count as q }\nq := input.a", "a"),
        ("p if { _ = input.a }", "a"),
        ("p if { {input.a: x} = data.d; x }", "a"),
        ("p if { y := {[1, \"k\"]}; y[[x, input.a]]; x }", "a"),
        (
            "import rego.v2\np if input.a or input.b and input.c",
            "a b c",
        ),
        ("p := data.d[input.a]", "a"),
        ("p := x if { x := data.d.e; x[input.a] }", "a"),
        ("p := data.t.q[input.a]\nq := {\"k\": 1}", "a"),
        ("p if { [x, input.a] = data.d; x }", "a"),
        ("p if { [x, [input.a, y]] = input.b; x; y }", "a b"),
        ("p if { {\"k\": input.a, \"l\": x} = data.d; x }", "a"),
        ("p if { [x, input.a] = data.d[_]; x }", "a"),
        ("p if { some [x, input.a] in data.d; x }", "a"),
        ("p := {input.a: x | some x in input.b}", "a b"),
    ]);
}

/// For a loop, the reported path is that of the collection, which covers
/// everything below it.
#[test]
fn a_loop_reads_what_it_goes_through() {
    check(&[
        ("p if input.a[_] == 1", "a"),
        ("p if input.a[_].b == 1", "a"),
        ("p if input.a[i][input.b] == i", "a b"),
        ("p if { some x in input.a; x == input.b }", "a b"),
        ("p if { some i, x in input.a.c; x > i }", "a.c"),
        ("p if { every x in input.a { x > input.b } }", "a b"),
        ("p := [x | some x in input.a; x > input.b]", "a b"),
        ("p := {x: input.b | some x in input.a}", "a b"),
        ("p if input.a in input.b", "a b"),
    ]);
}

#[test]
fn what_a_rule_or_function_reads_is_found_through_what_names_it() {
    check(&[
        ("p := q\nq := input.a\nr := input", "a"),
        ("p := q.b\nq := input.a", "a"),
        ("p := f(1)\nf(x) := input.a if x\ng(x) := input", "a"),
        ("p := f(input.a)\nf(x) := x.b", "a"),
        ("p := f(1)\nf(x) := 1 if x == input.a", "a"),
        ("p := f(1)\ndefault f(_) := 5\nf(1) := input.a", "a"),
        ("p := data.t[\"q\"]\nq := input.a\nr := input", "a"),
        ("p if { count([1]) with count as f }\nf(x) := input.a", "a"),
        (
            "p if { f(1) with f as g }\nf(x) := input.a\ng(x) := input.b",
            "a b",
        ),
        ("p if { data.d with data.d as q }\nq := input.a", "a"),
        ("p := f(1)\nf(1) := input.a\nf(2) := input.b", "a b"),
        ("default p := 5\np := 1 if input.a", "a"),
        ("default p := [input.a | true]\np := 1 if false", "a"),
        (
            "p := f(1)\ndefault f(_) := [input.a | true]\nf(2) := 1",
            "a",
        ),
    ]);
}

#[test]
fn a_computed_name_may_be_any_rule_below() {
    let modules = [
        (
            "t.rego",
            "package t\np := data.o[input.k]\nq := data.o.deep.r",
        ),
        ("o.rego", "package o\na := input.a\nb := input.b"),
        ("d.rego", "package o.deep\nr := input.c"),
    ];
    let given = |query| paths(&modules, Host::default(), query);
    assert_eq!(given("data.t.p = x"), "a b c k");
    assert_eq!(given("data.t.q = x"), "c");
    assert_eq!(given("data"), "a b c k");
    assert_eq!(given("data.o[_] = x"), "a b c");
    assert_eq!(given("input.z = x"), "z");
}

#[test]
fn what_does_not_tell_is_said_with_its_place() {
    let whole = |at: &str| format!("t.rego:{at}: input is used as a whole");
    let computed = |at: &str| format!("t.rego:{at}: a path in input has a computed key");
    let changed = |at: &str| format!("t.rego:{at}: input is changed by `with`");
    for (policy, want) in [
        ("p := input", whole("2:1")),
        ("p if input", whole("2:1")),
        ("p if input == {}", whole("2:1")),
        ("p if { x := input; x.a }", whole("2:1")),
        ("p := f(input)\nf(x) := x.a", whole("2:6")),
        ("p := count(input)", whole("2:6")),
        ("p := object.get(input, \"a\", 1)", whole("2:6")),
        ("p := [input]", whole("2:1")),
        ("p := {\"a\": input}", whole("2:1")),
        ("p if input[_] == 1", whole("2:1")),
        ("p if { some k; input[k] == 1 }", whole("2:1")),
        ("p if { some k, v in input; k == v }", whole("2:1")),
        ("p := {k | input[k]}", whole("2:1")),
        ("p if { every x in input { x } }", whole("2:1")),
        ("p if 1 in input", whole("2:6")),
        ("p if { {\"a\": x} = input; x }", whole("2:1")),
        ("p if walk(input, [_, 1])", whole("2:1")),
        ("p := q\nq := input", whole("3:1")),
        ("p := q.a\nq := input", whole("3:1")),
        ("p := $\"{input}\"", whole("2:9")),
        ("p := 1 if false\nelse := input", whole("3:1")),
        ("p if { 1 == 1 with data.d as input }", whole("2:1")),
        ("p if { count([]) with count as input }", whole("2:1")),
        (
            "p if { count([1]) with count as f }\nf(x) := input",
            whole("3:1"),
        ),
        ("p := input[input.a]", computed("2:1")),
        ("p := input.a[input.b]", computed("2:1")),
        ("p if { x := \"b\"; input.a[x] }", computed("2:1")),
        ("p if { x := \"b\"; input.a[x][_] == 1 }", computed("2:1")),
        ("p if { some x in [\"b\"]; input.a[x].c }", computed("2:1")),
        ("p := f(\"b\")\nf(x) := input.a[x]", computed("3:1")),
        ("p := input[lower(\"A\")]", computed("2:1")),
        ("p := input.a[1e0]", computed("2:1")),
        ("p := input.a[1.5]", computed("2:1")),
        ("p if input.a[1e0][_] == 1", computed("2:1")),
        ("p if { input.a with input.a as 1 }", changed("2:1")),
        ("p if { input.a with input as {} }", changed("2:1")),
        ("p if { q with input.b as 1 }\nq := 1", changed("2:1")),
    ] {
        check(&[(policy, &want)]);
    }
}

#[test]
fn a_query_is_held_to_the_same() {
    let modules = [("t.rego", "package t\np := input")];
    let given = |query| paths(&modules, Host::default(), query);
    assert_eq!(given("input.a == input.b.c"), "a b.c");
    assert_eq!(given("x = input"), "input is used as a whole");
    assert_eq!(given("x = input[_]"), "input is used as a whole");
    assert_eq!(given("x = data"), "t.rego:2:1: input is used as a whole");
    assert_eq!(
        given("input.a with input as 5"),
        "input is changed by `with`"
    );

    let engines = ["package t", "package t"].map(|t| Engine::load(&[("t.rego", t)]));
    let [Ok(one), Ok(other)] = engines else {
        panic!("both load");
    };
    let query = one.query("input.a").expect("a query");
    let error = other.input_paths(&query).expect_err("not its own");
    assert_eq!(
        error.to_string(),
        "the query was prepared by another engine"
    );
}

/// A reported path can lack a member that the policy reads. `not` is then true,
/// as for `false`, but not for `null`.
#[test]
fn a_path_does_not_name_what_is_missing_below_it() {
    for (policy, path) in [
        ("p if { u := input.u; not u.mfa }", "u"),
        ("p if { some g in input.g; not g.mfa }", "g"),
        ("p if object.get(input.u, \"mfa\", true) == true", "u"),
    ] {
        check(&[(policy, path)]);
        let absent = p_with(policy, r#"{"u": {}, "g": [{}]}"#);
        let null = p_with(policy, r#"{"u": {"mfa": null}, "g": [{"mfa": null}]}"#);
        assert_eq!((&*absent, &*null), ("true", "undefined"), "{policy}");
    }
}

/// Without a `print` hook, the arguments of `print` aren't evaluated, so they
/// read nothing.
#[test]
fn print_reads_only_for_a_host_that_gets_it() {
    let policy = [("t.rego", "package t\np if { print(input.a); input.b }")];
    assert_eq!(paths(&policy, Host::default(), "data.t.p"), "b");
    let host = Host::default().with_print(|_, _| ());
    assert_eq!(paths(&policy, host, "data.t.p"), "a b");
}

/// Neither a long chain of rules nor a deeply nested term overflows the stack.
#[test]
fn a_long_chain_and_a_deep_term_end_well() {
    let mut policy = String::from("package t\n");
    for n in 0..20_000 {
        policy += &format!("r{n} := r{}\n", n + 1);
    }
    policy += &format!("r20000 := {}input.a{}\n", "[".repeat(150), "]".repeat(150));
    let found = paths(&[("t.rego", &policy)], Host::default(), "data.t.r0 = x");
    assert_eq!(found, "a");
}
