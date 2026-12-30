//! Tests of statements that OPA accepts although one of their variables never
//! gets a value (`src/lower/early.rs`).

use super::*;

const INPUT: &str = r#"{"x": {"name": "bob"}, "y": {"name": "bob", "z": {"k": 1}}, "xs": [{"name": "a"}, {"name": "b"}]}"#;

/// If a comprehension in a statement reads a variable of the same body, OPA
/// accepts the statement even if another of its variables has no value yet. An
/// equation can then give that variable its value.
#[test]
fn a_statement_is_taken_for_what_its_comprehensions_read() {
    agree("", "{}", INPUT, HOLDS);
}

/// A statement waits for another statement that gives its variable a value, in
/// whatever order the two are written.
#[test]
fn a_statement_waits_for_the_value_of_its_variable() {
    agree("", "{}", INPUT, WAITS);
}

/// OPA refuses these policies too.
#[test]
fn what_nothing_gives_a_value_is_unsafe() {
    for policy in UNSAFE {
        let refused = refusal(policy);
        assert!(
            refused.contains("rego_unsafe_var_error"),
            "{policy}: {refused}"
        );
    }
}

/// OPA loads these policies (docs/differences.md).
#[test]
fn what_would_be_evaluated_without_a_value_is_refused() {
    for policy in REFUSED_HERE {
        let refused = refusal(policy);
        assert!(
            refused.contains("rego_unsafe_var_error"),
            "{policy}: {refused}"
        );
    }
}

/// The references in an array iterate over their keys and give `k` a value, so
/// the `not` comes after the array in whatever order the two are written.
#[test]
fn a_test_waits_for_the_keys_of_an_array_that_lacks_something() {
    let array = "[z, input.xs[k], [1 | x]]";
    let object = r#"{"n": z, "u": input.xs[k], "c": [1 | x]}"#;
    let not = "not y == [1 | x]";
    for keys in [array, object] {
        for (one, two) in [(not, keys), (keys, not)] {
            let deny = format!("p := 1 if not deny\ndeny if {{ x := 1; {one}; {two}; y = k }}");
            agree("", "{}", INPUT, &[(&deny, "undefined")]);
        }
    }
    let (set, array) = ("{b} == {1 | x}", "[input.xs[a], [1 | x], u]");
    for (one, two) in [(set, array), (array, set)] {
        let rule = format!("p := [a | x := 1; {one}; {two}; a = b]");
        agree("", "{}", INPUT, &[(&rule, "[1]")]);
    }
}

/// A variable in the key of a reference gets its value from the iteration over
/// the keys.
#[test]
fn a_pattern_may_have_a_reference_with_an_open_key() {
    let rule = r#"p := [a | x := 1; {"name": input.names[a]} = {k: v | some k, v in input.x}]"#;
    let input = r#"{"x": {"name": "bob"}, "names": ["eve", "bob"]}"#;
    agree("", "{}", input, &[(rule, "[1]")]);
}

/// The named variables of a query are part of its result, so each needs a
/// value.
#[test]
fn a_query_gives_each_of_its_variables_a_value() {
    let engine = Engine::load(&[]).expect("nothing to load");
    for query in [
        "x := 1; a == [1 | x]",
        r#"x := 1; not {"k": b} == [[1 | x]]"#,
        "some x; input.n == 1",
    ] {
        let error = engine.query(query).expect_err(query).to_string();
        assert!(error.contains("rego_unsafe_var_error"), "{query}: {error}");
    }
    engine
        .query("x := 1; y = [z | z := x]")
        .expect("both have one");
}

/// Every surrounding body lowers the innermost body again, so the tries
/// multiply.
#[test]
fn what_a_nested_statement_changes_counts() {
    let mut body = format!("input.a{}", " with data.z.y.x.w as 1".repeat(1500));
    for at in 0..8 {
        body = format!("x{at} := input.x; [y{at}, [1 | x{at}; q{at} := 1; {body}]]");
    }
    let error = refusal(&format!("p if {{ {body} }}"));
    assert!(error.contains("policy_too_large"), "{error}");
}

/// A policy whose statements and terms are lowered only once never exceeds the
/// limit on tries.
#[test]
fn a_large_policy_is_ordered() {
    let items = "data.q, ".repeat(900_000);
    let policy = format!("package t\nr := [{items}]");
    Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
}

/// An equation can give `y` a value outside of the set `{y}`, and then compare
/// the sets. A comparison or a negated equation can't give `y` a value.
#[test]
fn a_variable_in_a_set_and_beside_it_is_unsafe() {
    let equation = r#"{"a": y, "b": {y}} = {"a": 1, "b": {1 | x}}"#;
    let one = format!("p := y if {{ x := 1; {equation} }}");
    agree("", "{}", INPUT, &[(&one, "1")]);
    for statement in [
        r#"{"a": y, "b": {y}} == {"a": 1, "b": {1 | x}}"#,
        r#"{"a": y, "b": {y: 1}} == {"a": 1, "b": {1: 1 | x}}"#,
        r#"{"a": [y, {y}]} == {"a": [1, {1 | x}]}"#,
        "[y, {y}] == [1, {1 | x}]",
        &format!("not {equation}"),
        r#"not {"a": y, "b": {y}} == {"a": 1, "b": {1 | x}}"#,
        r#"not {"a": [y, {y}]} = {"a": [1, {1 | x}]}"#,
        "not [y, {y}] == [1, {1 | x}]",
    ] {
        let refused = refusal(&format!("p if {{ x := 1; {statement} }}"));
        assert!(
            refused.contains("rego_unsafe_var_error"),
            "{statement}: {refused}"
        );
    }
}

/// The iteration over the key gives `a` its value, although the pattern also
/// contains `a` as a value.
#[test]
fn a_variable_of_a_pattern_may_stand_in_a_key_as_well() {
    let pair = r#"{k: v | some k, v in {"name": 0, "z": "a"}}"#;
    let name = r#"{k: v | some k, v in {"name": 0}}"#;
    let list = r#"{k: v | some k, v in {"name": ["a", 0]}}"#;
    let cases = [
        format!(r#"p := a if {{ {{"name": a, "z": input.xs[a].name}} = {pair} }}"#),
        format!(r#"p := a if {{ [{{"name": a}}, input.xs[a].name] = [{name}, "a"] }}"#),
        format!(r#"p := a if {{ {{"name": [input.xs[a].name, a]}} = {list} }}"#),
        r#"p := a if { x := input.x; [{"name": b}, input.xs[a].name] == [{k: v | some k, v in x}, "a"]; a == 0 }"#.into(),
        r#"p := i if { x := 1; [{"name": input.xs[i].name}] = [{k: v | some k, v in {"name": "a"}; x}]; input.xs[i] }"#.into(),
    ];
    for case in &cases {
        agree("", "{}", INPUT, &[(case, "0")]);
    }
}

/// Each `_` is a variable of its own, and a negated statement can't give it a
/// value.
#[test]
fn an_underscore_has_no_value_in_a_negated_statement() {
    for statement in ["not input.x = _", "not count(input.x, _)"] {
        let refused = refusal(&format!("p if {{ {statement} }}"));
        assert!(
            refused.contains("var _ is unsafe"),
            "{statement}: {refused}"
        );
    }
    let pattern = r#"p if [{"name": _}] = [{k: v | some k, v in input.x}]"#;
    agree("", "{}", INPUT, &[(pattern, "true")]);
}

/// A nested body is lowered more than once. Each time has to give the same
/// steps.
#[test]
fn a_body_that_is_lowered_twice_is_the_same_each_time() {
    let rule = "p := a if { [a, [y | x := 1; y == [x | x]]] = b; b = [2, [[1]]] }";
    agree("", "{}", INPUT, &[(rule, "2")]);
}

const HOLDS: &[(&str, &str)] = &[
    (
        r#"p if { x := input.x; not y == [1 | x]; y = [1] }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; y = 2; not y in [1 | x] }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not f(y, [1 | x]); y = 2 }
f(a, b) if { a == 1; b == [1] }"#,
        r#"true"#,
    ),
    (r#"p if { x := input.x; [y, [1 | x]] }"#, r#"true"#),
    (r#"p := y if { x := input.x; [y, [1 | x]]; y = 1 }"#, r#"1"#),
    (
        r#"p if { x := input.x; not [y, [1 | x]]; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; y = [1] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; y = [2] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; y == [1 | x] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := y if { x := input.x; [y, 2] == [1 | x] }"#,
        r#"undefined"#,
    ),
    (r#"p := y if { x := input.x; [y] == [1 | x] }"#, r#"1"#),
    (
        r#"p := y if { x := input.x; [y, [1 | x]] == [2, [1]] }"#,
        r#"2"#,
    ),
    (
        r#"p := y if { x := input.x; [2, [1]] == [y, [1 | x]] }"#,
        r#"2"#,
    ),
    (
        r#"p := y if { x := input.x; [y, [1 | x]] == input.nope }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; [y, [1 | x]] == input.xs }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == {"a": [1 | x]} }"#,
        r#"{"a": [1]}"#,
    ),
    (r#"p := y if { x := input.x; y == {[1 | x]} }"#, r#"{[1]}"#),
    (
        r#"p := [y, z] if { x := input.x; [y, [1 | x]] == [z, [1]]; z = 1 }"#,
        r#"[1, 1]"#,
    ),
    (
        r#"p := y if { x := input.x; y = 1; {y} = {1 | x} }"#,
        r#"1"#,
    ),
    (r#"p if { x := input.x; not {y} = {1 | x} }"#, r#"true"#),
    (
        r#"p := y if { x := input.x; {y, 1} = {1 | x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; {{"a": y}} = {{"a": 1} | x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; {[y]} == {[1] | x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := [a, n] if { x := input.x; a = "name"; {a: n} = {k: v | some k, v in x} }"#,
        r#"["name", "bob"]"#,
    ),
    (
        r#"p := a if { x := input.x; {a: "bob"} = {k: v | some k, v in x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := [a, n] if { x := input.x; {a: n} = {k: v | some k, v in x}; n = "bob" }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not {a: "bob"} = {k: v | some k, v in x} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; n = "eve"; not {"name": n} = {k: v | some k, v in x} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not {"nope": n} = {k: v | some k, v in x} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not {"nope": n} = {k: v | some k, v in x}; n = 1 }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not {"nope": _} = {k: v | some k, v in x} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not {"name": _} = {k: v | some k, v in x} }"#,
        r#"undefined"#,
    ),
    (r#"p if { x := input.x; not _ == [1 | x] }"#, r#"undefined"#),
    (r#"p if { x := input.x; _ == [1 | x] }"#, r#"true"#),
    (
        r#"p := y if { x := input.x; y := [1 | x]; not y == [2 | x] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x; input.x} with input.x as n; n = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := input.x; n = 7; {"name": n} = {k: v | some k, v in x; input.x == 7} with input.x as n }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [input.x | x] with input.x as 5 }"#,
        r#"[5]"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x] with input.x as [z]; z = 1 }"#,
        r#"[1]"#,
    ),
    (
        r#"p if { x := input.x; every a in [1] { [a | x]; a == z }; z = 1 }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; input.xs[y] == [{"name": "a"} | x][0] }"#,
        r#"0"#,
    ),
    (
        r#"p := y if { x := input.x; input.xs[y] == {"name": "a" | x} }"#,
        r#"0"#,
    ),
    (r#"p := y if { x := input.x; z == [y | x]; y = 1 }"#, r#"1"#),
    (
        r#"p := z if { x := input.x; z == [y | x]; y = 1 }"#,
        r#"[1]"#,
    ),
    (
        r#"p := y if { x := 1; not $"{x}" == y; y = "2" }"#,
        r#""2""#,
    ),
    (r#"p if { x := 1; y = "2"; not $"{x}" == y }"#, r#"true"#),
    (r#"p if { x := 1; not y == $"{x}"; y = "2" }"#, r#"true"#),
    (
        r#"p if { x := input.x; y = input.x; not y == {"name": "eve" | x} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; y == {"name": "bob" | x}; y = input.x }"#,
        r#"true"#,
    ),
    (
        r#"p := {"a": y} if { x := input.x; [1 | x] == y }"#,
        r#"{"a": [1]}"#,
    ),
    (
        r#"p contains y if { x := input.x; [1 | x] == y }"#,
        r#"{[1]}"#,
    ),
    (
        r#"p if { x := input.x; y.name == ["a" | x]; y = input.y }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; y.name == "bob"; y = input.y }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; input.xs[y].name == {"a" | x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; input.xs[y] = {"name": z, "q": [1 | x]} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := [y, z] if { x := input.x; input.xs[y] = {"name": z}; {"k": z, "v": w} == {"k": [1 | x], "v": 2} }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not { y == 1 }; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; y = 1; not { y == [2 | x] } }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y = 5; y > 1 with input.q as [1 | x] }"#,
        r#"5"#,
    ),
    (
        r#"p := y if { x := input.x; y > 1 with input.q as [1 | x]; y = 5 }"#,
        r#"5"#,
    ),
    (
        r#"p := y if { x := input.x; {"a": y, "b": [1 | x]} == {"a": 3, "b": [1]} }"#,
        r#"3"#,
    ),
    (
        r#"p := y if { x := input.x; {"a": y, "b": [1 | x]} = {"a": 3, "b": [1]} }"#,
        r#"3"#,
    ),
    (
        r#"p := y if { x := input.x; {"a": y, "b": [1 | x]} == input.xs[0] }"#,
        r#"undefined"#,
    ),
    (r#"p if { x := input.x; {y, [1 | x]} }"#, r#"true"#),
    (
        r#"p if { x := input.x; {"a": y, "b": [1 | x]} }"#,
        r#"true"#,
    ),
    (r#"p if { x := input.x; {y: [1 | x]} }"#, r#"true"#),
    (
        r#"p if { x := input.x; not {"a": y, "b": [1 | x]} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := z if { x := input.x; z == [y, [1 | x]]; y = 1 }"#,
        r#"[1, [1]]"#,
    ),
    (
        r#"p := z if { x := input.x; z = [y, [1 | x]]; y = 1 }"#,
        r#"[1, [1]]"#,
    ),
    (
        r#"p := y if { x := input.x; [y, y] == [1 | some _ in [1, 2]; x] }"#,
        r#"1"#,
    ),
    (
        r#"p := y if { x := input.x; [y, y] == [i | some i in [1, 2]; x] }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not [y, y] == [i | some i in [1, 2]; x] }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; not [y, y] == [1 | some i in [1, 2]; x] }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not [_, _] == [i | some i in [1, 2]; x] }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not [y, 3] == [i | some i in [1, 2]; x]; y = 1 }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; not y == [2 | x] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; not y == [1 | x] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; not y == [1 | x]; y == [1 | x] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; input.nope[y] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [i | some i in [0]; x][0]; input.xs[y] }"#,
        r#"0"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [0]; x]; input.xs[y] }"#,
        r#"0"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; input.xs[y].name == "a" }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; input.xs[y].name == "b" }"#,
        r#"1"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; walk(input.xs, [[y], _]) }"#,
        r#"1"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; [y, 2] = [1, 2] }"#,
        r#"1"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; {"q": y} = {"q": 2} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; count([1], y) }"#,
        r#"1"#,
    ),
    (
        r#"p := y if { x := input.x; [y] == [i | some i in [1]; x]; count([1, 2], y) }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; z = y; z = [1] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := y if { x := input.x; y == [1 | x]; z = y; z = [2] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := q if { x := input.x; y == [1 | x]; q := [y | true]; y = [1] }"#,
        r#"[[1]]"#,
    ),
    (
        r#"p := q if { x := input.x; y == [2 | x]; q := [y | true]; y = [1] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := 1 if { x := input.x; y == [2 | x]; not y == [3]; y = [2] }"#,
        r#"1"#,
    ),
    (
        r#"p := x if { x := input.x; [1 | x] == [y | y = 1; x] }"#,
        r#"{"name": "bob"}"#,
    ),
    (
        r#"f(o) := y if { z := o; y == [z | z] }
p := f(1)"#,
        r#"[1]"#,
    ),
    (r#"p := [y | x := 1; y == [x | x]]"#, r#"[[1]]"#),
    (r#"p := {y: 1 | x := 1; y == [x | x]}"#, r#"{[1]: 1}"#),
    (
        r#"p if { x := input.x; y = [1 | x]; y == [1 | x] }"#,
        r#"true"#,
    ),
    (
        r#"p := n if { x := input.x; z := 1; {"name": n} = {k: v | some k, v in x; z} }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { [{"name": n}] = [{k: v | some k, v in input.x}]; n = "bob" }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { [{"name": n}, n] = [{k: v | some k, v in input.x}, "bob"] }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { [n, {"name": n}] = ["bob", {k: v | some k, v in input.x}] }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { x := input.x; [{"name": n}] = [{k: v | some k, v in x}] }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { [[n]] = [[v | some v in input.x]] }"#,
        r#""bob""#,
    ),
    (
        r#"p := y if { x := input.x; y := [1 | x]; z == [y | x]; z = [[1]] }"#,
        r#"[1]"#,
    ),
    (
        r#"p := n if { x := input.x; n = "bob"; not {"name": upper(n)} = {k: v | some k, v in x} }"#,
        r#""bob""#,
    ),
    (
        r#"p if { x := input.x; y == [1 | x]; z == [y | x]; y = [1] }"#,
        r#"true"#,
    ),
    (
        r#"p := n if { x := [1, 2]; {"name": n} = {k: v | some v in x; k := "name"}; input.nope }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := [1, 2]; input.nope; {"name": n} = {k: v | some v in x; k := "name"} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { {"name": n} = {k: v | some v in x; k := "name"}; x = [1, 2]; input.nope }"#,
        r#"undefined"#,
    ),
    (
        r#"p := [n, m] if { x := input.x; {"name": n} = {k: v | some k, v in x}; {"name": m} = {k: v | some k, v in x} }"#,
        r#"["bob", "bob"]"#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; {"name": n} = {k: v | some k, v in x} }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { x := input.x; y := {"name": "eve"}; {"name": n} = {k: v | some k, v in x}; {"name": n} = {k: v | some k, v in y} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; n = "bob" }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; n = "eve" }"#,
        r#"undefined"#,
    ),
    (
        r#"p := {"u": n} if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
        r#"{"u": "bob"}"#,
    ),
    (
        r#"p := input.y[n] if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x} with input.x as {"name": "eve"} }"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n, "z": [m, n]} = {k: v | some k, v in x}; m = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := input.x; {input.x.name: n} = {k: v | v := 1; k := x.name} }"#,
        r#"1"#,
    ),
    (
        r#"p := n if { x := input.x; {upper("a"): n} = {k: v | v := 1; k := x.name} }"#,
        r#"undefined"#,
    ),
    (
        r#"p := n if { x := input.x; {"name": n} = {k: v | y := x; {"name": v} = {j: u | some j, u in y}; k := "name"} }"#,
        r#""bob""#,
    ),
    (
        r#"f(o) := n if { x := o; {"name": n} = {k: v | some k, v in x} }
p := f(input.x)"#,
        r#""bob""#,
    ),
    (
        r#"f(o) := n if { x := input.x; {"name": n} = {k: v | some k, v in o; x} }
p := f(input.x)"#,
        r#""bob""#,
    ),
    (
        r#"p := n if { every o in input.xs { y := o; {"name": m} := {k: v | some k, v in y} }; n := 1 }"#,
        r#"1"#,
    ),
    (
        r#"allow if { x := input.x; {"name": n} := {k: v | some k, v in x}; admins[n] }
admins := {"bob"}
p := allow"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; q[{"name": 1}]; {"name": n} = {k: v | some k, v in x} }
q contains {"name": 1}"#,
        r#"true"#,
    ),
];

const WAITS: &[(&str, &str)] = &[
    (
        r#"p if { x := input.x; not y != [1 | x]; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not y in [1 | x]; y = 2 }"#,
        r#"true"#,
    ),
    (r#"p if { x := input.x; y in [1 | x]; y = 1 }"#, r#"true"#),
    (r#"p if { x := input.x; y != [1 | x]; y = 1 }"#, r#"true"#),
    (
        r#"p if { x := input.x; y > [1 | x]; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; f(y, [1 | x]); y = 1 }
f(a, b) if { a == 1; b == [1] }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; z := f(y, [1 | x]); y = 3 }
f(a, b) := a"#,
        r#"3"#,
    ),
    (
        r#"p := z if { x := input.x; z := f(y, [1 | x]); y = 3 }
f(a, b) := a"#,
        r#"3"#,
    ),
    (
        r#"p if { x := input.x; not f(y, [1 | x]); y = 1 }
f(a, b) if { a == 1; b == [1] }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; {y} = {1 | x}; y = 1 }"#,
        r#"1"#,
    ),
    (
        r#"p if { x := input.x; not {y} = {1 | x}; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not {y} == {2 | x}; y = 2 }"#,
        r#"undefined"#,
    ),
    (
        r#"p := [a, n] if { x := input.x; {a: n} = {k: v | some k, v in x}; a = "name" }"#,
        r#"["name", "bob"]"#,
    ),
    (
        r#"p if { x := input.x; not {a: "bob"} = {k: v | some k, v in x}; a = "name" }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not {"name": n} = {k: v | some k, v in x}; n = "eve" }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; y == [input.x | x] with input.x as z; z = 5 }"#,
        r#"[5]"#,
    ),
    (
        r#"p := y if { x := input.x; y = [input.x | x] with input.x as z; z = 5 }"#,
        r#"[5]"#,
    ),
    (
        r#"p if { x := input.x; not { y == [1 | x] }; y = 1 }"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := input.x; not y == {"name": "eve" | x}; y = input.x }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := input.x; y.name == {"bob" | x}; y = {"name": {"bob"}} }"#,
        r#"true"#,
    ),
    (
        r#"p if { x := 1; every a in d { a == x }; d = [1] }"#,
        r#"true"#,
    ),
    (
        r#"p := y if { x := input.x; {y: 1} == {"a": 1 | x}; y = "a" }"#,
        r#""a""#,
    ),
    (
        r#"p := n if { x := input.x; not {"name": upper(n)} = {k: v | some k, v in x}; n = "bob" }"#,
        r#""bob""#,
    ),
    (
        r#"deny if { y := 7; not z == [w | w := y]; z = input.x }
p if not deny"#,
        r#"undefined"#,
    ),
    (
        r#"p if { x := [{"name": "bob"}]; every w in [y] { w == x }; y = input.x }"#,
        r#"undefined"#,
    ),
    (
        r#"p := y if { x := input.x; not y == [2 | x]; y == [1 | x] }"#,
        r#"[1]"#,
    ),
];

const UNSAFE: &[&str] = &[
    r#"p := y if { x := input.x; y == [1 | x]; y == [1] }"#,
    r#"p := y if { x := input.x; y == z; z = [1 | x] }"#,
    r#"p := y if { x := input.x; y == count([1 | x]) }"#,
    r#"p := y if { x := input.x; count([1 | x]) == y }"#,
    r#"p := y if { x := input.x; y == [1 | x][0] }"#,
    r#"p := y if { x := input.x; y == {"a": 1 | x}.a }"#,
    r#"p := y if { x := input.x; y == {"a": 1 | x}[_] }"#,
    r#"p if { x := input.x; every a in [1 | x] { a == z } }"#,
    r#"p if { x := input.x; not { y == [1 | x] } }"#,
    r#"p := y if { x := input.x; $"{y}" == [1 | x] }"#,
    r#"p := y if { x := input.x; y == $"{x}" }"#,
    r#"p := y if { x := 1; y == $"{x}" }"#,
    r#"p := y if { x := 1; $"{x}" == y }"#,
    r#"p := count(y) if { x := input.x; [1 | x] == y }"#,
    r#"p := y if { x := input.x; y == [1 | x]; count(y) == 1 }"#,
    r#"p := y if { x := input.x; y == [1 | x]; y[0] == 1 }"#,
    r#"p := y[0] if { x := input.x; y == [1 | x] }"#,
    r#"p := d if { x := 1; every a in d { a == x } }"#,
    r#"p := y if { x := input.x; y == 1 with input.q as [1 | x] }"#,
    r#"p := y if { x := input.x; y == input.q with input.q as [1 | x] }"#,
    r#"p if { x := input.x; {"b": a, a: 1} == {"b": "c", "c": [1 | x][0]} }"#,
    r#"p := y if { x := input.x; y := {k: v | some k, v in x}; not {"name": n} == y }"#,
    r#"p := y if { x := input.x; y == [1 | x]; z = y }"#,
    r#"p := z if { x := input.x; y == [1 | x]; z = y }"#,
    r#"f(o) := y if { y == [1 | o] }
p := f(1)"#,
    r#"p := n if { x := input.x; [{"name": n}] = [{k: v | some k, v in x}]; n == "bob" }"#,
    r#"p := n if { {"a": {"name": n}} = {"a": {k: v | some k, v in input.x}} }"#,
    r#"p := n if { [{"name": n}] = [[v | some v in input.x]] }"#,
    r#"p := n if { [{n}] = [{v | some v in input.x}] }"#,
    r#"p if { x := input.x; {"name": n} = {k: v | some k, v in x}; {"name": "bob"} = {k: v | some k, v in x; v == n} }"#,
    r#"p if { x := input.x; {"name": "bob"} = {k: v | some k, v in x; v == n}; {"name": n} = {k: v | some k, v in x} }"#,
    r#"p if { every e in [1] { e; x := input.x; {"name": n} = {k: v | some k, v in x}; {"name": "bob"} = {k: v | some k, v in x; v == n} } }"#,
    r#"p if { x := input.x; {"name": n} = {k: v | some k, v in x}; {"name": [1 | n]} = {k: [1] | some k, _ in x} }"#,
    r#"p if { x := input.x; y == [1 | x]; z == [y | x]; z = [[1]] }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; n == "eve" }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; not n == "eve" }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; n in ["eve"] }"#,
    r#"p := upper(n) if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
    r#"p := n.a if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
    r#"p := [n | true] if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
    r#"p := $"{n}" if { x := input.x; {"name": n} = {k: v | some k, v in x} }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; every y in [1] { y != n } }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; y := [n] }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x}; [n | true] }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | {"name": v} = {j: u | some j, u in x}; k := "name"} }"#,
];

const REFUSED_HERE: &[&str] = &[
    r#"p := y if { x := input.x; f(y, [1 | x]) }
f(a, b) if { a = 1; b == [1] }"#,
    r#"p := y if { x := input.x; [y, [1 | x]] }"#,
    r#"p := [y, z] if { x := input.x; [y, [1 | x]] == [z, [1]] }"#,
    r#"p if { x := input.x; [y, [1 | x]] == [z, [1]] }"#,
    r#"p := n if { x := input.x; not {"nope": n} = {k: v | some k, v in x} }"#,
    r#"p := [n] if { x := input.x; not {"nope": n} = {k: v | some k, v in x} }"#,
    r#"p if { x := input.x; _ != [1 | x] }"#,
    r#"p := y if { x := input.x; y = [input.x | x] with input.x as z }"#,
    r#"p := y if { x := input.x; y = [1 | x] with input.x as z }"#,
    r#"p := y if { x := input.x; y == [1 | x] with input.x as z }"#,
    r#"p := n if { x := input.x; [a, {a: n}] == ["name", {k: v | some k, v in x}] }"#,
    r#"p := n if { x := input.x; [{a: n}, a] == [{k: v | some k, v in x}, "name"] }"#,
    r#"p if { x := input.x; z == {y, [1 | x]} }"#,
    r#"p if { x := input.x; [z, w] == [{y, 2}, [1 | x]] }"#,
    r#"p := z if { x := input.x; z == [y, [1 | x]] }"#,
    r#"p if { x := input.x; not z == [y, [1 | x]] }"#,
    r#"p if { x := input.x; not z == {y, [1 | x]} }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x} with input as n }"#,
    r#"p := n if { x := input.x; {"name": n} = {k: v | some k, v in x} with input.x as n }"#,
];
