//! Tests the meaning of policy text where a small mistake changes the result.
//! Unless a comment says otherwise, the expected refusals and results are those
//! of OPA 1.22.2, whose own cases cover few of these.

use crate::{agree, refusal};

const INPUT: &str =
    r#"{"a": true, "f": false, "g": false, "n": 1, "s": "abc", "b": [1, 2], "o": {"x": 1}}"#;
const DATA: &str = r#"{"zz": {"k": 1}}"#;

#[track_caller]
fn refused(policies: &[&str]) {
    let loads: Vec<&&str> = policies
        .iter()
        .filter(|text| {
            let policy = format!("package t\n{text}\n");
            rego_rust::Engine::load(&[("t.rego", &policy)]).is_ok()
        })
        .collect();
    assert!(loads.is_empty(), "these load:\n{loads:#?}");
}

/// A condition that is accidentally outside its rule's body doesn't become a
/// rule of its own.
#[test]
fn a_condition_outside_a_body_is_refused() {
    refused(&[
        "p if input.a; input.f",
        "p if input.a; data.zz",
        "p if input.a\ninput.f",
        "p if input.a\ndata.zz.k",
        "p if input.a\ninput[\"f\"]",
        "p if {input.f, input.g}",
        "p if {input.a,}",
        "p if {input.a};\nq := 1",
        "p if {input.a} with input.a as false",
        "input.f := 2",
        "data.f := 2",
        "input.f if input.a",
        "p := 1; q := 2",
        "p := 1;",
        "import input.a; p := 1",
        "p[\"a\"]",
        "p.a",
        "p.a.b.c",
        "p := 1\nq.r.s",
        "p := 1\nq.r[input.s]",
        // A `;` must be between two statements.
        "p if {input.a;}",
        "p if {input.a;;input.b}",
        "p := [x | x := 1;]",
        "p if { every x in [1] { x == 1; } }",
    ]);
    let message = refusal("p if input.a\ninput.f");
    assert!(message.contains("must not shadow input"), "{message}");
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("p if {\ninput.a\ninput.f }", "undefined"),
            ("p if {input.a; input.n == 1}", "true"),
            ("p := 1 q := 2", "1"),
        ],
    );
}

#[test]
fn an_else_needs_a_body_before_it_and_a_constant_head() {
    refused(&[
        "p[x] := 1 if { false; some x in [\"a\"] } else := 3",
        "p[x].y := 1 if { some x in [\"a\"]; false } else := 3",
        "p[input.s] := 1 if false else := 2",
        "p.q[input.s] := 1 if false else := 2",
        "p.q[[x]] := 1 if {false; x := 1} else := 2",
        "p contains 1 if false else := 2",
        "p := 1 else := 2",
        "p := input.zz else := 2",
        "p if input.f else := 3 else := 4",
        "p if input.f else if {input.a, input.b}",
        "p if input.f else if {\"a\": 1}",
    ]);
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("p.x := 1 if false else := 2", "{\"x\": 2}"),
            ("p[1] := 1 if false else := 2", "{1: 2}"),
            ("p if input.f else if {input.a}", "true"),
        ],
    );
}

/// After `if`, braces that can be read as a term are a term. Only a set literal
/// that stands alone, such as `{input.f}`, is a body.
#[test]
fn braces_after_if() {
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("p if {input.f | input.g}", "true"),
            ("p if {input.a | true; true}", "true"),
            ("p if {x | x := 1}", "true"),
            ("p if {input.f | input.g} else := 3", "true"),
            ("p if {(input.f | input.g)}", "undefined"),
            ("p if {input.a: input.f}", "true"),
            ("p if {}", "true"),
            ("p if {input.f}", "undefined"),
            ("p if {input.f} == {false}", "true"),
            ("p if {input.f}\n== {false}", "true"),
            ("p if {input.f}[x]", "undefined"),
            ("p if {{input.f}}", "true"),
        ],
    );
}

#[test]
fn a_pair_before_in() {
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("p := 0, 1 in [1]", "true"),
            ("x := 0, 1 in [1]\np := x", "true"),
            ("p contains 0, 1 in [1]", "{true}"),
            ("p if { x := 0, 1 in [1]; x }", "true"),
            ("p if { x = 0, 1 in [1]; x }", "true"),
            ("p if { not 0, 2 in [1] }", "true"),
            ("p := 0, 1 in [1] in [true]", "true"),
            ("p := 0, (1 in [1]) in [true]", "true"),
            ("p[0, 1 in [1]] := 1", "{true: 1}"),
            ("p := y if { y := input with input as 0, 1 in [1] }", "true"),
            // In an array or a call, the comma separates terms instead, unless
            // parentheses surround the whole `0, 1 in [1]`.
            ("p := [0, 1 in [1]]", "[0, true]"),
            ("f(x, y) := y\np := f(0, 1 in [1])", "true"),
            ("p := [(0, 1 in [1])]", "[true]"),
        ],
    );
}

#[test]
fn an_import_hides_a_rule_of_the_same_name() {
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("import input.a\na := 5\np := a", "true"),
            ("import data.zz as y\ny := 5\np := y", "{\"k\": 1}"),
            ("import input.n\nn := 5 if n == 1\np := n", "1"),
            ("import input.a\na := 5\np := data.t.a", "5"),
        ],
    );
}

#[test]
fn heads_and_defaults_that_opa_refuses() {
    refused(&[
        "f() := 1\np := f()",
        "f(input.a) := 1",
        "f([input.a]) := 1",
        "f(data.zz) := 1",
        "f(count([1])) := 1",
        "f(1 + 1) := 1",
        "default p := {\"a\": count([1])}",
        "default p := [count([1])]",
        "default p := {\"a\": input.x}",
        "default p := {count([1]): 1}",
        "default p := $\"a{input.n}\"",
        "default p := [1 in [1]]",
        "default f(x, x) := 1",
        "contains := 1",
        "with := 1",
        "import data.x as in",
        "import data.x as contains",
        "import data.x.in",
        "import data.x[\"default\"]",
        "p := x if { [x, 1] := [2, 3] }",
        "p := x if { [x, \"a\"] := [2, \"a\"] }",
        "p := x if { {\"a\": x, \"b\": 1} := {\"a\": 1, \"b\": 1} }",
        "p := x if { x := 1 with data.t as {\"q\": 3} }",
        "p := x if { x := data.zz with data.t.p as 1 }",
    ]);
    // OPA ends the evaluation for the first of these, and reads the second as
    // `f(x) := true`.
    refused(&[
        "p := x if { x := input.b with input.b[0] as 3 }",
        "p := 1\nf(x)",
    ]);
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("f() := 1\np := f", "1"),
            ("default p := [[x | x := input.n]]", "[[1]]"),
            ("default f(_, _) := 3\np := f(1, 1)", "3"),
        ],
    );
}

#[test]
fn signs_and_names() {
    refused(&[
        "p if not not true",
        "p := -(1)",
        "p := --1",
        "p := -\"a\"",
        "p := -[1]",
        "p := -true",
        "p := 3 - -(1)",
        "p := input. a",
        "p := input.o. x",
        "p. q := 1",
        "import data. x",
    ]);
    agree(
        "",
        DATA,
        INPUT,
        &[
            ("p := - 1", "-1"),
            ("p := - input.n", "-1"),
            ("p := 2 * -input.o.x", "-2"),
            ("p := -count(input.b)", "-2"),
            ("p := 3 -(1)", "2"),
        ],
    );
}

/// Tests `and`, `or`, and the new `not`. An operand without braces doesn't give
/// a variable a value. Braces are a body or a value, depending on their
/// position.
#[test]
fn operands_of_and_or_and_not() {
    let new = |text: &str| format!("import rego.v2\n{text}");
    let texts: Vec<String> = [
        "p if not input.zz[i]",
        "p if not input.zz[_]",
        "p if not x = 1",
        "p if not x := 1",
        "p if input.b[i] == 1 and input.a",
        "p if input.b[_] == 1 and input.a",
        "p if input.a or input.b[_]",
        "p if x := 1 and input.a",
        "p if input.a and (x = 1)",
        "p if input.a and {1, 2}",
        "p if {1, 2} == {2, 1} and input.a",
        "p if input.a and {input.b | input.b}",
        "p if not {{1} | {2}}",
        "p if input.a and some x in [1]",
        "p if some x in [1] and input.a",
        "p if input.a with input.a as true and input.a",
        "p if input.a and print(1)",
        "p if not not input.a",
        "p if () and input.a",
    ]
    .map(new)
    .into();
    refused(&texts.iter().map(String::as_str).collect::<Vec<_>>());
    agree(
        "import rego.v2",
        DATA,
        INPUT,
        &[
            ("p if {input.f}", "undefined"),
            ("p if {input.f} and input.a", "undefined"),
            ("p if ({input.f}) and input.a", "true"),
            ("p if input.a and {x := 1; x == 2}", "undefined"),
            ("p if not {input.f; input.a}", "true"),
            ("p if not (not input.f)", "undefined"),
            ("p if (input.f with input.f as true) and input.a", "true"),
            ("p if { i := 0; not input.zz[i] }", "true"),
            ("p if { not input.zz[i]; i = 1 }", "true"),
            ("p if { x == 1 and input.a; x = 1 }", "true"),
            ("p if input.f and input.f or input.a", "true"),
            ("p := or({1}, {2})", "{1, 2}"),
            ("p if input.a and {({1} | {2})}", "true"),
        ],
    );
}

/// `package data.a` is `data.data.a`.
#[test]
fn a_package_is_named_as_it_is_written() {
    let engine = rego_rust::Engine::load(&[("t.rego", "package data.t\np := 1")]);
    let engine = engine.expect("the policy loads");
    let empty = crate::empty();
    for (path, found) in [("data.t.p", 0), ("data.data.t.p", 1)] {
        let query = engine.query(path).expect("the query loads");
        let results = engine
            .eval(&query, &empty, None, &rego_rust::Options::default())
            .expect("it evaluates");
        assert_eq!(results.len(), found, "{path}");
    }
}

/// OPA's formatter keeps this form, and OPA's test files use it.
#[test]
fn keys_after_a_term_in_brackets() {
    for (policy, want) in [
        ("p := [x | x := ({1} | {2})[_]]", "[1, 2]"),
        ("p := (split(\"a b\", \" \"))[0]", "\"a\""),
        ("xs := [7]\np := (xs)[0]", "7"),
        ("p := ({\"a\": {\"b\": 1}}).a.b", "1"),
        ("p if not ({1} | {2})[3]", "true"),
        ("p if { (input.none)\n[1] }", "undefined"),
    ] {
        assert_eq!(crate::p(policy), want, "{policy}");
    }
    for policy in ["p := (input).a", "p := (input.a)[0]", "p := (\"abc\")[0]"] {
        assert!(
            crate::refusal(policy).contains("rego_parse_error"),
            "{policy}"
        );
    }
}

/// `package_path` returns the path under which the rules of the module are
/// loaded, however the package is written.
#[test]
fn a_package_is_told_as_it_is_loaded() {
    let mut loaded = 0;
    for package in [
        "package a",
        "\u{feff}package a.b",
        "# c\npackage # c\n a[\"b\"].c",
        "package a[`b`]",
        "package a[ # c\n\"b\"\n]",
        "package a[\"b\\u002ec\"][`d\ne`]",
        "package data",
        "package data.a",
        "package data[`a`].b",
        "package a[\"\"]",
        "package a import data.b",
        "package a.input.data",
        "package a.b p := 0",
        "package a . b",
        "package a. b",
        "package a.default",
        "package data.data",
    ] {
        let text = format!("{package}\nprobe := 1\n");
        let path = rego_rust::package_path("t.rego", &text);
        let engine = match rego_rust::Engine::load(&[("t.rego", &text)]) {
            Ok(engine) => engine,
            // The error can be in the rest of the module.
            Err(_) => continue,
        };
        loaded += 1;
        let path = path.unwrap_or_else(|error| panic!("{package}: {error}"));
        let names: Vec<_> = path.iter().map(|name| format!("[{name:?}]")).collect();
        let query = engine.query(&format!("data{}.probe = 1", names.concat()));
        let data = rego_rust::json::parse("{}").unwrap();
        let found = engine.eval(&query.unwrap(), &data, None, &rego_rust::Options::default());
        assert_eq!(found.unwrap().len(), 1, "{package}: {path:?}");
    }
    assert!(loaded >= 13, "{loaded}");
    for none in [
        "",
        "a",
        "packages.a",
        "package",
        "package 1",
        "package a[1]",
        "package a[b]",
    ] {
        let error = rego_rust::package_path("t.rego", none).unwrap_err();
        assert_eq!(error.code, rego_rust::LoadCode::Parse, "{none}");
        assert!(
            rego_rust::Engine::load(&[("t.rego", none)]).is_err(),
            "{none}"
        );
    }
}
