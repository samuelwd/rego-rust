//! Tests of `Host::with_allowed_builtins`: which functions a policy can call,
//! and all the ways to call one. `opa check --capabilities` of OPA 1.22.2
//! returns the same errors if the same functions are missing.

use super::empty;
use rego_rust::{Engine, Function, Host, LoadCode, LoadError, Options, Type, Value, builtins};

/// OPA's names for the syntax that calls a function and isn't in `builtins()`.
const SYNTAX: [&str; 2] = ["internal.print", "internal.template_string"];

/// Allows every function except the named ones.
fn all_but(left_out: &[&str]) -> Host {
    let names = builtins().into_iter().map(|(name, _)| name).chain(SYNTAX);
    let names = names.chain(["eq"]);
    Host::default().with_allowed_builtins(names.filter(|name| !left_out.contains(name)))
}

fn load(policy: &str, host: Host) -> Result<Engine, LoadError> {
    Engine::load_with_host(&[("t.rego", &format!("package t\n{policy}\n"))], host)
}

#[track_caller]
fn refused(policy: &str, left_out: &str) {
    let all = load(policy, all_but(&[]).with_print(|_, _| ()));
    assert!(all.is_ok(), "{policy}: {all:?}");
    let host = all_but(&[left_out]).with_print(|_, _| ());
    let error = load(policy, host).expect_err(policy);
    let want = format!("undefined function {left_out}");
    assert_eq!(
        (error.code, error.message),
        (LoadCode::Type, want),
        "{policy}"
    );
}

/// Covers every place in a policy that can contain a call.
#[test]
fn a_function_that_is_not_allowed_is_refused_at_each_place() {
    for policy in [
        "p := count([1])",
        "p if count([1]) == 1",
        "p if not count([1]) == 2",
        "p := 1 if false\nelse := count([1])",
        "p := 1 if false\nelse := 2 if count([1]) == 1",
        "p[count([1])] := 1",
        "p contains count([1])",
        "p := [1 | count([1])]",
        "p := {1 | count([1])}",
        "p := {1: count([1]) | true}",
        "p := input[count([1])]",
        "p := data.x[count([1])]",
        "p := {\"a\": [{count([1])}]}",
        "p := sum([count([1])])",
        "p := count([1]) + 1",
        "p := f(count([1]))\nf(x) := x",
        "f(x) := count(x)",
        "default f(_) := 1\nf(x) := count(x)",
        "default p := [1 | count([1])]",
        "p if { x = count([1]); x }",
        "p if { x := count([1]); x }",
        "p if { some x in [count([1])]; x }",
        "p if { some count([1]) in [1] }",
        "p if count([1]) in [1]",
        "p if { every x in [count([1])] { x } }",
        "p if { every x in [1] { count([x]) } }",
        "p := $\"a{count([1])}\"",
        "p if print(count([1]))",
        "p if { input.a with input.b as count([1]) }",
        "p if { input.a with data.b as count([1]) }",
        "p if { lower(\"a\") with lower as count([1]) }",
        "p if { sum([1]) with sum as count }",
        "p if { sum([1]) with sum as f }\nf(x) := count(x)",
        "p if { f([1]) with f as count }\nf(x) := 1",
        "p if { count([1]) with count as 5 }",
        "import future.keywords.not\np if not { count([1]) == 2 }",
        "import future.keywords.and\np if input.a and count([1]) == 1",
        "import future.keywords.or\np if input.a or count([1]) == 1",
        "unused := count([1])\np := 1",
    ] {
        refused(policy, "count");
    }
}

/// Operators, and some other syntax, are calls of functions too.
#[test]
fn what_is_written_without_a_name_has_one() {
    for (policy, name) in [
        ("p := input.a + 1", "plus"),
        ("p := input.a - 1", "minus"),
        ("p := {1} - {2}", "minus"),
        ("p := input.a * 1", "mul"),
        ("p := input.a / 1", "div"),
        ("p := input.a % 2", "rem"),
        ("p := {1} & {2}", "and"),
        ("p := {1} | {2}", "or"),
        ("p if input.a == 1", "equal"),
        ("p if input.a != 1", "neq"),
        ("p if input.a < 1", "lt"),
        ("p if input.a <= 1", "lte"),
        ("p if input.a > 1", "gt"),
        ("p if input.a >= 1", "gte"),
        ("p if input.a in [1]", "internal.member_2"),
        ("p if input.a, 1 in [1]", "internal.member_3"),
        ("p if input.a = 1", "eq"),
        ("p if { x := input.a; x }", "eq"),
        ("p := [x | x := 1]", "eq"),
        ("p if { some x in [1]; x }", "eq"),
        ("p if { some i, x in [1]; x > i }", "eq"),
        ("p if { every x in [1] { x } }", "eq"),
        ("p if print(\"x\")", "internal.print"),
        ("p if walk([1], x)", "walk"),
        ("p := walk([1])[_]", "walk"),
        ("p := rego.metadata.rule()", "rego.metadata.rule"),
        (
            "p := 1 if false\nelse := rego.metadata.chain()",
            "rego.metadata.chain",
        ),
        ("p := [1 | rego.metadata.chain()]", "rego.metadata.chain"),
    ] {
        refused(policy, name);
    }
    let error = load(
        "p := $\"a{input.x}\"",
        all_but(&["internal.template_string"]),
    );
    let error = error.expect_err("a template string");
    assert_eq!(error.code, LoadCode::Compile);
    assert_eq!(error.message, "template-strings are not supported");
}

/// An empty allowlist still permits policy-defined functions and syntax that
/// doesn't require a built-in function.
#[test]
fn an_empty_list_leaves_what_is_no_call() {
    let host = || Host::default().with_allowed_builtins::<&str>([]);
    for policy in [
        "p := 1",
        "p if input.a",
        "p if not input.a",
        "p contains input.a",
        "p := f(input.a)\nf(x) := x",
        "default p := -1\np := 2 if input.a\nelse := 3",
        "p if { some x; input[x] }",
        "p if { input.a with input.a as 5 }",
        "count(x) := x\np := count(1)",
        // Without a `print` hook, the call and its arguments are ignored.
        "p if print(count([1]))",
    ] {
        load(policy, host()).unwrap_or_else(|error| panic!("{policy}: {error}"));
    }
    // A query that only reads a value also calls nothing.
    let engine = load("p := 1", host()).expect("no call");
    engine.query("data.t.p").expect("no call");
    let error = engine.query("data.t.p = x").expect_err("`=` is one");
    assert_eq!(error.message, "undefined function eq");
}

#[test]
fn each_function_can_be_left_out() {
    for (name, arity) in builtins() {
        if name.starts_with("internal.") || matches!(name, "opa.runtime" | "http.send") {
            continue;
        }
        let policy = format!("p if {name}({})", vec!["input.a"; arity].join(", "));
        let error = load(&policy, all_but(&[name])).expect_err(name);
        assert_eq!(error.message, format!("undefined function {name}"));
    }
}

#[test]
fn a_query_and_the_text_it_was_given_are_held_to_the_list() {
    let engine = load("p := 1", all_but(&["count", "plus"])).expect("no call of them");
    for (query, name) in [
        ("x = count([1])", "count"),
        ("x = [y | y := count([1])]", "count"),
        ("sum([1]) with sum as count", "count"),
        ("x = 1 + 1", "plus"),
    ] {
        let error = engine.query(query).expect_err(query);
        assert_eq!(
            error.message,
            format!("undefined function {name}"),
            "{query}"
        );
    }
    engine.query("x = sum([1])").expect("it is in the list");
}

#[test]
fn every_module_is_held_to_the_list() {
    let modules = [
        ("a.rego", "package a\nimport data.b\np := b.q"),
        ("b.rego", "package b\nq := count([1])"),
    ];
    let error = Engine::load_with_host(&modules, all_but(&["count"])).expect_err("b.rego");
    assert_eq!(
        error.to_string(),
        "b.rego:2:6: rego_type_error: undefined function count"
    );
}

/// OPA allows functions registered by the host in addition to the built-ins
/// on the allowlist.
#[test]
fn a_function_of_the_host_is_always_allowed() {
    let double = Function::new("double", vec![Type::Number], Type::Number, |args| {
        Ok(Some(args[0].clone()))
    });
    let host = Host::default()
        .with_allowed_builtins(["eq"])
        .with_function(double);
    let engine = load("p := double(4)", host).expect("the host added it");
    let query = engine.query("data.t.p = x").expect("a query");
    let results = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(results.expect("a result")[0]["x"].to_string(), "4");
}

/// A name in the list doesn't enable a function that needs a setting. An
/// unknown name has no effect.
#[test]
fn a_name_in_the_list_only_allows() {
    let host = Host::default().with_allowed_builtins(["eq", "opa.runtime", "no.such.function"]);
    let error = load("p := opa.runtime()", host.clone()).expect_err("no runtime");
    assert_eq!(error.code, LoadCode::Unsupported);
    load(
        "p := opa.runtime()",
        host.clone().with_runtime(Value::null()),
    )
    .expect("it has one");
    let error = load("p := no.such.function()", host).expect_err("no function");
    assert_eq!(error.message, "undefined function no.such.function");
}

/// A rule can have the same name as a built-in function that isn't in the list.
#[test]
fn a_rule_may_have_the_name_of_a_function_that_is_left_out() {
    let policy = "sum := 3\np if { f(1) == 3 with f as sum }\nf(x) := x";
    load(policy, all_but(&["sum"])).expect("`sum` is the rule");
    let policy = "count := 1\np if { 1 == 1 with count as 2 }";
    load(policy, all_but(&["count"])).expect("`count` is the rule");
}
