//! Tests which policies the type check refuses and which it accepts. OPA 1.22.2
//! gives the same result for each policy.

use crate::refusal;
use rego_rust::{Engine, Function, Host, LoadCode, LoadError, Type};
use std::fmt::Write as _;
use std::time::Instant;

/// Checks that each policy is refused because of its types, with `why` in the
/// message.
#[track_caller]
fn refused(why: &str, policies: &[&str]) {
    for policy in policies {
        let refused = refusal(policy);
        assert!(
            refused.contains("rego_type_error") && refused.contains(why),
            "{policy}\n{refused}"
        );
    }
}

#[track_caller]
fn loads(policies: &[&str]) {
    for policy in policies {
        if let Err(error) = Engine::load(&[("t.rego", &format!("package t\n{policy}"))]) {
            panic!("{policy}\n{error}");
        }
    }
}

#[test]
fn values_that_are_never_equal() {
    refused(
        "match error",
        &[
            "p if null = true",
            "p if 1 == \"1\"",
            "p if [1, 2] = [1, 2, 3]",
            "p if [1, 2, 3] = [1, 2, \"3\"]",
            "p if {\"a\": 1} == {\"a\": 1, \"b\": 2}",
            "p if {1, 2} == {\"a\"}",
            "p if \"a\" == count(input.xs)",
            "p if { x := 1; x = \"a\" }",
            "p if { x = \"a\"; x = 1 }",
            "p if { x := [\"a\", 1]; x[_] = null }",
            "p if { some x in [1, 2]; x == \"a\" }",
            "p if { [x, y] := [1, \"a\"]; x == y }",
            "p if { {\"a\": x} = {\"a\": 1}; x == \"a\" }",
            "p if [1] == [x | x := \"a\"]",
            "p if not 1 == \"a\"",
            "p := \"a\" in [1, 2]",
            "p := \"a\", 1 in [1, 2]",
            "p if 1 == $\"{input.a}\"",
            "p if object.union({}, {}) == 1",
            "r := 1\np if r == \"a\"",
            "r contains 1\np if { some x in r; x == \"a\" }",
            "r.a := 1\nr.b := \"b\"\np if r.a == r.b",
            "f(x) := count(x)\np if f(input.a) == \"a\"",
            "p := 1 if input.a else := 2 if \"a\" == 1",
        ],
    );
}

#[test]
fn values_that_may_be_equal() {
    loads(&[
        "p if input.a == 1",
        "p if data.elsewhere.a == 1",
        "p if { x := [\"a\", 1]; x[_] = 1 }",
        "p if { x := {\"a\": input.a}; x.a == 1 }",
        "p if { some x in [1, \"a\"]; x == \"a\" }",
        "p if { x := {input.a: 1}; x == {\"b\": 1} }",
        "p if { x := []; x[_] == \"a\" }",
        "p if { x := {}; x[_] == \"a\" }",
        "r := 1 if input.a\nr := \"a\" if input.b\np if r == \"a\"",
        "default r := null\nr := input.a\np if r == 1",
        "r := 1 if input.a else := \"a\"\np if r == \"a\"",
        "r[\"a\"] := input.a\nr[\"b\"] := input.b\np if r == {\"a\": 1}",
        "f(x) := x\np if f(1) == \"a\"",
        "p if 1 != \"a\"",
        "p if 1 < \"a\"",
    ]);
}

#[test]
fn arguments() {
    refused(
        "invalid argument(s)",
        &[
            "p := count(1)",
            "p := lower(1)",
            // In the first of these, `v` is an argument of `f`. In the second,
            // `v` receives the result of `f`.
            "f(a, b) := 1\np if { f(1, v); lower(v); v = 1 }",
            "f(a, b) := 1\np if { f(1, 2, v); lower(v) }",
            "p := sum([1, \"a\"])",
            "p := 1 + \"a\"",
            "p := {1} | [1]",
            "p := {} | {1}",
            "p := concat(\",\", [1])",
            "p if startswith(input.a, 1)",
            "a := \"foo\"\np := sum([1, a])",
            "p := x if { x := \"a\"; abs(x) }",
            "p := [x | x := abs(\"a\")]",
            "p if not startswith(1, \"a\")",
            "p if { y := count([1]); upper(y) }",
            "f([a, b]) := a\np := f(1)",
            "f({\"a\": 1}) := 1\np := f({\"a\": \"b\"})",
            "f(1) := 1\np := f(\"a\")",
        ],
    );
    refused("lower: invalid argument(s): argument 1", &["p := lower(1)"]);
    loads(&[
        "p := lower(input.a)",
        "p := sum([1, input.a])",
        "p if every x in [1] { x == \"a\" }",
        "p := 1 in 2",
        "p := {1} | set()",
        "p := object.get({}, \"a\", 1)",
        "f(1) := 1\nf(\"a\") := 2\np := f(\"a\")",
        "f(x) := 1 if is_string(x)\np := f(1)",
        "p := json.unmarshal(\"1\") + 1",
    ]);
}

#[test]
fn numbers_of_arguments() {
    refused(
        "arity mismatch",
        &["p := count()", "f(x, y) := x\np := f(1)"],
    );
    refused(
        "arity mismatch",
        &["p := count([], 1, 2)", "f(x) := x\np := f(1, 2, 3)"],
    );
    loads(&["p if count([], 0)", "f(x) := x\np if f(1, y)"]);
}

/// This is the main purpose of the check: with `not`, a misspelled key would
/// grant access.
#[test]
fn references_to_nothing() {
    refused(
        "undefined ref",
        &[
            "config := {\"admin\": \"alice\"}\nallow if not input.user == config.admn",
            "p if { x := {\"a\": 1}; x.b }",
            "f(a, b) := 1\np if { f(v.a, v); v = \"a\" }",
            "p if { x := [1]; x[1] }",
            "p if { x := [1]; x[\"a\"] }",
            "p if { x := []; x[0] }",
            "p if { x := {}; x.a }",
            "p if { x := set(); x.a }",
            "p if { x := \"a\"; x[0] }",
            "p if { x := 1; x.a.b }",
            "p if { x := {\"a\": {\"b\": 1}}; x.a.c }",
            "p if { x := {[1], [2]}; x[[\"a\"]] }",
            "r := {\"a\": 1}\np if { x := 1; r[x] }",
            "r contains 1\np if r.a",
            "r.a.b := 1\np if data.t.r.a.b.c",
            "p if { some x in [{\"a\": 1}]; x.b }",
            "p := [y | x := {\"a\": 1}; y := x.b]",
        ],
    );
    loads(&[
        "p if input.a.b",
        "p if data.elsewhere.a",
        "p if data[1]",
        "p if data.t.missing",
        "p if { x := {\"a\": input.x}; x.a.b.c }",
        "p if { x := [{\"a\": 1}, {\"b\": 1}]; x[_].b }",
        "p if { k := \"foo\"; x := {k: 1}; x.bar }",
        "p if { x := []; i := 0; x[i] }",
        "p if { x := {\"a\"}; x.a }",
        "r[x] := 1 if some x in input.a\np if r.b",
        "r[x].a := 1 if some x in input.a\nr[x].b := 2 if some x in input.b\np if r.c.b",
    ]);
}

#[test]
fn types_with_a_replacement() {
    refused(
        "",
        &[
            "f(_) := true\nmock(_, _) := \"a\"\nq if f(1) with f as mock",
            "f(_) := 1\nq if time.now_ns() with time.now_ns as f",
            "b := true\nq if { x := b with b as 1; lower(x) == \"a\" }",
            "a := true\nc := 1\nq if lower(a) == \"a\" with c as \"a\"",
            "q if { x := \"a\"; sum([1, x]) == 1 with input as 1 }",
            "q if lower(\"a\") == 1 with lower as count",
        ],
    );
    loads(&[
        "b := true\nq if b == \"a\" with b as \"a\"",
        "b := true\na := b\nc := a\nq if lower(c) == \"a\" with b as \"a\"",
        "f(_) := true\na := f(1)\nq if lower(a) == \"a\" with f as \"a\"",
        "b := true\nq if { x := b with b as \"a\"; lower(x) == \"a\" }",
        "f(x) := x\nr := {1} if input.x with f as lower\nq if { v := r with f as lower; v.a }",
        "q if input.a.b with input as {\"a\": 1}",
    ]);
}

/// The type that a key finds depends on which rules were checked before. OPA
/// checks rules in source order, but checks the rules that a rule reads before
/// that rule.
#[test]
fn rules_are_checked_in_the_order_of_opa() {
    loads(&[
        "s[k] := {\"a\": 1} if some k in input.ks\ns.b.b := 2 if input.v\nq := s[1].b if input.a",
        "s[k].a := {\"c\": 1} if some k in input.ks\ns[k].b := {\"d\": 2} if some k in input.ks\nq := s[1].b.c if input.a",
        // The rule can't read any key of `g`, so the type of `g` isn't known
        // yet when it is checked.
        "p if { y := 1; g[y] }\ng[\"a\"] := 1",
        "p if { some y in [1, 2]; g[y] }\ng[\"a\"] := 1",
        "p if { y := 1; [1 | g[y]] }\ng[\"a\"] := 1",
    ]);
    refused(
        "undefined ref",
        &[
            "q := s[1].b if input.a\ns[k] := {\"a\": 1} if some k in input.ks\ns.b.b := 2 if input.v",
            "q := s[1].b.c if input.a\ns[k].a := {\"c\": 1} if some k in input.ks\ns[k].b := {\"d\": 2} if some k in input.ks",
            "g[\"a\"] := 1\np if { y := 1; g[y] }",
            "p if { x := count(input.a); g[x] }\ng[\"a\"] := 1",
            "p if { [y, _] := [1, 2]; g[y] }\ng[\"a\"] := 1",
            "p if { y := 1; [1 | z := y; g[z]] }\ng[\"a\"] := 1",
        ],
    );
}

#[test]
fn messages_say_what_and_where() {
    let policy = "package t\n\nconfig := {\"admin\": \"alice\"}\n\nallow if not input.user == config.admn\n\nq if 1 == \"a\"\n\nr := count(1)\n";
    let error = Engine::load(&[("t.rego", policy)]).expect_err("refused");
    assert_eq!(error.code, LoadCode::Type);
    assert_eq!(error.location.row, 5, "{error}");
    assert!(error.message.contains("config.admn"), "{error}");
    assert!(error.message.contains("\"admin\""), "{error}");
    // The error must name the actual mistake, and not that `f` has no type
    // because of it.
    let policy = "package t\ng(v) := 1 if f(2)\nf(v) := 1 if { v4 := 0; v4.a }\nf(v) := 2 if v > 1";
    let error = Engine::load(&[("t.rego", policy)]).expect_err("refused");
    assert_eq!(error.location.row, 3, "{error}");
    let refused = refusal("q if 1 == \"a\"");
    assert!(
        refused.contains("number") && refused.contains("string"),
        "{refused}"
    );
}

/// Names and keys can be as long as the source, so an error only shows how they
/// start.
#[test]
fn messages_have_an_end() {
    let long = "k".repeat(100_000);
    for (policy, most) in [
        (format!("c := {{\"{long}\": 1}}\nr := c.nope"), 500),
        (format!("c := {{\"a\": 1}}\nr := c[\"{long}\"]"), 500),
        (format!("r if {long} > 1"), 2100),
        (format!("r := {long}(1)"), 2100),
        (
            format!("{long} := 1\n{long} := input.x\ndefault {long} := 1\ndefault {long} := 2"),
            2100,
        ),
    ] {
        let policy = format!("package t\n{policy}");
        let error = Engine::load(&[("t.rego", &policy)]).expect_err("refused");
        let (code, shown) = (error.code, error.message.len());
        assert!(shown < most, "{code:?}: {shown}, {:.80}", error.message);
        assert!(error.message.contains("..."), "{:.80}", error.message);
    }
}

#[test]
fn a_query_has_types_too() {
    let policy = "package t\nconfig := {\"admin\": \"alice\"}\nf(x) := count(x)";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    for query in [
        "data.t.config.admn",
        "x := data.t.config; x.admn",
        "data.t.f([1]) = \"a\"",
        "1 = \"a\"",
        "count(1)",
        "data.t.config.admin = 1",
        "x := []; data.t.config with input as x[0]",
        "x := [1 | data.t.config with input as [1 | 1 = \"a\"]]",
        // The statements in the value of an inner `with` are ordered too.
        "[1 | true with input as {1 | some _, _ in v.a; v = 1}]",
        "every _ in [] { true with input.c as {1 | v.a < input.c; v = 1} }",
    ] {
        let error = engine.query(query).expect_err(query);
        assert_eq!(error.code, LoadCode::Type, "{query}: {error}");
    }
    for query in [
        "data.t.config.admin",
        "data.t.nothing",
        "x = data.t",
        "1 == \"a\"",
        "x := []; every y in [1] { y == 1; data.t.config with input as x[0] }",
        "x := []; y := [1 | data.t.config with input as x[0]]",
    ] {
        engine.query(query).expect(query);
    }
}

/// Loads a policy whose check could take very long. Checks that it ends in
/// time, and returns the result.
#[track_caller]
fn ends(policy: &str) -> Result<(), LoadCode> {
    let before = Instant::now();
    let loaded = Engine::load(&[("t.rego", policy)]);
    let took = before.elapsed().as_secs();
    let most = if cfg!(debug_assertions) { 240 } else { 20 };
    assert!(took < most, "{took} seconds");
    loaded.map(|_| ()).map_err(|error| error.code)
}

#[test]
fn hostile_types_end() {
    // In each of the two chains, a rule's type contains the type of the
    // previous rule twice.
    let mut twice = String::from("package t\na0 := [1]\nb0 := [1]\n");
    for at in 1..60 {
        let last = at - 1;
        let _ = writeln!(
            twice,
            "a{at} := [a{last}, a{last}]\nb{at} := [b{last}, b{last}]"
        );
    }
    twice.push_str("p if a59 == b59\n");
    assert_eq!(ends(&twice), Err(LoadCode::TooLarge));

    // Each type is one level deeper than the previous one.
    let deep = |rules: usize| {
        let mut policy = String::from("package t\na0 := 1\n");
        for at in 1..rules {
            let _ = writeln!(policy, "a{at} := {{\"a\": a{}}}", at - 1);
        }
        policy
    };
    assert_eq!(ends(&deep(900)), Ok(()));
    assert_eq!(ends(&deep(3000)), Err(LoadCode::TooLarge));

    // Long chains of rules and functions are accepted.
    let mut chain = String::from("package t\na0 := 1\nf0(x) := x\n");
    for at in 1..3000 {
        let last = at - 1;
        let _ = writeln!(chain, "a{at} := a{last}\nf{at}(x) := f{last}(x)");
    }
    assert_eq!(ends(&chain), Ok(()));

    // The members of the set all have different types, and the rule goes
    // through all of them.
    let mut many = String::from("package t\n");
    for at in 0..20_000 {
        let _ = writeln!(many, "a contains {{\"k{at}\": 1}}");
    }
    many.push_str("p if { some x in a; some y in a; x == y }\n");
    let _ = ends(&many);

    // The check goes through a comprehension again at each level.
    let mut nested = String::from("package t\np := ");
    nested.push_str(&"[x | x := ".repeat(60));
    nested.push('1');
    nested.push_str(&"]".repeat(60));
    let _ = ends(&nested);
}

/// Tests small sources that make the check read much: a key as long as the
/// source, which is read for each of many types and at each level, and
/// arguments that are read again for each `else`.
#[test]
fn long_keys_and_arguments_are_counted() {
    let several = |count: usize| {
        let each = (0..count).map(|at| format!("{{\"k{at}\": 1}}, "));
        format!(
            "package t\ns := {{{}{{input.y: 1}}}}\n",
            each.collect::<String>()
        )
    };
    let key = |zeros: usize| format!("{{[{}{{0}}]: x}}", "0, ".repeat(zeros));
    let policy = format!("{}p if {{ some x; s[_] = {} }}", several(3000), key(20_000));
    assert_eq!(ends(&policy), Err(LoadCode::TooLarge));

    let mut nested = several(500);
    nested.push_str("p := x0 if {\n");
    for at in 0..10 {
        let _ = write!(nested, "x{at} := [y{at} | y{at} := {at}; ");
    }
    let each: String = (0..10).map(|at| format!("y{at}, ")).collect();
    let _ = write!(nested, "z := [{each}1]; some x; s[_] = {}", key(5000));
    nested.push_str(&"]".repeat(10));
    nested.push_str("\n}\n");
    assert_eq!(ends(&nested), Err(LoadCode::TooLarge));

    let mut given = format!("package t\nf([x{}]) := 1 if input.a", ", 1".repeat(20_000));
    given.push_str(&" else := 1 if input.b".repeat(2000));
    assert_eq!(ends(&given), Err(LoadCode::TooLarge));
}

/// Many variables get their values from one pattern, in a body that the check
/// goes through again for each statement after the pattern.
#[test]
fn a_pattern_of_many_variables_is_counted() {
    let vars: String = (0..40_000).map(|at| format!("v{at}, ")).collect();
    let ones = "1, ".repeat(40_000);
    let policy =
        format!("package t\np if {{ [x, {vars}1] = [[{vars}c0], {ones}1]\nc0 = c1 + 1\nc1 = 1 }}");
    assert_eq!(ends(&policy), Err(LoadCode::TooLarge));
}

/// Loads a policy with functions of the host, or with a hook for `print`. `opa
/// check --capabilities` accepts functions that are declared like these.
fn with(host: Host, policy: &str) -> Result<Engine, LoadError> {
    Engine::load_with_host(&[("t.rego", &format!("package t\n{policy}"))], host)
}

fn added() -> Host {
    let all = [
        ("acme.risk", vec![Type::String], Type::Number),
        ("acme.pick", vec![Type::Array, Type::Object], Type::Any),
        ("acme.now", vec![], Type::String),
        ("acme.tags", vec![Type::Set], Type::Set),
        ("acme.list", vec![Type::Any], Type::Array),
        ("acme.map", vec![Type::Null, Type::Boolean], Type::Object),
    ];
    let add = |host: Host, (name, args, result)| {
        host.with_function(Function::new(name, args, result, |_| Ok(None)))
    };
    all.into_iter().fold(Host::default(), add)
}

#[test]
fn functions_of_the_host() {
    let refused = [
        ("invalid argument(s)", "p := acme.risk(1)"),
        ("invalid argument(s)", "p if acme.risk(\"a\", \"b\")"),
        ("invalid argument(s)", "p := acme.pick({1}, {\"a\": 1})"),
        ("invalid argument(s)", "p := acme.pick([1], {1})"),
        ("invalid argument(s)", "p := acme.pick(input.x, 1)"),
        ("invalid argument(s)", "p := acme.tags([1])"),
        ("invalid argument(s)", "p := acme.map(null, 1)"),
        ("invalid argument(s)", "p if not acme.risk(1)"),
        ("invalid argument(s)", "p := $\"{acme.risk(1)}\""),
        ("invalid argument(s)", "g(x) := acme.risk(x)\np := g(1)"),
        // The result of the call has a type too.
        ("invalid argument(s)", "p := lower(acme.risk(\"a\"))"),
        (
            "invalid argument(s)",
            "r := acme.risk(\"a\")\np := lower(r)",
        ),
        (
            "invalid argument(s)",
            "p if { acme.risk(\"a\", x); lower(x) }",
        ),
        ("match error", "p if acme.risk(\"a\") == \"x\""),
        ("undefined ref", "p := acme.list(1).a"),
        ("undefined ref", "p if { x := acme.now(); x.a }"),
        ("arity mismatch", "p := acme.risk()"),
        ("arity mismatch", "p := acme.risk(\"a\", 1, 2)"),
        ("undefined function", "p := acme.nope(\"a\")"),
        // A `with` replaces the function, but doesn't change the types of its
        // arguments and result.
        (
            "invalid argument(s)",
            "r := acme.risk(\"a\")\np if lower(r) with acme.risk as lower",
        ),
        (
            "invalid argument(s)",
            "p if acme.risk(1) with acme.risk as count",
        ),
        (
            "match error",
            "p if acme.risk(\"a\") == \"b\" with acme.risk as lower",
        ),
        ("arity mismatch", "p if input.x with acme.risk as acme.pick"),
        ("arity mismatch", "p if input.x with acme.now as acme.risk"),
        (
            "arity mismatch",
            "f(x) := x + 1\np if input.x with acme.now as f",
        ),
    ];
    for (why, policy) in refused {
        let error = with(added(), policy).expect_err(policy);
        assert_eq!(error.code, LoadCode::Type, "{policy}");
        assert!(error.message.contains(why), "{policy}\n{error}");
    }
    let loads = [
        "p if acme.risk(\"a\", 2)",
        "p := acme.pick([1], {\"a\": 1}).x.y",
        "p := acme.pick(input.x, input.y)",
        "p := lower(acme.now())",
        "p := acme.list(1)[0].a",
        "p := acme.map(null, true).a.b",
        "p := x if { some x in acme.tags({1}); lower(x) }",
        "p if { x := input.now; acme.risk(x) }",
        "p if acme.risk(\"a\") == 1 with acme.risk as \"b\"",
        "p if input.x with acme.risk as count",
        "p if input.x with count as acme.risk",
        "f(x) := x\np if input.x with acme.risk as f",
        "f(x) := x\np if f(\"a\") with f as acme.risk",
    ];
    for policy in loads {
        with(added(), policy).unwrap_or_else(|error| panic!("{policy}\n{error}"));
    }

    let engine = with(added(), "p := 1").expect("it loads");
    assert!(engine.query("x := acme.risk(\"a\") + 1").is_ok());
    for query in ["acme.risk(1)", "lower(acme.risk(\"a\"))"] {
        let error = engine.query(query).expect_err(query);
        assert_eq!(error.code, LoadCode::Type, "{query}");
    }
}

/// As in `opa check`. Without a hook, the calls are removed before the check,
/// as in OPA's Go API.
#[test]
fn arguments_of_print() {
    let hook = || Host::default().with_print(|_, _| ());
    for policy in [
        "p if print()",
        "p if print(1 == \"a\")",
        "p if { x := {\"a\": 1}; print(x, x.a, input.b, null, {1}, [y | y := x.a]) }",
        "f(1) := 1\np if { print(f(input.a)) }",
        "p if { every x in [1] { print(x, \"a\"); x == 1 } }",
    ] {
        with(hook(), policy).unwrap_or_else(|error| panic!("{policy}\n{error}"));
    }
    for policy in [
        "p if print(count(1))",
        "p if { x := 1; print(\"a\", lower(x)) }",
        "p if { x := {\"a\": 1}; print(x.b) }",
        "f(1) := 1\np if print(f(\"a\"))",
        "p if { some x in [1]; print(lower(x)) }",
    ] {
        let error = with(hook(), policy).expect_err(policy);
        assert_eq!(error.code, LoadCode::Type, "{policy}");
        with(Host::default(), policy).unwrap_or_else(|error| panic!("{policy}\n{error}"));
    }
}

/// The most functions that a host may add, each with the most parameters.
#[test]
fn many_functions_of_the_host() {
    let host = (0..1000).fold(Host::default(), |host, at| {
        let name = format!("acme.f{at}");
        host.with_function(Function::new(name, [Type::Object; 100], Type::Set, |_| {
            Ok(None)
        }))
    });
    let args = vec!["{}"; 100].join(", ");
    let mut policy = String::new();
    for at in 0..1000 {
        let _ = writeln!(policy, "p if acme.f{at}({args}) == {{1}}");
    }
    with(host.clone(), &policy).expect("it loads");
    let _ = writeln!(policy, "p if acme.f0({args}) == 1");
    assert_eq!(with(host, &policy).unwrap_err().code, LoadCode::Type);
}
