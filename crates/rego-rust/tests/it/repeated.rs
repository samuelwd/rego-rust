//! Tests what an evaluation returns if it evaluates the same thing again, and a
//! call in it can return a different value each time.
//!
//! OPA's command line has one such function, which creates a signature.
//! `recorded/repeated.jsonl` has the results of OPA 1.22.2 with
//! `io.jwt.encode_sign` and ES256 instead of `acme.next`, which counts its
//! calls here.

use super::empty;
use rego_rust::{
    Cancel, Engine, EvalCode, Function, FunctionError, Host, Limits, Options, Type, Value, json,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

/// Returns a function whose result is the number of its earlier calls, and the
/// counter.
fn next() -> (Function, Arc<AtomicI64>) {
    let calls = Arc::new(AtomicI64::new(0));
    let own = calls.clone();
    let run = move |_: &[Value]| Ok(Some(own.fetch_add(1, Ordering::Relaxed).into()));
    let next = Function::new("acme.next", [Type::Any], Type::Number, run);
    (next.with_nondeterministic(true), calls)
}

/// Returns the value of `data.t.p` as JSON, `undefined` if there is none, or
/// the code of the error.
fn answer(modules: &[(&str, &str)], functions: &[Function], options: &Options) -> String {
    let add = |host: Host, function: &Function| host.with_function(function.clone());
    let host = functions.iter().fold(Host::default(), add);
    let engine = Engine::load_with_host(modules, host);
    let engine = engine.unwrap_or_else(|e| panic!("{e}\n{modules:?}"));
    let query = engine.query("data.t.p = x").expect("the query loads");
    match engine.eval(&query, &empty(), Some(&empty()), options) {
        Ok(all) => (all.first()).map_or("undefined".into(), |row| json::to_json(&row["x"])),
        Err(error) => error.code.as_str().into(),
    }
}

fn one(policy: &str, functions: &[Function]) -> String {
    let policy = format!("package t\n{policy}");
    answer(&[("t.rego", &policy)], functions, &Options::default())
}

#[test]
fn a_function_gives_one_value_for_the_same_arguments() {
    let (next, _) = next();
    for line in include_str!("recorded/repeated.jsonl").lines() {
        let line = json::parse(line).expect("a line is JSON");
        let text = |key| line.get_str(key).and_then(Value::as_str).expect("a text");
        let ours = one(text("policy"), std::slice::from_ref(&next));
        let theirs = text("answer").replace(' ', "");
        assert_eq!(ours, theirs, "{}", text("policy"));
    }
}

#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
#[test]
fn a_function_that_signs_gives_one_token() {
    let key = r#"{"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#;
    let raw = r#"s(x) := io.jwt.encode_sign_raw("{\"alg\": \"ES256\"}", x, json.marshal(key))"#;
    let made = r#"s(x) := io.jwt.encode_sign({"alg": "ES256"}, {"a": x}, key)"#;
    for sign in [raw, made] {
        let policy = format!(
            "key := {key}\n{sign}\np := [s(\"1\") == s(\"1\"), [1 | not s(\"1\") == s(\"1\")]]"
        );
        assert_eq!(one(&policy, &[]), "[true,[]]");
    }
}

/// Reads rules one by one, and as parts of their package. OPA evaluates `o[1]`
/// only for its key, and evaluates all of `o` separately. Here both use the
/// same value.
#[test]
fn a_rule_gives_one_value_however_it_is_read() {
    let rules = "package u
s contains acme.next(1)
o[k] := acme.next(k) if some k in [1, 2]
m[k] contains acme.next(k) if some k in [1, 2]
c := acme.next(1)
default d := 1
d := acme.next(1)
q.a := acme.next(1)
q[k] := acme.next(1) if some k in [1, 2]
r.a.b := acme.next(1)
r[k] := 1 if some k in [1, 2]
n.v.w := acme.next(1)
f(_) := s";
    for p in [
        "[x == data.u, x.s == data.u.s, x.o == data.u.o, x.m == data.u.m, x.c == data.u.c, x.d == data.u.d] if x := data.u",
        "[x.q == data.u.q, x.q.a == data.u.q.a, x.r == data.u.r, x.n.v == data.u.n.v] if x := data.u",
        "[x[0] == x[1], x[0] == data.u.s] if { x := [y | some i in [1, 2]; i > 0; y := data.u.s] }",
        "[a == b.o[1], a == c[1]] if { a := data.u.o[1]; b := data.u; c := data.u.o }",
        "[a == b.q.a, a == c.a] if { a := data.u.q.a; b := data.u; c := data.u.q }",
        "[x == data.u[k]] if { some k, x in data.u; k == \"s\" }",
        "[data.u.f(1) == data.u.s, x.s == data.u.f(2)] if { x := data.u }",
        "[x.s == y.s, x.s == data.u.s] if { x := data.u; y := data[\"u\"] }",
    ] {
        let policy = format!("package t\np := {p}");
        let modules = [("u.rego", rules), ("t.rego", &*policy)];
        let ours = answer(&modules, &[next().0], &Options::default());
        assert!(ours.contains("true"), "{ours}: {p}");
        assert!(!ours.contains("false"), "{ours}: {p}");
    }
}

/// A value can depend on what a `with` replaces. Values from outside the `with`
/// are therefore not reused inside, and the reverse, as in OPA.
#[test]
fn a_value_is_kept_for_one_world() {
    let policy = "d := 1\nf(x) := [acme.next(x), d]\n\
                  p := [a, b, c] if { a := f(1); b := f(1) with data.t.d as 2; c := f(1) }";
    assert_eq!(one(policy, &[next().0]), "[[0,1],[1,2],[0,1]]");
}

/// A `with` replaces a function that `h` calls with one that can return
/// different values. Equal calls of `h` in a statement still share one result,
/// in whatever order the `with` names the replacements. In OPA, they can differ
/// (`docs/differences.md`).
#[test]
fn any_replacement_may_give_something_else_each_time() {
    let calls = "[h(\"a\"), h(\"a\")]";
    let (varies, other) = ("with lower as acme.next", "with upper as trim_space");
    for with in [
        varies.to_owned(),
        format!("{varies} {other}"),
        format!("{other} {varies}"),
    ] {
        let policy = format!("h(x) := lower(x)\np := x if x := {calls} {with}");
        assert_eq!(one(&policy, &[next().0]), "[0,0]", "{with}");
    }
}

/// Checks how often the function runs. As in OPA, a call without a value isn't
/// cached.
#[test]
fn only_a_value_is_kept() {
    for (policy, want, runs) in [
        (
            "f(x) := acme.next(x)\np := [f(1), f(1), f(2)]",
            "[0,0,1]",
            2,
        ),
        (
            "f(x) := acme.next(x) < 0\np := [f(1), f(1)]",
            "[false,false]",
            1,
        ),
        (
            "f(x) := acme.next(x)\np := [[1 | not f(1) < 0], [1 | f(1) < 0]]",
            "[[1],[]]",
            1,
        ),
        (
            "f(x) if acme.next(x) < 0\np := [[1 | f(1)], [1 | f(1)]]",
            "[[],[]]",
            2,
        ),
        (
            "f(x) := y if { acme.next(x); y := to_number(\"a\") }\np := [[1 | f(1)], [1 | f(1)]]",
            "[[],[]]",
            2,
        ),
        // The first call has no value, and the next one has a value.
        (
            "f(x) if acme.next(x) > 0\np := [[1 | f(1)], [1 | f(1)], [1 | f(1)]]",
            "[[],[1],[1]]",
            2,
        ),
        (
            "default f(_) := 7\nf(x) if acme.next(x) < 0\np := [f(1), f(1)]",
            "[7,7]",
            1,
        ),
        // `g` doesn't call `acme.next`, so equal calls of `g` don't share a
        // result: `g(1)` and `g(1.0)` keep their spelling.
        (
            "g(x) := x\nf(x) := acme.next(x)\np := [g(1), g(1.0), f(1)]",
            "[1,1.0,0]",
            1,
        ),
    ] {
        let (next, calls) = next();
        assert_eq!(one(policy, &[next]), want, "{policy}");
        assert_eq!(calls.load(Ordering::Relaxed), runs, "{policy}");
    }
}

/// Tests how a function can reach `acme.next` indirectly through replacements,
/// computed keys, comprehensions, template strings, and nested statements.
#[test]
fn every_way_to_such_a_call_is_seen() {
    for rest in [
        "f(x) := y if y := count([x]) with count as acme.next",
        "g(x) := acme.next(x)\nf(x) := y if y := count([x]) with count as g",
        "g(x) := acme.next(x)\nh(x) := count([x])\nf(x) := y if y := h(x) with count as g",
        "f(x) := y if y := data.u.r with input as x",
        "f(x) := y if y := data.u[input.k] with input as {\"k\": \"r\", \"x\": x}",
        "f(x) := y if { some k in [\"r\"]; y := data.u[k] with input as x }",
        "f(x) := y if y := count([x]) with count as data.u.r",
        "f(x) := [y | y := acme.next(x)]",
        "f(x) := {y | y := acme.next(x)}",
        "f(x) := {\"a\": y | y := acme.next(x)}",
        "f(x) := $\"{acme.next(x)}\"",
        "f(x) := y if { x == 9; y := 1 } else := acme.next(x)",
        "f(x) := y if { every z in [1] { z > 0; acme.next(x) < 2 }; y := acme.next(x) }",
        "f(x) := y if { not acme.next(x) > 5; y := acme.next(x) }",
    ] {
        let policy = format!("package t\n{rest}\np := [f(1) == f(1), [1 | not f(1) == f(1)]]");
        let modules = [
            ("t.rego", &*policy),
            ("u.rego", "package u\nr := acme.next(1)"),
        ];
        let ours = answer(&modules, &[next().0], &Options::default());
        assert_eq!(ours, "[true,[]]", "{rest}");
    }
    // The `with` belongs to the query.
    let host = Host::default().with_function(next().0);
    let policy = "package t\nf(x) := count([x])\np := [f(1) == f(1), [1 | not f(1) == f(1)]]";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let query = engine.query("x := data.t.p with count as acme.next");
    let query = query.expect("the query loads");
    let all = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(all.expect("it evaluates")[0]["x"].to_string(), "[true, []]");
}

#[test]
fn an_error_ends_it_as_before() {
    let halt = Function::new("acme.halt", [Type::Any], Type::Any, |_| {
        Err(FunctionError::halt("no"))
    });
    let halt = halt.with_nondeterministic(true);
    let conflict = "f(x) := acme.next(x) if x > 0\nf(x) := acme.next(x) if x > 0\np if not f(1)";
    for (policy, code) in [
        (
            "f(x) := acme.halt(x)\np := [1 | not f(1); not f(1)]",
            "eval_builtin_error",
        ),
        (conflict, "eval_conflict_error"),
    ] {
        assert_eq!(one(policy, &[next().0, halt.clone()]), code);
    }
}

/// A failed call isn't cached, so the next call has an error with the same
/// location as the first.
#[test]
fn a_repeated_error_has_the_same_place() {
    let host = Host::default()
        .with_function(next().0)
        .with_print(|_, _| {});
    let rest = "f(x) := y if {\n  acme.next(x)\n  y := to_number(\"a\")\n}";
    for p in [
        "p := f(1)",
        "p if print(f(1), f(1))",
        "p if { print(f(2), 1); f(1) }",
    ] {
        let policy = format!("package t\n{rest}\n{p}");
        let engine = Engine::load_with_host(&[("t.rego", &policy)], host.clone());
        let engine = engine.expect("it loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let strict = Options::default().with_strict(true);
        let error = engine.eval(&query, &empty(), None, &strict).unwrap_err();
        assert_eq!(error.code, EvalCode::Builtin, "{p}");
        let at = error.location.expect("a place");
        assert_eq!((at.row, at.col), (4, 8), "{p}");
    }
}

/// An evaluation that is cancelled halfway doesn't leave cached values for the
/// next one.
#[test]
fn nothing_is_kept_past_an_evaluation() {
    let cancel = Cancel::new();
    let ends = cancel.clone();
    let runs = Arc::new(AtomicI64::new(0));
    let own = runs.clone();
    let stop = Function::new("acme.stop", [Type::Any], Type::Any, move |args| {
        if own.fetch_add(1, Ordering::Relaxed) == 1 {
            ends.cancel();
        }
        Ok(Some(args[0].clone()))
    });
    let host = Host::default().with_function(stop.with_nondeterministic(true));
    let policy = "package t\nf(x) := [y | some y in x; acme.stop(y)]\np := [f([1, 2]), f([1, 2])]";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let options = Options::default().with_cancel(cancel);
    let error = engine.eval(&query, &empty(), None, &options).unwrap_err();
    assert_eq!(error.code, EvalCode::Cancelled);
    for round in 1..3 {
        let all = engine.eval(&query, &empty(), None, &Options::default());
        assert_eq!(
            all.expect("it evaluates")[0]["x"].to_string(),
            "[[1, 2], [1, 2]]"
        );
        assert_eq!(runs.load(Ordering::Relaxed), 2 + 2 * round);
    }
}

#[test]
fn what_is_kept_counts_toward_the_size() {
    let small = Options::default().with_limits(Limits::default().with_size(1 << 20));
    let policy = |f: &str| {
        format!("package t\nf(x) := x if {f}\np if every x in numbers.range(1, 9000) {{ f(x) }}")
    };
    let of = |f| answer(&[("t.rego", &policy(f))], &[next().0], &small);
    assert_eq!(of("x > 0"), "true");
    assert_eq!(of("acme.next(x) >= 0"), "size_exceeded");
}

/// Looking up long arguments counts steps at every call.
#[test]
fn long_arguments_count_toward_the_steps() {
    let policy = "package t\nf(x) := count(x) if acme.next(1) >= 0
p if every i in numbers.range(1, 1000) { i > 0; f(input.x) > 0 }";
    let host = Host::default().with_function(next().0);
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let input = |length| {
        Value::object(vec![(
            "x".into(),
            Value::array(vec!["a".repeat(length).into(); 10]),
        )])
    };
    let limits = Limits::default().with_steps(500_000);
    let options = Options::default().with_limits(limits);
    assert!(
        engine
            .eval(&query, &empty(), Some(&input(10)), &options)
            .is_ok()
    );
    let error = engine.eval(&query, &empty(), Some(&input(10_000)), &options);
    assert_eq!(error.unwrap_err().code, EvalCode::Budget);
}

/// In strict mode, a rule whose condition comes after a call that can fail is
/// in two lists of the index. The rule must only be tried once, because trying
/// it twice would give two values.
#[test]
fn a_rule_is_tried_once_in_strict_mode() {
    let input = json::parse(r#"{"b": "x", "k": "a", "n": 1}"#).expect("the input is JSON");
    let others = |head: &str| {
        let one = |k: &str| format!("{head} if input.k == \"{k}\"\n");
        ["b", "c", "d"].map(one).concat()
    };
    let behind =
        "{ upper(input.b) == \"X\"; input.k == \"a\"; print(\"tried\"); x := acme.next(1) }";
    let set = "{ to_number(input.n) > 0; input.n == 1; print(\"tried\"); x := acme.next(1) }";
    let number = |k: usize| format!("s contains \"no\" if input.n == {k}\n");
    for policy in [
        format!("p := x if {behind}\n{}", others("p := \"no\"")),
        format!(
            "p := f(1)\nf(_) := x if {behind}\n{}",
            others("f(_) := \"no\"")
        ),
        format!(
            "p := count(s) - 1\ns contains x if {set}\n{}",
            [2, 3, 4].map(number).concat()
        ),
        // The condition is on the argument.
        format!(
            "p := f(input.k)\nf(k) := x if {{ upper(input.b) == \"X\"; k == \"a\"; print(\"tried\"); x := acme.next(1) }}\n{}",
            ["b", "c", "d"]
                .map(|k| format!("f(\"{k}\") := \"no\"\n"))
                .concat()
        ),
    ] {
        let policy = format!("package t\n{policy}");
        let modules = [("t.rego", &*policy)];
        for (indexed, strict) in [(true, false), (true, true), (false, true)] {
            let (next, calls) = next();
            let printed = Arc::new(AtomicI64::new(0));
            let lines = printed.clone();
            let host = Host::default().with_function(next).with_print(move |_, _| {
                lines.fetch_add(1, Ordering::Relaxed);
            });
            let engine = match indexed {
                true => Engine::load_with_host(&modules, host),
                false => Engine::load_unindexed_with_host(&modules, host),
            };
            let engine = engine.unwrap_or_else(|e| panic!("{e}\n{policy}"));
            assert_eq!(engine.indexes().is_empty(), !indexed, "{policy}");
            let query = engine.query("data.t.p = x").expect("the query loads");
            let options = Options::default().with_strict(strict);
            let found = engine.eval(&query, &empty(), Some(&input), &options);
            let found = found.unwrap_or_else(|e| panic!("{e}, strict {strict}\n{policy}"));
            assert_eq!(found[0]["x"].to_string(), "0", "strict {strict}\n{policy}");
            assert_eq!(
                calls.load(Ordering::Relaxed),
                1,
                "strict {strict}\n{policy}"
            );
            assert_eq!(
                printed.load(Ordering::Relaxed),
                1,
                "strict {strict}\n{policy}"
            );
        }
    }
}

/// Tests the same with `io.jwt.encode_sign`. OPA's results are a token and `1`.
/// The first policy only checks how its token starts.
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
#[test]
fn a_rule_that_signs_is_tried_once_in_strict_mode() {
    let sign = r#"io.jwt.encode_sign({"alg": "ES256"}, {}, {"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"})"#;
    let token = format!(
        "p := startswith(token, \"ey\")
token := x if {{ upper(input.b) == \"X\"; input.k == \"a\"; x := {sign} }}
token := \"no\" if input.k == \"b\"
token := \"no\" if input.k == \"c\"
token := \"no\" if input.k == \"d\""
    );
    let set = format!(
        "p := count(s)
s contains x if {{ to_number(input.n) > 0; input.n == 1; x := {sign} }}
s contains 2 if input.n == 2
s contains 3 if input.n == 3
s contains 4 if input.n == 4"
    );
    let strict = Options::default().with_strict(true);
    for (policy, want) in [(token, "true"), (set, "1")] {
        let found = super::answers(&policy, r#"{"b": "x", "k": "a", "n": 1}"#, &strict);
        assert_eq!(found, Ok(vec![want.into()]));
    }
}
