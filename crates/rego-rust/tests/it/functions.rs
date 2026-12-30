//! Tests of functions that the host adds.
//!
//! OPA's command line can't add a function, so OPA's results come from policies
//! that use a built-in function instead (`recorded/custom.jsonl`), and the
//! function here does the same as that built-in. For everything else, the
//! reference is OPA's source (`Function1` and `memoize` in `v1/rego/rego.go`,
//! `v1/topdown/builtins.go`; Apache 2.0) and its documentation:
//! <https://www.openpolicyagent.org/docs/extensions>.

use super::empty;
use rego_rust::{
    Bindings, Engine, EvalCode, EvalError, Function, FunctionError, Host, Limits, LoadCode,
    Options, Type, Value, json,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

type Given = Result<Option<Value>, FunctionError>;

/// Does the same as `to_number` for the texts of these tests.
fn number() -> Function {
    Function::new("acme.number", [Type::String], Type::Number, |args| {
        let text = args[0].as_str().unwrap_or_default();
        let number = text.parse::<i64>();
        let number = number.map_err(|e| FunctionError::new(e.to_string()))?;
        Ok(Some(number.into()))
    })
}

/// Returns a function that takes `parameters` arguments of any type, and a
/// counter of its calls.
fn counted(
    name: &str,
    parameters: usize,
    run: impl Fn(&[Value]) -> Given + Send + Sync + 'static,
) -> (Function, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let own = calls.clone();
    let function = Function::new(name, vec![Type::Any; parameters], Type::Any, move |args| {
        own.fetch_add(1, Ordering::Relaxed);
        run(args)
    });
    (function, calls)
}

fn host(functions: impl IntoIterator<Item = Function>) -> Host {
    let add = |host: Host, function| host.with_function(function);
    functions.into_iter().fold(Host::default(), add)
}

fn run(engine: &Engine, input: &str, options: &Options) -> Result<Vec<Bindings>, EvalError> {
    let query = engine.query("data.t.p = x").expect("the query loads");
    let input = json::parse(input).expect("the input is JSON");
    engine.eval(&query, &empty(), Some(&input), options)
}

/// Returns the value of `p`, `undefined`, or the code of the error. Checks that
/// the result is the same with and without the index.
#[track_caller]
fn answer(policy: &str, functions: &[Function], input: &str, options: &Options) -> String {
    let policy = format!("package t\n{policy}");
    let modules = [("t.rego", policy.as_str())];
    let host = host(functions.iter().cloned());
    let one = |engine: Engine, plain: bool| {
        let options = options.clone().with_plain(plain);
        match run(&engine, input, &options) {
            Ok(all) => (all.first()).map_or("undefined".into(), |row| json::to_json(&row["x"])),
            Err(error) => error.code.as_str().into(),
        }
    };
    let indexed = Engine::load_with_host(&modules, host.clone());
    let indexed = one(indexed.unwrap_or_else(|e| panic!("{e}\n{policy}")), false);
    let plain = Engine::load_unindexed_with_host(&modules, host).expect("it loads");
    assert_eq!(indexed, one(plain, true), "{policy}");
    indexed
}

#[test]
fn a_function_is_where_a_built_in_can_be() {
    let functions = [number()];
    for line in include_str!("recorded/custom.jsonl").lines() {
        let line = json::parse(line).expect("a line is JSON");
        let text = |key| line.get_str(key).and_then(Value::as_str).expect("a text");
        let policy = text("policy").replace("to_number", "acme.number");
        for (key, strict) in [("answer", false), ("strict", true)] {
            let options = Options::default().with_strict(strict);
            let ours = answer(&policy, &functions, r#"{"id": 7}"#, &options);
            let built_in = answer(text("policy"), &[], r#"{"id": 7}"#, &options);
            assert_eq!(ours, built_in, "strict: {strict}\n{policy}");
            let theirs = match json::parse(text(key)) {
                Ok(value) => json::to_json(&value),
                Err(_) => text(key).into(),
            };
            // OPA's index skips this rule, so OPA doesn't report its error in
            // strict mode.
            if strict && policy.contains("input.nope ==") {
                assert_eq!((&*ours, &*theirs), ("eval_builtin_error", "undefined"));
                continue;
            }
            assert_eq!(ours, theirs, "strict: {strict}\n{policy}");
        }
    }
}

#[test]
fn a_query_may_call_one() {
    let host = host([number()]);
    let engine = Engine::load_with_host(&[], host).expect("it loads");
    let query = engine.query(r#"x := acme.number("3")"#).expect("it loads");
    let all = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(all.expect("it evaluates")[0]["x"], Value::from(3));
    let query = engine.query(r#"x := acme.number("3") with acme.number as count"#);
    let all = engine.eval(
        &query.expect("it loads"),
        &empty(),
        None,
        &Options::default(),
    );
    assert_eq!(all.expect("it evaluates")[0]["x"], Value::from(1));
    let error = engine.query(r#"acme.number("3", 1, 2)"#).unwrap_err();
    assert_eq!(error.code, LoadCode::Type);
    // Only an engine that was loaded with the function has it.
    let without = Engine::load(&[]).expect("it loads");
    let error = without.query(r#"acme.number("3")"#).unwrap_err();
    assert!(error.message.contains("undefined function acme.number"));
}

/// A name in the policy hides a function, as it hides a built-in function.
#[test]
fn a_rule_hides_a_function() {
    let policy = "package t\nacme := 1\np := acme.number(\"3\")";
    let error = Engine::load_with_host(&[("t.rego", policy)], host([number()])).unwrap_err();
    assert!(error.message.contains("undefined function"), "{error}");
}

/// Like `Memoize` in OPA. Results are cached by the arguments as they are
/// written, and hold for the whole evaluation.
#[test]
fn a_call_with_the_same_arguments_runs_once() {
    let policy = "a := acme.f(1)
b := x if x := acme.f(1) with input as 3
p := [a, a, b, acme.f(1.0), acme.f(1), acme.g(1), [1 | not acme.u(1); not acme.u(1)], [1 | not acme.e(1); not acme.e(1)]]";
    let (f, f_calls) = counted("acme.f", 1, |args| Ok(Some(args[0].clone())));
    let (g, g_calls) = counted("acme.g", 1, |_| Ok(Some(2.into())));
    let (u, u_calls) = counted("acme.u", 1, |_| Ok(None));
    let (e, e_calls) = counted("acme.e", 1, |_| Err(FunctionError::new("no")));
    let policy = format!("package t\n{policy}");
    let host = host([f, g, u, e]);
    let engine = Engine::load_with_host(&[("t.rego", &policy)], host).expect("it loads");
    for round in 1..3 {
        let all = run(&engine, "{}", &Options::default()).expect("it evaluates");
        assert_eq!(all[0]["x"].to_string(), "[1, 1, 1, 1.0, 1, 2, [1], [1]]");
        let calls = [&f_calls, &g_calls, &u_calls, &e_calls].map(|c| c.load(Ordering::Relaxed));
        assert_eq!(calls, [2 * round, round, round, round]);
    }
}

#[test]
fn a_nondeterministic_function_runs_each_time() {
    let next = AtomicUsize::new(0);
    let next = move |_: &[Value]| {
        let next = next.fetch_add(1, Ordering::Relaxed);
        Ok(Some(i64::try_from(next).expect("it is small").into()))
    };
    let next = Function::new("acme.next", [], Type::Number, next).with_nondeterministic(true);
    let policy = "r := acme.next()\np := [acme.next(), acme.next(), r, r]";
    let policy = format!("package t\n{policy}");
    let engine = Engine::load_with_host(&[("t.rego", &policy)], host([next])).expect("it loads");
    let all = run(&engine, "{}", &Options::default()).expect("it evaluates");
    // A rule is evaluated once and keeps its value.
    assert_eq!(all[0]["x"].to_string(), "[0, 1, 2, 2]");
}

#[test]
fn an_error_that_halts_ends_every_evaluation() {
    let halt = |name| {
        Function::new(name, [Type::Any], Type::Any, |_| {
            Err(FunctionError::halt("no"))
        })
    };
    let functions = [halt("acme.halt"), number()];
    for policy in [
        "p if not acme.halt(1)",
        "p := [1 | acme.halt(1)]",
        "p if { true } else if { true }\np if { acme.halt(1) }\np := false if { false }",
        "p := count({1 | acme.halt(1)})",
        "g(x) := acme.halt(x)\np if not g(1)",
        "p := 1 if { x := count([1]) with count as acme.halt }",
        "p if { some x in [1]; not acme.halt(x) }",
        "p := $\"{acme.halt(1)}\"",
        "default p := 1\np := 2 if { input.b; not acme.halt(1) }",
    ] {
        for strict in [false, true] {
            let options = Options::default().with_strict(strict);
            let got = answer(policy, &functions, r#"{"b": true}"#, &options);
            assert_eq!(got, "eval_builtin_error", "{policy}");
        }
    }
    // For each kind of index, the index could skip these rules, but the call
    // before the condition must still happen.
    for (condition, other) in [
        ("input.b == \"r\"", "input.b == \"a#\""),
        ("input.b == 0", "input.b == #"),
        ("input.b == null", "input.c == #"),
        ("input.b == false", "input.c == #"),
        ("input.b == [1]", "input.c == #"),
        ("input.b in {1, 2}", "input.b in {1#, 2#}"),
        ("\"r\" in input.l", "\"a#\" in input.l"),
        (
            "some x in input.l; x == \"r\"",
            "some x in input.l; x == \"a#\"",
        ),
        ("input.l[_] == \"r\"", "input.l[_] == \"a#\""),
        ("startswith(input.s, \"r\")", "startswith(input.s, \"a#\")"),
        ("endswith(input.s, \"r\")", "endswith(input.s, \"a#\")"),
        ("contains(input.s, \"r\")", "contains(input.s, \"a#\")"),
        (
            "glob.match(\"r*\", [], input.s)",
            "glob.match(\"a#*\", [], input.s)",
        ),
        ("input.c[0] == 1; input.b == 0", "input.b == #"),
    ] {
        for (head, asks) in [
            ("p", ""),
            ("s contains 1", "p if count(s) == 0"),
            ("o.a", "p if not o.a"),
            ("f(_)", "p if not f(1)"),
            ("p := 2 if { false } else := 1", ""),
        ] {
            let one = |body: &str| format!("{head} if {{ {body} }}\n");
            let others = (1..9).map(|at| one(&other.replace('#', &at.to_string())));
            let others = others.collect::<String>();
            let halts = one(&format!("acme.halt(1); {condition}"));
            let policy = format!("{asks}\n{halts}{others}");
            let input = r#"{"b": true, "l": ["x", "y"], "s": "xyz"}"#;
            let got = answer(&policy, &functions, input, &Options::default());
            assert_eq!(got, "eval_builtin_error", "{policy}");
            // The index does skip the rules if the call comes after the
            // condition, because OPA doesn't make the call either.
            let halts = one(&format!("{condition}; acme.halt(1)"));
            let policy = format!("{asks}\n{halts}{others}");
            let got = answer(&policy, &functions, input, &Options::default());
            let nothing = if asks.is_empty() { "undefined" } else { "true" };
            assert_eq!(got, nothing, "{policy}");
        }
    }
    // A function's rule can be skipped because of its arguments, before its
    // body is evaluated.
    let rules = (1..9).map(|at| format!("f({at}, x) if {{ acme.halt(1); x == {at} }}\n"));
    let rules = rules.collect::<String>();
    for (call, want) in [("f(3, 9)", "eval_builtin_error"), ("f(9, 9)", "true")] {
        let policy = format!("p if not {call}\n{rules}");
        let got = answer(&policy, &functions, "{}", &Options::default());
        assert_eq!(got, want, "{policy}");
    }
    let error = Engine::load_with_host(
        &[("t.rego", "package t\np := acme.halt(1)")],
        host(functions),
    );
    let error = run(&error.expect("it loads"), "{}", &Options::default()).unwrap_err();
    assert_eq!(error.message, "acme.halt: no");
}

/// The index and the lookup tables skip rules and members. They must not skip a
/// call that would end the evaluation in OPA.
#[test]
fn no_shortcut_hides_a_call() {
    let (f, calls) = counted("acme.f", 1, |args| {
        if args[0] == Value::from(2) {
            return Err(FunctionError::halt("two"));
        }
        Ok(Some(args[0].clone()))
    });
    let functions = [f];
    for (policy, want) in [
        (
            "p if { some x in input.l; acme.f(x) == 3; x == 3 }",
            "eval_builtin_error",
        ),
        (
            "p if { some x in input.l; y := acme.f(x); y == 3 }",
            "eval_builtin_error",
        ),
        (
            "p if { some i; acme.f(input.l[i]) == 3 }",
            "eval_builtin_error",
        ),
        ("p if { some x in input.l; x == 3; acme.f(x) == 3 }", "true"),
        (
            "p if { every x in input.l { acme.f(x) < 3 } }",
            "eval_builtin_error",
        ),
        (
            "p if { acme.f(2); input.k == 9 }\np if input.k == 1",
            "eval_builtin_error",
        ),
        (
            "p := acme.f(1)\np := 1 if { input.k == 1; acme.f(2) }",
            "eval_builtin_error",
        ),
        ("g(1) := acme.f(2)\ng(2) := 2\np := g(2)", "2"),
        (
            "g(1) := acme.f(2)\ng(2) := 2\np := g(1)",
            "eval_builtin_error",
        ),
        (
            "s contains acme.f(x) if some x in input.l\np if 3 in s",
            "eval_builtin_error",
        ),
    ] {
        let input = r#"{"l": [1, 2, 3], "k": 1}"#;
        assert_eq!(
            answer(policy, &functions, input, &Options::default()),
            want,
            "{policy}"
        );
    }
    assert!(calls.load(Ordering::Relaxed) > 0);
}

#[test]
fn types_are_held() {
    let functions = [
        number(),
        Function::new("acme.text", [], Type::String, |_| Ok(Some(1.into()))),
        Function::new("acme.set", [Type::Set], Type::Set, |args| {
            Ok(Some(args[0].clone()))
        }),
    ];
    let strict = Options::default().with_strict(true);
    let lax = Options::default();
    // The type of this argument is only known during the evaluation, as can
    // happen with a built-in function.
    let given = r#"{"x": 1}"#;
    assert_eq!(
        answer("p := acme.number(input.x)", &functions, given, &lax),
        "undefined"
    );
    assert_eq!(
        answer("p := acme.number(input.x)", &functions, given, &strict),
        "eval_type_error"
    );
    assert_eq!(
        answer("p := acme.set(input.x)", &functions, given, &strict),
        "eval_type_error"
    );
    assert_eq!(
        answer("p := acme.set({1})", &functions, "{}", &strict),
        "[1]"
    );
    // A result of the wrong type is an error in the host's program.
    assert_eq!(
        answer("p if not acme.text()", &functions, "{}", &lax),
        "eval_internal_error"
    );
    let policy = "package t\np := acme.number(input.x)";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host(functions)).expect("it loads");
    let error = run(&engine, given, &strict).unwrap_err();
    assert_eq!(
        error.message,
        "acme.number: operand 1 must be string but got number"
    );
}

/// For a string that isn't valid UTF-8, `as_str` returns `None`, as if there
/// were no string. The evaluation must therefore end before such a string
/// reaches a function of the host.
#[test]
fn a_string_that_is_not_text_never_reaches_a_function() {
    let (f, calls) = counted("acme.f", 1, |_| Ok(None));
    for policy in [
        r#"p if not acme.f(base64.decode("/w=="))"#,
        r#"p if not acme.f([{"a": base64.decode("/w==")}])"#,
    ] {
        let got = answer(policy, std::slice::from_ref(&f), "{}", &Options::default());
        assert_eq!(got, "eval_internal_error");
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[test]
fn results_are_held_to_the_limits() {
    let deep = |levels: usize| {
        let nest = move |_: &[Value]| {
            Ok(Some(
                (0..levels).fold(Value::null(), |v, _| Value::array(vec![v])),
            ))
        };
        Function::new("acme.f", [], Type::Any, nest)
    };
    let lax = Options::default();
    assert_eq!(
        answer("p := count(acme.f())", &[deep(1000)], "{}", &lax),
        "1"
    );
    assert_eq!(
        answer("p if not acme.f()", &[deep(1001)], "{}", &lax),
        "depth_exceeded"
    );

    // The parts are shared, so the value is far larger than the memory it
    // takes.
    let long = |doubled: usize| {
        let make = move |_: &[Value]| {
            let text = Value::from("a".repeat(1000));
            Ok(Some(
                (0..doubled).fold(text, |v, _| Value::array(vec![v.clone(), v])),
            ))
        };
        Function::new("acme.f", [], Type::Any, make)
    };
    let small = Options::default().with_limits(Limits::default().with_size(1 << 20));
    assert_eq!(
        answer("p := count(acme.f())", &[long(5)], "{}", &small),
        "2"
    );
    assert_eq!(
        answer("p if not acme.f()", &[long(12)], "{}", &small),
        "size_exceeded"
    );
    assert_eq!(
        answer("p if not acme.f()", &[long(200)], "{}", &lax),
        "size_exceeded"
    );
}

/// Returns the smallest limits on steps and size with which the evaluation
/// succeeds.
fn least(policy: &str, function: &Function, input: &str) -> (u64, u64) {
    let policy = format!("package t\n{policy}");
    let modules = [("t.rego", policy.as_str())];
    let engine = Engine::load_with_host(&modules, host([function.clone()])).expect("it loads");
    let enough = |limits: Limits, code| {
        let options = Options::default().with_limits(limits);
        match run(&engine, input, &options) {
            Ok(_) => true,
            Err(error) => {
                assert_eq!(error.code, code);
                false
            }
        }
    };
    let search = |fits: &dyn Fn(u64) -> bool| {
        let (mut few, mut enough) = (0, 100_000_000);
        while enough - few > 1 {
            let middle = few + (enough - few) / 2;
            if fits(middle) {
                enough = middle;
            } else {
                few = middle;
            }
        }
        enough
    };
    (
        search(&|n| enough(Limits::default().with_steps(n), EvalCode::Budget)),
        search(&|n| enough(Limits::default().with_size(n), EvalCode::Size)),
    )
}

#[test]
fn a_call_counts_by_its_arguments_and_its_result() {
    let of = |length: usize| format!(r#"{{"a": ["{}"]}}"#, "a".repeat(length));
    let same = Function::new("acme.f", [Type::Any], Type::Any, |args| {
        Ok(Some(args[0].clone()))
    });
    let none = Function::new("acme.f", [Type::Any], Type::Any, |_| Ok(None));
    let policy = "p := [1 | acme.f(input.a)]";
    let (small, large) = (
        least(policy, &none, &of(16)),
        least(policy, &none, &of(160_016)),
    );
    // One step for every 16 bytes, and no additional size.
    assert_eq!(large.0 - small.0, 10_000);
    assert_eq!(large.1, small.1);
    let (small, large) = (
        least(policy, &same, &of(16)),
        least(policy, &same, &of(160_016)),
    );
    assert_eq!(large.0 - small.0, 2 * 10_000);
    assert!((159_000..161_000).contains(&(large.1 - small.1)));
    // The cache entry of a call counts, even if the call has no value.
    let many = "p := count([x | some x in numbers.range(1, 1000); not acme.f(x)])";
    let without = "p := count([x | some x in numbers.range(1, 1000); not false])";
    assert!(least(many, &none, "{}").1 > least(without, &none, "{}").1 + 100_000);
}

#[test]
fn a_function_that_no_policy_could_call_is_refused() {
    let own = |name: &str, parameters: usize| {
        Function::new(name, vec![Type::Any; parameters], Type::Any, |_| Ok(None))
    };
    let refused = |functions: Vec<Function>| {
        let names: Vec<_> = functions.iter().map(|f| format!("{f:?}")).collect();
        let loaded = Engine::load_with_host(&[], host(functions));
        let Err(error) = loaded else {
            panic!("it loads with {names:?}");
        };
        assert_eq!(error.code, LoadCode::Function, "{error}");
        error.message
    };

    for name in [
        "", ".", "a.", ".a", "a..b", "a b", "a-b", "1a", "a.1", "é", "a()", "a[1]", "a\n",
        "data.f", "input.f", "data", "input", "_", "if", "true", "null.f", "not.f", "or.f", "some",
        "package", "with", "a\0", "$a", "in",
    ] {
        let why = refused(vec![own(name, 1)]);
        assert!(why.contains("can't call"), "{name:?}: {why}");
    }
    let mut taken: Vec<&str> = rego_rust::builtins()
        .iter()
        .map(|(name, _)| *name)
        .collect();
    taken.extend([
        "print",
        "test.sleep",
        "eq",
        "assign",
        "http.send",
        "internal.print",
        "io.jwt.decode",
    ]);
    taken.extend([
        "rego.metadata.chain",
        "any",
        "cast_set",
        "graphql.parse",
        "internal.f",
    ]);
    for name in taken {
        let why = refused(vec![own(name, 1)]);
        assert!(why.contains("built-in"), "{name:?}: {why}");
    }
    assert!(refused(vec![own(&"a".repeat(257), 1)]).contains("256 bytes"));
    assert!(refused(vec![own("a.b", 101)]).contains("100 parameters"));
    assert!(refused(vec![own("a.b", 1), own("a", 1), own("a.b", 2)]).contains("added twice"));
    let many = |count: usize| (0..count).map(|at| own(&format!("a.f{at}"), 1)).collect();
    assert!(refused(many(1001)).contains("1000 functions"));
    assert!(Engine::load_with_host(&[], host(many(1000))).is_ok());
    let fine = [
        "a",
        "_a",
        "A.b_1.c",
        "acme.f",
        "zz",
        "count_all",
        "http.get",
        "a.data",
        &"a".repeat(256),
    ];
    for name in fine {
        let engine = Engine::load_with_host(&[], host([own(name, 0)])).expect("it loads");
        assert!(engine.query(&format!("{name}()")).is_ok(), "{name}");
    }
}

/// If a function panics during an evaluation, the engine still works afterward.
#[test]
fn an_engine_can_be_used_after_a_panic() {
    fn safe<T: Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    safe::<Engine>();
    safe::<Function>();
    let f = Function::new("acme.f", [Type::Boolean], Type::Any, |args| {
        assert!(args[0] == Value::from(false), "no such user");
        Ok(Some(args[0].clone()))
    });
    let policy = "package t\np := acme.f(input.a)";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host([f])).expect("it loads");
    let of = |input| run(&engine, input, &Options::default());
    assert!(catch_unwind(AssertUnwindSafe(|| of(r#"{"a": true}"#))).is_err());
    let all = of(r#"{"a": false}"#).expect("it evaluates");
    assert_eq!(all[0]["x"], Value::from(false));
}

#[test]
fn a_function_with_no_arguments_may_be_replaced() {
    let zero = Function::new("acme.zero", [], Type::Number, |_| Ok(Some(0.into())));
    let (two, _) = counted("acme.two", 2, |args| Ok(Some(Value::array(args.to_vec()))));
    let functions = [zero, two];
    let lax = Options::default();
    for (policy, want) in [
        ("p := x if x := acme.zero() with acme.zero as 5", "5"),
        (
            "p := x if x := time.now_ns() with time.now_ns as acme.zero",
            "0",
        ),
        ("p := acme.two(acme.zero(), 1)", "[0,1]"),
    ] {
        assert_eq!(answer(policy, &functions, "{}", &lax), want, "{policy}");
    }
}
