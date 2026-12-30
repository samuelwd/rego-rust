//! Tests of the messages that a host gets from a policy's `print` calls.
//! `recorded/print.jsonl` has OPA's own output. `refusals.rs` and `syntax.rs`
//! test the calls without a hook.

use super::empty;
use rego_rust::{
    Cancel, Engine, EvalCode, Host, Limits, LoadCode, LoadError, Options, Value, json,
};
use std::sync::{Arc, Mutex};

/// The messages, each with the row and column of its call.
type Kept = Arc<Mutex<Vec<(u32, u32, String)>>>;

/// Returns a host that keeps the messages, and the messages.
fn listening() -> (Host, Kept) {
    let kept = Kept::default();
    let host = Host::default().with_print({
        let kept = kept.clone();
        move |location, message| {
            assert_eq!(&*location.file, "t.rego");
            let message = (location.row, location.col, message.to_owned());
            kept.lock().expect("no panic").push(message);
        }
    });
    (host, kept)
}

/// Returns the value of `p`, `undefined`, or the code of an error, and
/// everything that was printed.
fn run(policy: &str, input: &str, options: &Options, indexed: bool) -> (String, String) {
    let policy = format!("package t\n{policy}");
    let modules = [("t.rego", &*policy)];
    let (host, kept) = listening();
    let engine = match indexed {
        true => Engine::load_with_host(&modules, host),
        false => Engine::load_unindexed_with_host(&modules, host),
    };
    let engine = match engine {
        Ok(engine) => engine,
        Err(LoadError { code, .. }) => return (code.as_str().into(), String::new()),
    };
    let query = engine.query("data.t.p = x").expect("the query loads");
    let input = json::parse(input).expect("the input is JSON");
    let answer = match engine.eval(&query, &empty(), Some(&input), options) {
        Ok(all) => all
            .first()
            .map_or("undefined".into(), |x| json::to_json(&x["x"])),
        Err(error) => error.code.as_str().into(),
    };
    let kept = kept.lock().expect("no panic");
    let lines = kept.iter().map(|(_, _, message)| format!("{message}\n"));
    (answer, lines.collect())
}

fn printed(policy: &str) -> String {
    run(policy, r#"{"id": 7}"#, &Options::default(), true).1
}

/// Policies that print more here than in OPA, and their output. OPA's index
/// skips a rule before it evaluates another rule that prints. OPA also caches
/// the results of a function by its arguments, and evaluates less of a rule if
/// a reference asks for one key.
const MORE: [(&str, &str); 7] = [
    ("p if { not no; input.id == 1 }", "no\ne 1\n"),
    ("p if { f(1) == 1; f(1) == 1; f(2)", "f 1\nf 1\nf 2\n"),
    ("p if { f(f(3))", "f 3\nf 3\n"),
    ("p if { r[2] }", "r 3\nr 1\nr 2\n"),
    ("p if { r[5] }", "r 3\nr 1\nr 2\n"),
    ("p if { o.b == 2 }", "o a 1\no b 2\n"),
    (
        "p if { print(data.t.q, data.t.r[1]) }",
        "q 7\nr 3\nr 1\nr 2\n7 1\n",
    ),
];

#[test]
fn it_prints_what_opa_prints() {
    let mut wrong = String::new();
    for line in include_str!("recorded/print.jsonl").lines() {
        let line = json::parse(line).expect("a line is JSON");
        let text = |key| line.get_str(key).and_then(Value::as_str).expect("a text");
        let policy = text("policy");
        for (answer, lines, strict) in [
            ("answer", "printed", false),
            ("strict", "strict_printed", true),
        ] {
            let plain = Options::default().with_strict(strict);
            let watched = plain.clone().with_cancel(Cancel::new());
            for (options, indexed) in [(&plain, true), (&plain, false), (&watched, true)] {
                let ours = run(policy, r#"{"id": 7}"#, options, indexed);
                let value = match json::parse(text(answer)) {
                    Ok(value) => json::to_json(&value),
                    Err(_) => text(answer).to_owned(),
                };
                let mut theirs = (value, text(lines).to_owned());
                // OPA evaluates a rule with conflicting values twice.
                if theirs.0 == "eval_conflict_error" {
                    theirs.1.truncate(theirs.1.len() / 2);
                }
                // Both engines refuse the policy, but sometimes with different
                // kinds of errors.
                if ours.0.starts_with("rego_") && theirs.0.starts_with("rego_") {
                    continue;
                }
                // OPA continues with the message after an error in it.
                if strict && policy.contains("{1 / 0}") {
                    theirs.1 = "<undefined>\n".to_owned();
                }
                if let Some((_, more)) = MORE.iter().find(|(p, _)| policy.starts_with(p)) {
                    theirs.1 = (*more).to_owned();
                }
                if ours != theirs {
                    wrong += &format!(
                        "{policy}\nstrict {strict}, indexed {indexed}\n  ours: {ours:?}\ntheirs: {theirs:?}\n"
                    );
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// `r` fails, and so does `s`, which reads `r`. Each argument that reads one of
/// them is printed as `<undefined>`.
#[test]
fn a_failure_is_the_same_for_each_argument() {
    let policy = "r := to_number(\"a\")\ns := [r]\np if print(r, r, s, 1)";
    let strict = Options::default().with_strict(true);
    let want = |code: &str| {
        let line = "<undefined> <undefined> <undefined> 1\n";
        (code.to_owned(), line.to_owned())
    };
    assert_eq!(run(policy, "{}", &strict, true), want("eval_builtin_error"));
    assert_eq!(run(policy, "{}", &Options::default(), true), want("true"));
}

#[test]
fn a_message_comes_with_the_place_of_its_call() {
    let policy = "package t\np if {\n  print(\"one\")\n\n  not print(\"two\"); x := [1 | print(\"three\")]\n}";
    let (host, kept) = listening();
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let query = engine.query("data.t.p").expect("the query loads");
    let done = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(done.expect("it evaluates").len(), 1);
    let kept = kept.lock().expect("no panic");
    let places: Vec<_> = kept.iter().map(|(r, c, m)| (*r, *c, &**m)).collect();
    assert_eq!(places, [(3, 3, "one"), (5, 7, "two"), (5, 31, "three")]);
}

#[test]
fn a_query_prints_too() {
    let kept = Arc::new(Mutex::new(Vec::new()));
    let host = Host::default().with_print({
        let kept = kept.clone();
        move |_, message| kept.lock().expect("no panic").push(message.to_owned())
    });
    let engine = Engine::load_with_host(&[], host).expect("it loads");
    let query = engine
        .query(r#"x := input.xs[_]; print("x is", x)"#)
        .expect("the query loads");
    let input = json::parse(r#"{"xs": [1, "a"]}"#).expect("the input is JSON");
    let found = engine.eval(&query, &empty(), Some(&input), &Options::default());
    assert_eq!(found.expect("it evaluates").len(), 2);
    assert_eq!(*kept.lock().expect("no panic"), ["x is 1", "x is a"]);
    let error = engine
        .query("print(y)")
        .expect_err("nothing gives y a value");
    assert_eq!(error.code, LoadCode::Compile);
    assert!(error.message.contains("var y is undeclared"), "{error}");
}

/// Loads a rule with this body, on a host with or without a hook for `print`.
fn loads(body: &str, taken: bool) -> Result<Engine, LoadError> {
    let policy = format!("package t\np if {{ {body} }}");
    let modules = [("t.rego", &*policy)];
    match taken {
        true => Engine::load_with_host(&modules, Host::default().with_print(|_, _| {})),
        false => Engine::load(&modules),
    }
}

/// Even without a hook, `print` counts as a use of a variable.
#[test]
fn a_variable_may_be_used_by_print_alone() {
    for body in [
        "every z in [1] { print(z) }",
        "every k, v in [1] { print(k); v == 1 }",
        "every z in [1] { every w in [2] { not print(z); w == 2 } }",
        "every z in [1] { print([1 | z]) }",
        "some x; x = 1; print(x)",
        "some x in [1]; print(x)",
    ] {
        for taken in [true, false] {
            let engine = loads(body, taken).unwrap_or_else(|e| panic!("{e}: {body}"));
            let query = engine.query("data.t.p = x").expect("the query loads");
            let found = engine.eval(&query, &empty(), None, &Options::default());
            assert_eq!(found.expect("it evaluates").len(), 1, "{body}");
        }
    }
    // Another variable with the same name doesn't count, and a variable can't
    // be read before its `:=`.
    for (body, message) in [
        ("every z in [1] { print(\"a\") }", "declared var z unused"),
        (
            "every z in [1] { print([z | z := 1]) }",
            "declared var z unused",
        ),
        ("print(x); x := 1", "var x referenced above"),
        ("print(\"a\", x); some x in [1]", "var x referenced above"),
    ] {
        for taken in [true, false] {
            let error = loads(body, taken).expect_err(body);
            assert!(error.message.contains(message), "{taken} {body}: {error}");
        }
    }
}

/// In a comprehension in the domain of an `every`, `print` can't use a variable
/// from outside, unless an earlier statement of that comprehension reads the
/// variable. `recorded/print.jsonl` has the cases that OPA accepts.
#[test]
fn a_variable_from_around_the_domain_of_every() {
    let host = Host::default().with_print(|_, _| {});
    for body in [
        "some v in [1]; every w in {v | print(v)} { w != 99 }",
        "v := 1; every w in [[1 | print(v)]] { w != 99 }",
        "v := 1; every w in numbers.range(1, count([1 | print(v)])) { w != 99 }",
        "v := 1; every w in object.get({}, [1 | print(v)], [v]) { w != 99 }",
        "v := 1; every w in {1 | print(input[v])} { w != 99 }",
        "v := 1; every w in {1 | not print(v)} { w != 99 }",
        "v := 1; every w in {1 | [1 | print(v)]} { w != 99 }",
        "v := 1; every w in {1 | every z in [1] { print(v); z > 0 }} { w != 99 }",
        "v := 1; every w in {1 | t := 1; every z in {1 | print(v, t)} { z != 9 }} { w != 99 }",
        "every v in [1] { every w in {1 | print(v)} { w != 99 } }",
        // It doesn't help if another comprehension in the domain reads the
        // variable.
        "v := 1; every w in array.concat([1 | v == 1], [1 | print(v)]) { w != 99 }",
        "v := 1; every w in {1 | true; print(v); v < 2} { w != 99 }",
        "x := [1 | v := 1; every w in {1 | print(v)} { w != 99 }]",
    ] {
        let policy = format!("package t\np if {{ {body} }}");
        let modules = [("t.rego", &*policy)];
        let error = Engine::load_with_host(&modules, host.clone()).expect_err(body);
        assert_eq!(error.code, LoadCode::Compile, "{body}");
        let message = &error.message;
        assert!(message.contains("var v is undeclared"), "{body}: {error}");
        Engine::load(&modules).unwrap_or_else(|e| panic!("{e}: {body}"));
    }
}

/// The host gets a valid string, in which U+FFFD replaces each invalid byte.
#[test]
fn a_string_that_is_not_utf_8() {
    let policy = r#"p if print("a", base64.decode("/w=="))"#;
    let shown = printed(policy);
    let answer = run(
        "p := base64.decode(\"/w==\")",
        "{}",
        &Options::default(),
        true,
    );
    assert_eq!(shown.lines().count(), 1, "{shown:?} {answer:?}");
    assert!(shown.starts_with("a "), "{shown:?}");
    assert!(shown.len() > 3, "{shown:?}");
}

/// Without a hook, the calls are removed when the policy is loaded. The
/// arguments aren't evaluated, and the policy takes the same steps as one
/// without the calls.
#[test]
fn without_a_hook_nothing_is_computed() {
    let policy = |print: &str| {
        format!(
            "package t\np := count([x | some x in numbers.range(1, 100); {print} x > 50])\n\
             costly := count(numbers.range(1, 1000000))\n"
        )
    };
    let ends = |policy: &str, steps: u64| {
        let engine = Engine::load(&[("t.rego", policy)]).expect("it loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let options = Options::default().with_limits(Limits::default().with_steps(steps));
        engine.eval(&query, &empty(), None, &options).is_ok()
    };
    let (with, without) = (policy("print(x, costly, 1 / 0, unknown);"), policy(""));
    let least = (0..100_000).find(|steps| ends(&without, *steps));
    let least = least.expect("it takes some steps");
    assert!(ends(&with, least));
    assert!(!ends(&with, least - 1));
}

#[test]
fn printing_is_held_to_the_limits() {
    let limited = |policy: &str, limits: Limits| {
        let options = Options::default().with_limits(limits);
        run(policy, r#"{"id": 7}"#, &options, true)
    };
    // A message can't be longer than the remaining size. This value occurs many
    // times in the message, so the message would be longer.
    let doubled = "p if {\n  a := [\"aaaaaaaa\", \"aaaaaaaa\"]\n  b := [a, a, a, a, a, a, a, a]\n  c := [b, b, b, b, b, b, b, b]\n  d := [c, c, c, c, c, c, c, c]\n  print(d, d, d, d)\n}";
    let small = Limits::default().with_size(30_000);
    let (answer, lines) = limited(doubled, small);
    assert_eq!((&*answer, &*lines), (EvalCode::Size.as_str(), ""));
    assert_eq!(limited(doubled, Limits::default()).0, "true");
    // All messages count together, and so does every combination of the
    // arguments' values.
    let often = "p if { every x in numbers.range(1, 100000) { print(\"aaaaaaaaaaaaaaaa\", x) } }";
    let few = Limits::default().with_steps(200_000);
    let (answer, lines) = limited(often, few);
    assert_eq!(answer, EvalCode::Budget.as_str());
    assert!(lines.lines().count() < 100_000);
    let choices = "xs := numbers.range(1, 1000)\np if { print(walk(xs), walk(xs), walk(xs)) }";
    let few = Limits::default().with_steps(100_000);
    let (answer, lines) = limited(choices, few);
    assert!(["budget_exceeded", "size_exceeded"].contains(&&*answer));
    assert!(lines.lines().count() < 100_000);
}

/// Whoever controls the input can make a policy print often or print much. A
/// message counts more steps than its creation takes, because a log may keep
/// it.
#[test]
fn a_hook_gets_no_more_than_so_much() {
    let often = "p if { every _ in numbers.range(1, 200000) { print() } }";
    let long = "p if { every _ in numbers.range(1, 1000) { print(input.text) } }";
    let text = format!(r#"{{"text": "{}"}}"#, "a".repeat(100_000));
    let (answer, lines) = run(often, "{}", &Options::default(), true);
    assert_eq!(answer, EvalCode::Budget.as_str());
    let printed = lines.lines().count();
    assert!((90_000..=100_000).contains(&printed), "{printed}");
    let (answer, lines) = run(long, &text, &Options::default(), true);
    assert_eq!(answer, EvalCode::Size.as_str());
    assert!(
        (15 << 20..17 << 20).contains(&lines.len()),
        "{}",
        lines.len()
    );
}

/// OPA's index skips this rule before it evaluates `noisy`. This engine only
/// skips a rule if that makes no visible difference.
#[test]
fn the_index_hides_no_message_of_another_rule() {
    let mut policy = String::from("noisy if print(\"noisy\")\n");
    for id in 0..6 {
        policy += &format!("p if {{ noisy; input.id == {id} }}\n");
    }
    assert_eq!(printed(&policy), "noisy\n");
    let host = listening().0;
    let source = format!("package t\n{policy}");
    let engine = Engine::load_with_host(&[("t.rego", &source)], host).expect("it loads");
    assert!(engine.indexes().is_empty(), "{:?}", engine.indexes());
    // Without a hook, the same rules have an index.
    let engine = Engine::load(&[("t.rego", &source)]).expect("it loads");
    assert!(!engine.indexes().is_empty());
}

/// If an argument fails while a rule is evaluated for it, the next argument
/// must evaluate that rule again. This includes a rule that a replacement in a
/// `with` reads, and policies with more rules than the evaluator keeps in a
/// list.
#[test]
fn a_rule_under_way_when_an_argument_fails_is_read_again() {
    let strict = Options::default().with_strict(true);
    let failed = |policy: &str| {
        for indexed in [true, false] {
            let (answer, printed) = run(policy, r#"{"l": 1}"#, &strict, indexed);
            assert_eq!(answer, "eval_builtin_error", "{policy}");
            assert_eq!(printed, "<undefined> <undefined>\n", "{policy}");
        }
    };
    let rule = "r := to_number(\"x\") if input.l == 1\n";
    failed(&format!(
        "{rule}rep(x) := r\nq if print(lower(\"a\"), lower(\"b\"))\np if q with lower as rep"
    ));
    let small = (0..30).map(|at| format!("m{at} := {at}\n"));
    let names: Vec<String> = (0..30).map(|at| format!("m{at}")).collect();
    failed(&format!(
        "{rule}{}p := x if {{ a := [{}]; print(r, r); x := a }}",
        small.collect::<String>(),
        names.join(", ")
    ));
}

#[test]
fn a_hook_may_cancel_and_the_evaluation_ends() {
    let cancel = Cancel::new();
    let count = Arc::new(Mutex::new(0));
    let host = Host::default().with_print({
        let (cancel, count) = (cancel.clone(), count.clone());
        move |_, _| {
            *count.lock().expect("no panic") += 1;
            cancel.cancel();
        }
    });
    let policy = "package t\np if { every x in numbers.range(1, 1000000) { print(x) } }";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let options = Options::default().with_cancel(cancel);
    let ended = engine.eval(&query, &empty(), None, &options);
    assert_eq!(ended.expect_err("an end").code, EvalCode::Cancelled);
    assert!(*count.lock().expect("no panic") < 100_000);
}
