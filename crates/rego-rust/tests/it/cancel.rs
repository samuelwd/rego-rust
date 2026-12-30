//! Tests of `Options::cancel` and `Options::deadline`. `tests/bounds/stops.rs`
//! measures how long an evaluation continues after its deadline, for each
//! built-in function.

use super::{Clock, empty};
use rego_rust::{
    Cancel, Engine, EvalCode, Function, Host, Limits, LoadCode, LongCalls, Options, Type, Value,
    json,
};
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

/// A loop that takes hours. The rules use it in every way that could hide an
/// error.
const LONG: &str = r#"package t
thousand := numbers.range(1, 1000)
endless if { some a in thousand; some b in thousand; some c in thousand; some d in thousand; a + b + c + d == 0 }
default allow := true
allow := false if endless
negated if not endless
listed := [x | x := endless]
mocked if not endless with input as 1
f(x) if { endless; x }
called if not f(true)
every_one if every x in [1] { endless; x }
quick := 1
"#;

/// Far longer than a cancelled evaluation needs to end, even on a busy machine.
const SOON: Duration = Duration::from_secs(10);

fn forever() -> Options {
    let limits = Limits::default().with_steps(u64::MAX).with_size(u64::MAX);
    Options::default().with_limits(limits)
}

fn code(engine: &Engine, rule: &str, options: &Options) -> Option<EvalCode> {
    let query = engine
        .query(&format!("data.t.{rule} = x"))
        .expect("a query");
    let ended = engine.eval(&query, &empty(), None, options);
    ended.err().map(|error| error.code)
}

#[test]
fn whatever_the_policy_says_a_cancelled_evaluation_is_an_error() {
    let engine = Engine::load(&[("t.rego", LONG)]).expect("the policy loads");
    for rule in [
        "endless",
        "allow",
        "negated",
        "listed",
        "mocked",
        "called",
        "every_one",
    ] {
        for strict in [false, true] {
            let start = Clock::start();
            let deadline = Instant::now() + Duration::from_millis(30);
            let options = forever().with_strict(strict).with_deadline(deadline);
            let ended = code(&engine, rule, &options);
            assert_eq!(ended, Some(EvalCode::Cancelled), "{rule}");
            assert!(start.elapsed() < SOON, "{rule}");
        }
    }
    assert_eq!(EvalCode::Cancelled.as_str(), "cancelled");
}

/// While an abandoned call still runs, a call that needs more memory than is
/// left ends the evaluation, wherever the policy makes that call. Short calls,
/// and calls of a caller with enough memory left, still work. The memory that
/// the YAML parser needs for a list in brackets also counts.
#[test]
fn a_long_call_without_memory_is_an_error_whatever_the_policy_says() {
    let policy = r#"package t
search if regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.bits)
bad if yaml.unmarshal(input.list) == 0
default allow := true
allow := false if bad
negated if not bad
listed := [x | x := yaml.unmarshal(input.list)]
short := count(yaml.unmarshal("- 1"))
in_lines := count(yaml.unmarshal(input.lines))
twice := count(yaml.unmarshal(concat("", [input.lines, input.lines, input.list])))
in_brackets := count(yaml.unmarshal(input.brackets))
in_maps := count(yaml.unmarshal(input.maps))
merged := count(yaml.unmarshal(concat("", [input.maps, "z:\n  <<: *a\n"])))
"#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let mut last = 7_u32;
    let bits: String = (0..1 << 20)
        .map(|_| {
            last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if last >> 31 == 0 { '0' } else { '1' }
        })
        .collect();
    let list = "- 1\n".repeat(20_000);
    let keys = (0..20_000).map(|n| format!("k{n}: 1\n"));
    let maps = format!("a: &a\n  b: 1\n{}", keys.collect::<String>());
    let input = Value::object(vec![
        ("bits".into(), (&*bits).into()),
        ("list".into(), (&*list).into()),
        ("maps".into(), (&*maps).into()),
        ("lines".into(), "- 1\n".repeat(100_000).into()),
        (
            "brackets".into(),
            format!("[{}]", "1,".repeat(200_000)).into(),
        ),
    ]);
    let ask = |rule: &str, calls: &LongCalls, time: Duration| {
        let query = format!("data.t.{rule} = x");
        let query = engine.query(&query).expect("a query");
        let options = forever().with_deadline(Instant::now() + time);
        let options = options.with_long_calls(calls.clone());
        let ended = engine.eval(&query, &empty(), Some(&input), &options);
        ended.err().map(|error| error.code)
    };
    let total = LongCalls::new(100).with_bytes(100 << 20);
    let one = LongCalls::new(100).with_bytes(1 << 20).with_total(&total);
    let other = LongCalls::new(100).with_bytes(50 << 20).with_total(&total);
    let long = Duration::from_secs(600);
    assert_eq!(ask("negated", &one, long), None);
    // The first call may only compile the pattern, which the engine then keeps.
    // A later call gets to the search.
    let mut tries = 0;
    while one.running() == 0 {
        let ended = ask("search", &one, Duration::from_millis(500));
        assert!(ended == Some(EvalCode::Cancelled) && tries < 100);
        tries += 1;
    }
    for rule in ["allow", "negated", "listed", "bad"] {
        assert_eq!(ask(rule, &one, long), Some(EvalCode::Busy), "{rule}");
        assert_eq!(ask(rule, &other, long), None, "{rule}");
    }
    assert_eq!(ask("short", &one, long), None);
    // Both texts have about 400 KB.
    assert_eq!(ask("in_lines", &other, long), None);
    // Each byte of the text counts as 112 bytes of values, so 880 KB count as
    // 99 MB.
    assert_eq!(ask("twice", &other, long), Some(EvalCode::Busy));
    assert_eq!(ask("in_brackets", &other, long), Some(EvalCode::Busy));
    // Only the limit on size restricts the values that merged maps can create,
    // and this evaluation has no such limit.
    assert_eq!(ask("in_maps", &other, long), None);
    assert_eq!(ask("merged", &other, long), Some(EvalCode::Busy));
}

/// The memory for validating a GraphQL query is counted before the validation,
/// for each part of the query.
#[cfg(feature = "graphql")]
#[test]
fn a_large_query_counts_before_it_is_judged() {
    let policy = r#"package t
search if regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.bits)
fits := graphql.is_valid(input.query, "type Query { a: Int }")
"#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let mut last = 7_u32;
    let mut bit = || {
        last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if last >> 31 == 0 { '0' } else { '1' }
    };
    let bits: String = (0..1 << 20).map(|_| bit()).collect();
    let calls = LongCalls::new(100).with_bytes(100 << 20);
    let ask = |rule: &str, fields: usize, time: Duration| {
        let query = engine.query(&format!("data.t.{rule} = x"));
        let text = format!("{{ {} }}", "a ".repeat(fields));
        let input = Value::object(vec![
            ("bits".into(), (&*bits).into()),
            ("query".into(), text.into()),
        ]);
        let options = forever().with_deadline(Instant::now() + time);
        let options = options.with_long_calls(calls.clone());
        let ended = engine.eval(&query.expect("a query"), &empty(), Some(&input), &options);
        ended.err().map(|error| error.code)
    };
    let long = Duration::from_secs(60);
    // The limit applies only while the abandoned search is running. On a busy machine it can
    // end too early, so only an attempt during which it kept running counts.
    for _ in 0..100 {
        if calls.running() == 0 {
            let ended = ask("search", 1, Duration::from_millis(500));
            assert_eq!(ended, Some(EvalCode::Cancelled));
        }
        let ended = [ask("fits", 1000, long), ask("fits", 200_000, long)];
        if calls.running() > 0 {
            assert_eq!(ended, [None, Some(EvalCode::Busy)]);
            return;
        }
    }
    panic!("the search always ended too early");
}

#[test]
fn another_thread_cancels_and_the_engine_and_the_query_go_on() {
    let engine = Engine::load(&[("t.rego", LONG)]).expect("the policy loads");
    let query = engine
        .query("x := count(data.t.thousand); input.long; data.t.endless")
        .expect("a query");
    let short = engine
        .query("x := count(data.t.thousand)")
        .expect("a query");
    let long = json::parse(r#"{"long": true}"#).expect("the input is JSON");
    let cancel = Cancel::new();
    let options = forever().with_cancel(cancel.clone());
    let start = Clock::start();
    thread::scope(|scope| {
        let all: Vec<_> = (0..3)
            .map(|_| scope.spawn(|| engine.eval(&query, &empty(), Some(&long), &options)))
            .collect();
        thread::sleep(Duration::from_millis(30));
        assert!(!cancel.is_cancelled());
        cancel.cancel();
        for one in all {
            let error = one.join().expect("no panic").expect_err("an end");
            assert_eq!(error.code, EvalCode::Cancelled);
        }
    });
    assert!(start.elapsed() < SOON);
    // The engine still evaluates the same query, with an input that ends it
    // early, and another query.
    let none = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(none.expect("an answer"), Vec::new());
    let found = engine.eval(&short, &empty(), None, &Options::default());
    assert_eq!(found.expect("an answer")[0]["x"], 1000.into());
    // The handle stays cancelled, also for evaluations that start later.
    assert!(options.cancel.as_ref().is_some_and(Cancel::is_cancelled));
    assert_eq!(code(&engine, "quick", &options), Some(EvalCode::Cancelled));
}

#[test]
fn a_time_that_is_over_ends_even_what_takes_no_time() {
    let engine = Engine::load(&[("t.rego", LONG)]).expect("the policy loads");
    let options = Options::default().with_deadline(Instant::now());
    assert_eq!(code(&engine, "quick", &options), Some(EvalCode::Cancelled));
    let options = Options::default().with_deadline(Instant::now() + Duration::from_secs(600));
    assert_eq!(code(&engine, "quick", &options), None);
}

/// If an evaluation is cancelled during its last step, it still returns an
/// error.
#[test]
fn a_cancel_during_a_function_of_the_host_counts() {
    let cancel = Cancel::new();
    let cancels = Function::new("acme.cancels", [], Type::Any, {
        let cancel = cancel.clone();
        move |_| {
            cancel.cancel();
            Ok(Some(1.into()))
        }
    });
    let host = Host::default().with_function(cancels);
    let policy = "package t\np := acme.cancels()";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("the policy loads");
    let options = Options::default().with_cancel(cancel);
    assert_eq!(code(&engine, "p", &options), Some(EvalCode::Cancelled));
    assert_eq!(code(&engine, "p", &Options::default()), None);
}

/// An evaluation that can be cancelled counts its steps in batches. It must
/// still end at the same limit on steps as other evaluations.
#[test]
fn limits_are_the_same_with_and_without() {
    let policy = r#"package t
p := count({y | some x in numbers.range(1, 3000); y := (x * 7) % 1000})
q := sort([sprintf("%d", [x]) | some x in numbers.range(1, 3000)])[7]
r := regex.replace(concat("", [s | some x in numbers.range(1, 999); s := "ab"]), "a", "c")
s if { some x in numbers.range(1, 200); some y in numbers.range(1, 200); x * y == 39999 }
"#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    for rule in ["p", "q", "r", "s"] {
        let ends = |steps: u64, watched: bool| {
            let mut options = Options::default().with_limits(Limits::default().with_steps(steps));
            if watched {
                options = options.with_cancel(Cancel::new());
            }
            code(&engine, rule, &options)
        };
        let (mut few, mut enough) = (0, 1 << 24);
        while enough - few > 1 {
            let middle = u64::midpoint(few, enough);
            match ends(middle, false) {
                Some(_) => few = middle,
                None => enough = middle,
            }
        }
        assert!(enough > 1000, "{rule} takes {enough} steps");
        assert_eq!(ends(enough, true), None, "{rule}");
        assert_eq!(ends(enough - 1, true), Some(EvalCode::Budget), "{rule}");
        assert_eq!(ends(0, true), Some(EvalCode::Budget), "{rule}");
    }
}

/// The lookup tables of a list are built during an evaluation, and later
/// evaluations use them. A cancelled evaluation must not leave incomplete
/// tables.
#[test]
fn lookups_after_a_cancelled_evaluation_find_all() {
    let policy = r#"package t
p := count([1 | some i in numbers.range(1, 300); some u in data.users; u.id == i])
"#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("a query");
    let user = |id: i64| Value::object(vec![("id".into(), id.into())]);
    for micros in [0, 50, 200, 500, 1000, 2000, 4000, 8000, 16_000] {
        let users = Value::array((0..20_000).map(|n| user(n % 5000)).collect());
        let data = Value::object(vec![("users".into(), users)]);
        let options = Options::default();
        let hurried = options
            .clone()
            .with_deadline(Instant::now() + Duration::from_micros(micros));
        match engine.eval(&query, &data, None, &hurried) {
            Ok(found) => assert_eq!(found[0]["x"], 1200.into()),
            Err(error) => assert_eq!(error.code, EvalCode::Cancelled),
        }
        let found = engine.eval(&query, &data, None, &options);
        assert_eq!(found.expect("an answer")[0]["x"], 1200.into(), "{micros}");
    }
}

/// Values that share their parts can be far larger than the memory they take,
/// and a single comparison goes through all of them.
#[test]
fn comparing_and_sorting_large_values_ends() {
    let doubled =
        |last: i64| (0..45).fold(Value::from(last), |v, _| Value::array(vec![v.clone(), v]));
    let mut wrong = Vec::new();
    let input = Value::object(vec![
        ("a".into(), doubled(1)),
        ("b".into(), doubled(1)),
        ("c".into(), doubled(1)),
    ]);
    for call in [
        "input.a == input.b",
        "input.a <= input.b",
        "count({input.a, input.b}) == 1",
        "count({x | some x in input}) == 1",
        "{input.a: 1, input.b: 1}",
        "sort([input.a, input.b])",
        "input.a in [input.b]",
        "input.a in {input.b}",
        "{input.b: 1}[input.a]",
        "{input.a} & {input.b}",
        "x := {input.a} | {input.b}",
        "{input.a} - {input.b}",
        "union({{input.a}, {input.b}})",
        "object.get({input.b: 1}, [input.a], 0)",
        "object.union({input.a: 1}, {input.b: 1})",
        "object.remove({input.a: 1}, [input.b])",
        "object.subset({input.a: 1}, {input.b: 1})",
        "max([input.a, input.b])",
        "min([input.a, input.b])",
        "some x in input; x == input.b; x != input.a",
    ] {
        let policy = format!("package t\np if {{ {call} }}");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("a query");
        let start = Clock::start();
        let options = forever().with_deadline(Instant::now() + Duration::from_millis(20));
        let ended = engine.eval(&query, &empty(), Some(&input), &options);
        let (code, time) = (ended.err().map(|e| e.code), start.elapsed());
        if code != Some(EvalCode::Cancelled) || time > SOON {
            wrong.push((call, code, time));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Results of a function are found again by its arguments. These can take
/// little memory, and still take years to read in full.
#[test]
fn arguments_that_take_long_to_read() {
    let doubled = (0..45).fold(Value::from(1), |v, _| Value::array(vec![v.clone(), v]));
    let known = Function::new("acme.known", [Type::Any], Type::Boolean, |_| {
        Ok(Some(true.into()))
    });
    let next = Function::new("acme.next", [], Type::Boolean, |_| Ok(Some(true.into())));
    let next = next.with_nondeterministic(true);
    let host = Host::default().with_function(known).with_function(next);
    let policy = "package t\np if acme.known(input.x)\nf(x) := [acme.next(), 1] if x != 1\n\
                  q := f(input.x)";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("the policy loads");
    let input = Value::object(vec![("x".into(), doubled)]);
    for rule in ["p", "q"] {
        let query = engine.query(&format!("data.t.{rule} = x"));
        let query = query.expect("a query");
        let start = Clock::start();
        let options = forever().with_deadline(Instant::now() + Duration::from_millis(20));
        let ended = engine.eval(&query, &empty(), Some(&input), &options);
        assert_eq!(ended.expect_err("an end").code, EvalCode::Cancelled);
        assert!(start.elapsed() < SOON, "{rule}");
    }
}

/// A library's search or parser can't be interrupted. Such calls continue on
/// threads that are abandoned.
#[test]
fn calls_that_nothing_interrupts_are_left_behind() {
    let mut last = 7_u32;
    let bits: String = (0..1 << 20)
        .map(|_| {
            last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if last >> 31 == 0 { '0' } else { '1' }
        })
        .collect();
    let digits = format!("[{}1]", "1,".repeat(2 << 20));
    for (call, text) in [
        (
            r#"regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.text)"#,
            &bits,
        ),
        (
            r#"regex.replace(input.text, "([01]*)1([01]{900})(?:2|3|[a-z])", "")"#,
            &bits,
        ),
        ("count(json.unmarshal(input.text))", &digits),
        ("count(yaml.unmarshal(input.text))", &digits),
    ] {
        let policy = format!("package t\np := x if x := {call}");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("a query");
        let given = |text: &str| Value::object(vec![("text".into(), text.into())]);
        // For the calls with a pattern, the first evaluation compiles it, and
        // the engine then keeps it.
        let short = engine.eval(&query, &empty(), Some(&given("[1]")), &forever());
        assert!(short.is_ok(), "{call}: {short:?}");
        let end = Instant::now() + Duration::from_millis(5);
        let options = forever().with_deadline(end);
        let ended = engine.eval(&query, &empty(), Some(&given(text)), &options);
        let ended = ended.expect_err("an end").code;
        assert_eq!(ended, EvalCode::Cancelled, "{call}");
        assert!(
            end.elapsed() < Duration::from_secs(1),
            "{call}: {:?}",
            end.elapsed()
        );
    }
}

/// The memory that a long call may take is computed from the limits, which are
/// the largest possible numbers here.
#[cfg(all(feature = "graphql", feature = "json-schema"))]
#[test]
fn long_calls_end_well_without_limits() {
    let many = |text: &str| text.repeat(20_000);
    let merged = format!("a: &a {{b: 1}}\nc:\n{}", many("- {<<: *a}\n"));
    let schema = r#"{"items": {"pattern": "^a+$"}}"#;
    for (call, text) in [
        ("count(yaml.unmarshal(input.text))", merged),
        (
            "count(yaml.unmarshal(input.text))",
            format!("[{}]", many("&a a: a, ")),
        ),
        (
            "count(json.unmarshal(input.text))",
            format!("[{}1]", many("[1], ")),
        ),
        (
            "rego.parse_module(\"a\", input.text)",
            format!("package a\n{}", many("# a\na := 1\n")),
        ),
        ("regex.find_n(\"a+\", input.text, -1)", many("aab")),
        ("regex.replace(input.text, \"(a)(b)\", \"$1\")", many("aab")),
        (
            "graphql.parse_query(input.text)",
            format!("{{{}}}", many("a ")),
        ),
        (
            "json.match_schema(input.text, input.schema)",
            format!("[{}\"a\"]", many("\"aa\", ")),
        ),
    ] {
        let policy = format!("package t\np := x if x := {call}");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("a query");
        let input = Value::object(vec![
            ("schema".into(), schema.into()),
            ("text".into(), text.into()),
        ]);
        let end = Instant::now() + Duration::from_secs(600);
        let calls = LongCalls::new(100).with_bytes(u64::MAX);
        let options = forever().with_deadline(end).with_long_calls(calls);
        let answers = engine.eval(&query, &empty(), Some(&input), &options);
        assert_eq!(
            answers.map(|all| all.len()).map_err(|e| e.code),
            Ok(1),
            "{call}"
        );
    }
}

/// Preparing a query can take seconds. A deadline ends each of its phases:
/// parsing, resolving names, ordering statements, and checking types.
#[test]
fn a_long_query_is_prepared_no_further() {
    let table = |name: &str| {
        let each = (0..500).map(|at| format!("{{\"{name}{at}\": 1}}, "));
        format!("{name} := {{{}{{\"z\": 1}}}}\n", each.collect::<String>())
    };
    let policy = format!("package t\n{}{}", table("a"), table("b"));
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let nested = format!("_ = {}1{}", "[1|".repeat(60), "]".repeat(60));
    // Each statement needs the variable of the next one, so nearly all of the
    // time is spent on ordering them.
    //
    // In `parts`, the first number is the deadline and the second is when the
    // call must have ended, both in tenths of the time that the whole query
    // takes.
    let waiting: String = (0..600)
        .map(|at| format!("c{at} = c{} + 1; ", at + 1))
        .collect();
    let waiting = waiting + "c600 = 1";
    for (query, count, parts) in [
        (&*waiting, 1, &[(1, 5), (3, 6)][..]),
        (&*nested, 2000, &[(0, 2), (1, 7), (3, 7)]),
        // Nearly all of the time is spent on checking the types.
        ("data.t.a[_] = data.t.b[_]", 30, &[(2, 7), (4, 8)]),
    ] {
        let long = vec![query; count].join(";");
        let clock = Clock::start();
        engine.query(&long).expect("a query");
        let all = clock.elapsed();
        for (tenth, most) in parts {
            let clock = Clock::start();
            let options = Options::default().with_deadline(Instant::now() + all / 10 * *tenth);
            let ended = engine.query_with(&long, &options);
            let took = clock.elapsed();
            assert_eq!(ended.expect_err("an end").code, LoadCode::Cancelled);
            assert!(took < all / 10 * *most, "{tenth}: {took:?} of {all:?}");
        }
    }
    let cancel = Cancel::new();
    let options = Options::default().with_cancel(cancel.clone());
    engine.query_with("true", &options).expect("a query");
    cancel.cancel();
    for query in ["true", "x := ", "x := y"] {
        let ended = engine.query_with(query, &options).expect_err("an end");
        assert_eq!(ended.code, LoadCode::Cancelled, "{query}");
    }
    assert_eq!(LoadCode::Cancelled.as_str(), "cancelled");
}

/// A cancellation also ends an evaluation on a thread that nothing waits for.
#[test]
fn a_cancel_reaches_a_thread_that_is_left_behind() {
    let (sender, receiver) = channel();
    let cancel = Cancel::new();
    let options = forever().with_cancel(cancel.clone());
    thread::spawn(move || {
        let engine = Engine::load(&[("t.rego", LONG)]).expect("the policy loads");
        let _ = sender.send(code(&engine, "allow", &options));
    });
    cancel.cancel();
    let ended = receiver.recv_timeout(SOON).expect("it ends");
    assert_eq!(ended, Some(EvalCode::Cancelled));
}

#[cfg(feature = "network")]
mod network {
    use super::*;
    use rego_rust::Network;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// How long a request may continue after a cancellation. This is far less
    /// than any timeout in these tests.
    const NOW: Duration = Duration::from_secs(2);

    /// Starts a server that answers each request with `begins`, and then sends
    /// one byte at a time or nothing more. Returns its port.
    fn slow(begins: &'static str, goes_on: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.read(&mut [0; 4096]);
                    let _ = stream.write_all(begins.as_bytes());
                    loop {
                        thread::sleep(Duration::from_millis(20));
                        if goes_on && stream.write_all(b"a").is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    fn engine(port: u16, more: &str) -> Engine {
        let mut network = Network::to(["127.0.0.1"]);
        network.time = Duration::from_secs(600);
        let policy = format!(
            r#"package t
p := http.send({{"method": "get", "url": "http://127.0.0.1:{port}", "raise_error": false{more}}})
default allow := true
allow := false if p.status_code == 0
"#
        );
        let host = Host::default().with_network(network);
        Engine::load_with_host(&[("t.rego", &policy)], host).expect("the policy loads")
    }

    #[test]
    fn a_request_ends_when_it_is_told_to() {
        let closed = TcpListener::bind("127.0.0.1:0").expect("a port");
        let nobody = closed.local_addr().expect("an address").port();
        drop(closed);
        let begun = "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n";
        for (what, port, more) in [
            ("no answer", slow("", false), r#", "timeout": "600s""#),
            (
                "a slow head",
                slow("HTTP/1.1 200 OK\r\nX: ", true),
                r#", "timeout": "600s""#,
            ),
            ("no body", slow(begun, false), r#", "timeout": "600s""#),
            ("a slow body", slow(begun, true), r#", "timeout": "600s""#),
            ("tries", nobody, r#", "max_retry_attempts": 1000000"#),
        ] {
            for by_time in [false, true] {
                for rule in ["p", "allow"] {
                    let engine = engine(port, more);
                    let wait = Duration::from_millis(100);
                    let end = Instant::now() + wait;
                    let cancel = Cancel::new();
                    let options = match by_time {
                        true => Options::default().with_deadline(end),
                        false => Options::default().with_cancel(cancel.clone()),
                    };
                    let ended = thread::scope(|scope| {
                        let one = scope.spawn(|| code(&engine, rule, &options));
                        thread::sleep(wait);
                        cancel.cancel();
                        one.join().expect("no panic")
                    });
                    let over = end.elapsed();
                    assert_eq!(ended, Some(EvalCode::Cancelled), "{what}, {rule}");
                    assert!(over < NOW, "{what}: {over:?} after");
                }
            }
        }
    }

    /// The number of simultaneous requests is limited. One more is an error at
    /// once, even if the policy handles errors itself. After a cancellation,
    /// new requests work again.
    #[test]
    fn requests_that_go_on_are_no_more_than_so_many() {
        const MOST: usize = 256;
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let engine = engine(port, r#", "timeout": "600s""#);
        let cancel = Cancel::new();
        let options = Options::default().with_cancel(cancel.clone());
        thread::scope(|scope| {
            let all: Vec<_> = (0..MOST)
                .map(|_| scope.spawn(|| code(&engine, "allow", &options)))
                .collect();
            // The connections are accepted, but never answered.
            let held: Vec<_> = listener.incoming().take(MOST).collect();
            let begun = Instant::now();
            let another = Options::default().with_cancel(Cancel::new());
            let another = another.with_deadline(begun + SOON);
            let ended = code(&engine, "allow", &another);
            let took = begun.elapsed();
            cancel.cancel();
            assert_eq!(ended, Some(EvalCode::Busy));
            assert!(took < SOON, "{took:?}");
            for one in all {
                assert_eq!(one.join().expect("no panic"), Some(EvalCode::Cancelled));
            }
            drop(held);
            let begun = Instant::now();
            loop {
                let soon = Duration::from_millis(50);
                let options = Options::default().with_deadline(Instant::now() + soon);
                let options = options.with_cancel(Cancel::new());
                if code(&engine, "allow", &options) == Some(EvalCode::Cancelled) {
                    break;
                }
                assert!(begun.elapsed() < SOON, "the places are not given back");
            }
        });
    }

    /// If an evaluation can be cancelled, another thread sends its requests.
    /// The result must be the same as with the default options.
    #[test]
    fn a_request_that_may_be_cancelled_gives_the_same() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.read(&mut [0; 4096]);
                let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        let engine = engine(port, "");
        let query = engine.query("data.t.p = x").expect("a query");
        let sent = |options: &Options| {
            let found = engine.eval(&query, &empty(), None, options);
            found.expect("an answer")[0]["x"].to_string()
        };
        let plain = sent(&Options::default());
        assert!(plain.contains(r#""raw_body": "ok""#), "{plain}");
        assert_eq!(sent(&Options::default().with_cancel(Cancel::new())), plain);
        let end = Instant::now() + Duration::from_secs(600);
        let both = Options::default()
            .with_cancel(Cancel::new())
            .with_deadline(end);
        assert_eq!(sent(&both), plain);
    }
}
