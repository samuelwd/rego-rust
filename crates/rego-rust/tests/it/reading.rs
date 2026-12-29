//! Reading a text takes time in proportion to its length, which counts before
//! it is read: JSON, YAML and policies.

use super::{Clock, answers, p, p_with, refusal};
use rego_rust::{Engine, Limits, Options, json, parse_yaml};
use std::time::Instant;

fn with_text(text: &str) -> String {
    json::to_json(&rego_rust::Value::object(vec![("t".into(), text.into())]))
}

/// The code the evaluation ends with, or `""`.
fn ended(policy: &str, text: &str, steps: u64) -> &'static str {
    let limits = Limits::default().with_steps(steps);
    let options = Options::default().with_limits(limits);
    match answers(policy, &with_text(text), &options) {
        Ok(_) => "",
        Err(error) => error.code.as_str(),
    }
}

/// One line of 400 KB took 28 seconds when each value looked at all of the
/// line before it.
#[test]
fn a_long_line_of_yaml_is_read_once() {
    let started = crate::Clock::start();
    for (from, item, to) in [
        ("[", "1,", "1]"),
        ("{", "? a : 1,", "}"),
        ("[", "[],", "1]"),
    ] {
        let text = format!("{from}{}{to}", item.repeat(400_000 / item.len()));
        assert!(parse_yaml(&text).is_ok(), "{item}");
    }
    let spaces = format!("{}1", format!("- {}", " ".repeat(20_000)).repeat(190));
    assert!(parse_yaml(&spaces).is_ok());
    assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
}

#[test]
fn reading_and_writing_counts_the_whole_text() {
    let list = format!("[{}1]", "1,".repeat(50_000));
    for (call, least) in [
        ("json.unmarshal(input.t)", 100_000),
        ("json.is_valid(input.t)", 100_000),
        ("yaml.unmarshal(input.t)", 400_000),
        ("yaml.is_valid(input.t)", 400_000),
    ] {
        let policy = format!("p := count([{call}])");
        assert_eq!(ended(&policy, &list, least), "budget_exceeded", "{call}");
        assert_eq!(ended(&policy, &list, 2 * least), "", "{call}");
    }
    // The values and what the reader keeps beside them would take gigabytes.
    for (call, values) in [
        ("json.is_valid(input.t)", 15_000_000),
        ("yaml.is_valid(input.t)", 5_000_000),
    ] {
        let wide = format!("[{}1]", "1,".repeat(values));
        let policy = format!("p := {call}");
        assert_eq!(ended(&policy, &wide, 1 << 40), "size_exceeded", "{call}");
    }
    // Marks inside a string make no values.
    let text = format!("{:?}", ",".repeat(5_000_000));
    assert_eq!(ended("p := json.is_valid(input.t)", &text, 1 << 40), "");
}

/// `not yaml.is_valid(x)` must not hold where the limit is this engine's own.
#[test]
fn a_limit_ends_the_evaluation_and_never_looks_like_a_text_that_is_wrong() {
    let deep = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
    let block = |levels: usize| "- ".repeat(levels) + "1";
    let wide = format!(
        "a: &a {}\nb: [{}1]",
        "a".repeat(1_000_000),
        "*a,".repeat(2_000)
    );
    for call in ["yaml.is_valid(input.t)", "yaml.unmarshal(input.t)"] {
        let policy = format!("p if not {call}");
        for (text, code) in [
            (deep(300), "depth_exceeded"),
            (block(300), "depth_exceeded"),
            (wide.clone(), "size_exceeded"),
            ("a: !!timestamp 2020-01-01".into(), "eval_internal_error"),
            (block(150), ""),
            ("[1".into(), ""),
        ] {
            assert_eq!(ended(&policy, &text, 1 << 40), code, "{text:.30}");
        }
    }
}

/// OPA holds a number to a range where it has an exponent, and where a policy
/// writes it. A result may have any size.
#[test]
fn numbers_past_the_range_are_opas() {
    let long = with_text(&format!("1{}", "0".repeat(40_000)));
    for (policy, answer) in [
        ("p := json.unmarshal(input.t) > 1", "true"),
        ("p := json.is_valid(input.t)", "true"),
        ("p if not json.unmarshal(\"1e30104\")", "true"),
        ("p := 1e30000 * 1e30000 > 1e30000", "true"),
        ("p := 1e-30000 * 1e-20000 > 0", "true"),
        ("p := sum([json.unmarshal(input.t), 0.5]) > 1", "true"),
    ] {
        assert_eq!(p_with(policy, &long), answer, "{policy}");
    }
    assert!(!refusal("p := 1e30104").is_empty());
}

/// Keys that `yaml.marshal` compares digit by digit, behind what they share.
/// The digits it reads are counted, so a limit on steps ends it: as many
/// letters, which it need not read as a number, take few.
#[test]
fn the_digits_that_order_long_keys_are_counted() {
    let policy = "p := count(yaml.marshal({k: 1 | some i in numbers.range(1, 2000)
        k := concat(\"\", [sprintf(\"%d\", [i % 7]), input.t, sprintf(\"%d\", [i])])}))";
    let (digits, letters) = ("0".repeat(500), "a".repeat(500));
    assert_eq!(ended(policy, &digits, 600_000), "budget_exceeded");
    assert_eq!(ended(policy, &letters, 600_000), "");
    assert_eq!(ended(policy, &digits, 10_000_000), "");
}

/// OPA's answers.
#[test]
fn a_tab_starts_no_line_of_a_block() {
    for (text, answer) in [
        ("a:\n\t- 1", "undefined"),
        ("a: 1\n\tb: 2", "undefined"),
        ("a: 1\r\tb: 2", "undefined"),
        ("a:\n  \tb: 1", "undefined"),
        ("[1,\n\t2]", "[1, 2]"),
        ("é: [1,\n\t2]", r#"{"é": [1, 2]}"#),
        ("\u{feff}[1,\n\t2]", "[1, 2]"),
        ("\u{feff}\ta: 1", "undefined"),
        ("a:\t[1]", r#"{"a": [1]}"#),
        ("a: [1]\n\tb: 1", "undefined"),
    ] {
        let answer_here = p_with("p := yaml.unmarshal(input.t)", &with_text(text));
        assert_eq!(answer_here, answer, "{text:?}");
    }
}

/// OPA's answers: `yaml/scalar.rs` says whose rules these are.
#[test]
fn yaml_scalars_mean_what_they_mean_to_opa() {
    for (scalar, answer) in [
        (".inf", "undefined"),
        ("-.INF", "undefined"),
        (".nan", "undefined"),
        ("0x+5", "\"0x+5\""),
        ("0b+1", "1"),
        ("0X5", "5"),
        ("-0", "0"),
        ("-0x0", "0"),
        ("-0.0", "-0"),
        ("010", "8"),
        ("08", "8"),
        ("1e1_0", "10000000000"),
        (".1_", "\".1_\""),
        (".2_1", "0.21"),
        ("1e400", "\"1e400\""),
        ("-0xffffffffffffffff", "\"-0xffffffffffffffff\""),
        ("!!binary aGk=", "\"hi\""),
        ("!!binary /w==", "\"\u{fffd}\""),
        ("!!binary aGk", "undefined"),
        ("!!int 1.5", "undefined"),
        ("!!int 'true'", "undefined"),
        ("!!bool ~", "undefined"),
        ("!!float 1", "1"),
        ("!!foo 1", "\"1\""),
        ("! 1", "1"),
    ] {
        let input = with_text(&format!("a: {scalar}"));
        assert_eq!(
            p_with("p := yaml.unmarshal(input.t).a", &input),
            answer,
            "{scalar}"
        );
    }
    for (key, answer) in [
        (".inf", "{\".inf\"}"),
        ("1e6", "{\"1e+06\"}"),
        ("18446744073709551616", "{\"1.8446744e+19\"}"),
        ("-0", "{\"0\"}"),
        ("~", "undefined"),
        ("!!binary aGk=", "{\"hi\"}"),
    ] {
        let input = with_text(&format!("{key}: 1"));
        assert_eq!(
            p_with("p := object.keys(yaml.unmarshal(input.t))", &input),
            answer,
            "{key}"
        );
    }
}

/// Each line is indented by as much as it is deep: the text is longer than
/// the value, and stops at the size limit.
#[test]
fn yaml_is_written_up_to_the_size_limit() {
    let nested = (0..180).fold("xs".to_owned(), |inner, _| format!("[{inner}]"));
    let policy = format!(
        "xs := [[1] | some i in numbers.range(1, 1000000)]\np := count(yaml.marshal({nested}))"
    );
    assert_eq!(ended(&policy, "", 1 << 40), "size_exceeded");
    assert_eq!(
        p("p := yaml.marshal({\"a\": [1, \"0x+5\", \".inf\"]})"),
        r#""a:\n  - 1\n  - 0x+5\n  - \".inf\"\n""#
    );
}

/// 12,000 rules that each may read 12,000 others took 6 seconds and 1.8 GB.
#[test]
fn rules_that_read_many_others_load_quickly() {
    let started = crate::Clock::start();
    for (other, read) in [
        ("q[$]", "q[input.b]"),
        ("q.a$.b.k$", "q[input.b][input.c].k$"),
    ] {
        let rules = (0..12_000).map(|i| {
            format!("{other} if input.a == $\nr$ if data.p.{read}\n").replace('$', &i.to_string())
        });
        let policy = format!("package p\n{}", rules.collect::<String>());
        if let Err(error) = Engine::load(&[("p.rego", &policy)]) {
            panic!("{read}: {error}");
        }
    }
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

/// How many times longer the second policy takes to load than the first: the
/// median of five runs of each, in turn, without the time waited for a processor. So
/// what slows the machine for a while slows both, and one wrong reading of the time
/// that was waited decides nothing.
fn times_longer(first: &str, second: &str) -> f64 {
    let load = |policy: &str| {
        let (started, waited) = (Instant::now(), Clock::waited());
        let _ = Engine::load(&[("t.rego", policy)]);
        let taken = started.elapsed();
        taken.saturating_sub(Clock::waited() - waited).as_secs_f64()
    };
    let mut times = [[0.0; 5]; 2];
    for run in 0..5 {
        for (times, policy) in times.iter_mut().zip([first, second]) {
            times[run] = load(policy);
        }
    }
    let [first, second] = times.map(|mut times| {
        times.sort_by(f64::total_cmp);
        times[2]
    });
    second / first
}

/// Eight times the names took up to 40 times as long: each name was looked for
/// in a list of the others.
#[test]
fn names_of_a_pattern_and_a_domain_are_looked_up() {
    let list = |n: usize, one: &str, between: &str| {
        let all = (0..n).map(|i| one.replace('$', &i.to_string()));
        all.collect::<Vec<_>>().join(between)
    };
    let shapes: [&dyn Fn(usize) -> String; 5] = [
        &|n| {
            let (given, names) = (list(n, "b$ := 1", "; "), list(n, "b$", ","));
            format!(
                "p if {{ {given}; some [{}] in [{names}] }}",
                list(n, "a$", ",")
            )
        },
        &|n| {
            let (given, own) = (list(n, "b$ := 1", "; "), list(n, "a$ := x", "; "));
            format!(
                "p if {{ {given}; every x in [{}] {{ {own} }} }}",
                list(n, "b$", ",")
            )
        },
        &|n| {
            let given = list(n, "b$ := 1", "; ");
            format!(
                "p if every x in [1 | {given}; [{}]] {{ x }}",
                list(n, "b$", ",")
            )
        },
        &|n| {
            let (names, keys) = (list(n, "input.a$[c$]", ","), list(n, "input.x[d$]", ","));
            format!("p if {{ some [{names}] in [{keys}] }}")
        },
        &|n| format!("f({}) := 1", list(n, "a$", ",")),
    ];
    for (at, shape) in shapes.iter().enumerate() {
        let policy = |n| format!("package t\n{}", shape(n));
        let ratio = times_longer(&policy(3_000), &policy(24_000));
        assert!(ratio < 20.0, "shape {at}: {ratio:.1} times");
    }
    // Four times as deep, around one large body: 14 times as long.
    let nested = |depth: usize| {
        let mut term = format!("[1 | [{}] = [1]]", list(6_000, "b$", ","));
        for _ in 0..depth {
            term = format!("[1 | every x in [y | some y in {term}] {{ x }}]");
        }
        format!("package t\np := {term}")
    };
    let ratio = times_longer(&nested(25), &nested(100));
    assert!(ratio < 9.0, "{ratio:.1} times");
}

/// 240 KB of `[1 + 1, 1 + 1, …]` took over 20 seconds: each call was looked
/// for in the whole list, as each key of an object was in the other object.
#[test]
fn long_lists_and_objects_load_quickly() {
    let list = |one: &str, n: usize| {
        let all = (0..n).map(|i| one.replace('$', &i.to_string()));
        all.collect::<Vec<_>>().join(",")
    };
    for one in ["1 + 1", "{1: 1 | 1}", "1 < 1", "abs(input.a$)"] {
        let policy = |n| format!("package t\np := [{}]", list(one, n));
        let ratio = times_longer(&policy(2_000), &policy(16_000));
        assert!(ratio < 20.0, "{one}: {ratio:.1} times");
    }
    let policy = |n| {
        let (names, values) = (list("\"a$\": x$", n), list("\"a$\": 1", n));
        format!("package t\np if {{ {{{names}}} = {{{values}}} }}")
    };
    let ratio = times_longer(&policy(3_000), &policy(24_000));
    assert!(ratio < 20.0, "{ratio:.1} times");
}

/// The names are the rules' own, whatever stands between them.
#[test]
fn a_ring_through_unknown_keys_is_refused() {
    for (policy, ring) in [
        ("a.b := data.t[input.x].b", "data.t.a.b -> data.t.a.b"),
        (
            "a.b.c := data.t[input.x][input.y].c",
            "data.t.a.b.c -> data.t.a.b.c",
        ),
        ("a.b := 1\nc := data[input.x].c", "data.t.c -> data.t.c"),
        (
            "a[1] := x if x := f(1)\nf(x) := data.t.a[x]",
            " -> data.t.f",
        ),
        ("a := data.t.b\nb := data.t[input.x]", " -> data.t.b"),
    ] {
        let message = refusal(policy);
        assert!(message.contains("rego_recursion_error"), "{message}");
        assert!(message.contains(ring), "{message}");
    }
    let engine = Engine::load(&[("t.rego", "package t\na.b := data.t[input.x].c\nd.e := 1")]);
    assert!(engine.is_ok());
}
