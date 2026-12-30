//! Tests that the cost of a built-in function is limited, and that one caller's
//! input can't change the results of other evaluations.

use super::{answers, empty};
use rego_rust::{Engine, EvalCode, Limits, Options, Value, json};
use std::time::Duration;

/// Evaluates `x := <call>` with an input, and returns the code of the error, if
/// there is one.
#[track_caller]
fn ends(call: &str, input: &str, options: &Options) -> Option<EvalCode> {
    let started = crate::Clock::start();
    let answer = answers(&format!("p := x if x := {call}"), input, options);
    // Far longer than any of these calls takes, and far shorter than the
    // expensive ones would take without a limit.
    let took = started.elapsed();
    assert!(took < Duration::from_secs(60), "{call}: {took:?}");
    answer.err().map(|error| error.code)
}

fn steps(steps: u64) -> Options {
    Options::default().with_limits(Limits::default().with_steps(steps))
}

fn size(size: u64) -> Options {
    Options::default().with_limits(Limits::default().with_size(size))
}

/// Evaluates queries on one engine, one after another, and returns the last
/// result.
fn in_turn(policy: &str, asked: &[(&str, &str)]) -> String {
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let mut last = String::new();
    for (rule, input) in asked {
        let query = engine.query(&format!("data.t.{rule} = x"));
        let input = json::parse(input).expect("the input is JSON");
        let results = engine
            .eval(
                &query.expect("the query loads"),
                &empty(),
                Some(&input),
                &Options::default(),
            )
            .expect("the policy evaluates");
        last = results
            .first()
            .map_or("undefined".into(), |r| r["x"].to_string());
    }
    last
}

#[cfg(feature = "json-schema")]
#[test]
fn a_callers_schema_never_stands_in_for_one_that_differs_in_a_numbers_text() {
    let policy = r#"package t
allow if json.match_schema({"n": input.n}, {"properties": {"n": {"const": 0}}})[0]
counts := json.match_schema("[]", {"minItems": 1.0})
theirs := json.match_schema("[]", input.schema)
"#;
    let asked = ("allow", r#"{"n": -0.0}"#);
    let attack = r#"{"schema": {"properties": {"n": {"const": -0.0}}}}"#;
    assert_eq!(in_turn(policy, &[asked]), "undefined");
    assert_eq!(in_turn(policy, &[("theirs", attack), asked]), "undefined");
    // Go doesn't accept `1.0` as a count, but accepts `1`.
    let count = ("theirs", r#"{"schema": {"minItems": 1}}"#);
    let asked = ("counts", "{}");
    assert_eq!(in_turn(policy, &[count, asked]), "undefined");
}

#[cfg(feature = "json-schema")]
#[test]
fn a_callers_pattern_never_stands_in_for_a_glob_of_the_policy() {
    let policy = r#"package t
allow if not blocked
blocked if glob.match("secret:*", [":"], input.resource)
valid := regex.is_valid(input.pattern)
matches := regex.match(input.pattern, "a")
judged := json.match_schema(input.pattern, {"format": "regex"})
schema := json.match_schema("a", {"pattern": input.pattern})
evict := count([1 | some n in numbers.range(1, 1200); regex.match(sprintf("%d", [n]), "a")])
"#;
    let asked = ("allow", r#"{"resource": "secret:key"}"#);
    let attack = r#"{"pattern": "\u0000:\u0000secret:*"}"#;
    assert_eq!(in_turn(policy, &[asked]), "undefined");
    let mut ways = vec!["valid", "matches"];
    if cfg!(feature = "json-schema") {
        ways.extend(["judged", "schema"]);
    }
    for way in ways {
        assert_eq!(in_turn(policy, &[(way, attack), asked]), "undefined");
        // The same after the cache was emptied, on an engine that had already
        // compiled the glob.
        let all = [asked, ("evict", "{}"), (way, attack), asked];
        assert_eq!(in_turn(policy, &all), "undefined");
    }
}

#[test]
fn two_globs_never_share_a_place() {
    // A delimiter can be any character, including one that is in a pattern.
    let policy = r#"package t
first := glob.match("\u0000*", null, "\u0000abc")
second := glob.match("*", ["\u0000"], "abc")
"#;
    let alone = in_turn(policy, &[("second", "{}")]);
    assert_eq!(alone, "true");
    assert_eq!(in_turn(policy, &[("first", "{}"), ("second", "{}")]), alone);
}

#[test]
fn finding_all_matches_counts_what_is_read() {
    // The pattern looks for a longer match, so each search reads the whole rest
    // of the text.
    let pattern = "\".*[^A-Z]|[A-Z]\"";
    let input = format!(r#"{{"t": "{}"}}"#, "ABCDEFGHIJ".repeat(20_000));
    for call in [
        format!("regex.replace(input.t, {pattern}, \"b\")"),
        format!("regex.split({pattern}, input.t)"),
        format!("regex.find_n({pattern}, input.t, -1)"),
        format!("regex.find_all_string_submatch_n({pattern}, input.t, -1)"),
    ] {
        assert_eq!(
            ends(&call, &input, &steps(20_000_000)),
            Some(EvalCode::Budget),
            "{call}"
        );
    }
    // An ordinary pattern reads a long text about once.
    for call in [
        r#"regex.replace(input.t, "[A-J]", "b")"#,
        r#"regex.split("A\\w", input.t)"#,
        r#"count(regex.find_n("AB?\\s*", input.t, -1))"#,
    ] {
        assert_eq!(ends(call, &input, &steps(1_000_000)), None, "{call}");
    }
}

/// Every call counts the places of the lists and objects in its arguments. A
/// function must itself count the texts in them that it reads.
#[test]
fn a_call_counts_the_texts_within_its_arguments() {
    let input = json::to_json(&Value::object(vec![
        ("long".into(), "a".repeat(100_000).into()),
        (
            "options".into(),
            Value::object(vec![("a".repeat(100_000).into(), 1.into())]),
        ),
        (
            "pair".into(),
            Value::array(vec![1.into(), "a".repeat(100_000).into()]),
        ),
        (
            "url".into(),
            format!("http://a/{}", "b/".repeat(50_000)).into(),
        ),
    ]));
    let keys = r#""aws_access_key": "a", "aws_secret_access_key": "made-up-secret", "aws_service": "c", "aws_region": "d""#;
    let sign =
        format!(r#"providers.aws.sign_req({{"method": "get", "url": input.url}}, {{{keys}}}, 1)"#);
    let mut calls = vec![
        r#"time.format([1, "UTC", input.long])"#,
        "time.clock([1, input.long])",
        "time.date([1, input.long])",
        "time.weekday([1, input.long])",
        "time.add_date(input.pair, 1, 1, 1)",
        "time.diff([1, input.long], 1)",
        "json.marshal_with_options(1, input.options)",
        "urlquery.encode_object({input.long: [input.long]})",
        "net.cidr_merge([input.long])",
        "net.cidr_contains_matches([input.long], [input.long])",
    ];
    if cfg!(any(
        feature = "crypto",
        feature = "fips",
        feature = "fips-aws-lc"
    )) {
        calls.push(&sign);
    }
    if cfg!(feature = "json-schema") {
        calls.push(r#"json.verify_schema({"type": input.long})"#);
    }
    for call in calls {
        // Without the texts, each of these calls counts only a few dozen steps,
        // regardless of their length.
        let ended = ends(call, &input, &steps(5_000));
        assert_eq!(ended, Some(EvalCode::Budget), "{call}");
        assert_eq!(ends(call, &input, &steps(500_000)), None, "{call}");
    }
}

/// A comprehension counts the places of everything it collects while it
/// collects. The resulting value can be much smaller, even a single member.
#[test]
fn a_comprehension_counts_what_it_collects() {
    let input = json::to_json(&Value::array((0..300).map(Value::from).collect()));
    let each = "some i in input; some j in input";
    for (call, least) in [
        (format!("[1 | {each}]"), 2_000_000),
        (format!("{{1 | {each}}}"), 2_000_000),
        (format!("{{[]: 1 | {each}}}"), 4_000_000),
    ] {
        let ended = ends(&call, &input, &size(least));
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
        assert_eq!(ends(&call, &input, &size(5_000_000)), None, "{call}");
    }
}

/// The parts of a text are counted while they are split off, not after a list
/// holds all of them.
#[test]
fn a_text_is_split_no_further_than_the_size_limit() {
    let input = json::to_json(&Value::object(vec![
        ("text".into(), "a&".repeat(100_000).into()),
        ("raw".into(), "/2Em".repeat(50_000).into()),
    ]));
    for call in [
        r#"split(input.text, "")"#,
        r#"split(input.text, "&")"#,
        r#"strings.split_n(input.text, "&", -90000)"#,
        r#"strings.split_n(input.text, "", 90000)"#,
        r#"split(base64.decode(input.raw), "")"#,
        r#"split(base64.decode(input.raw), "a")"#,
        "urlquery.decode_object(input.text)",
    ] {
        let ended = ends(call, &input, &size(1_000_000));
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
        assert_eq!(ends(call, &input, &size(100_000_000)), None, "{call}");
    }
    // The function doesn't create the parts that it leaves out.
    let few = r#"strings.split_n(input.text, "&", -3)"#;
    assert_eq!(ends(few, &input, &size(250_000)), None);
}

/// A key that isn't a string is written as text, so every level of nested keys
/// doubles the escapes.
#[test]
fn an_answer_is_written_within_a_limit() {
    let mut value = Value::from("a\"");
    for _ in 0..40 {
        value = Value::object(vec![(Value::array(vec![value]), 1.into())]);
    }
    assert!(value.to_string().len() < 1000);
    let error = json::to_json_within(&value, 1 << 20).expect_err("it is terabytes");
    assert_eq!(error.code, EvalCode::Size);
    let small = json::parse(r#"{"a": [1, "b"]}"#).expect("it is JSON");
    let text = json::to_json(&small);
    let most = text.len() as u64;
    assert_eq!(json::to_json_within(&small, most).as_ref(), Ok(&text));
    assert!(json::to_json_within(&small, most - 1).is_err());
}

/// The regex crate can take seconds to parse a pattern of a few kilobytes. The
/// steps for that are counted before it starts.
#[test]
fn a_pattern_counts_its_classes_and_choices() {
    for (pattern, times) in [
        ("(?i:\\pL)", 2000),
        ("(?i:\\p{any})", 200),
        ("\\pL", 20_000),
        ("a?", 50_000),
        ("|", 50_000),
        ("(?i:[\\x{100}-\\x{FFFF}])", 200),
    ] {
        let input = json::to_json(&Value::object(vec![(
            "p".into(),
            pattern.repeat(times).into(),
        )]));
        let call = "regex.match(input.p, \"x\")";
        let ended = ends(call, &input, &steps(1_000_000));
        let limits = [Some(EvalCode::Budget), Some(EvalCode::Size)];
        assert!(limits.contains(&ended), "{pattern}: {ended:?}");
        let ended = ends(call, &input, &size(200_000));
        assert_eq!(ended, Some(EvalCode::Size), "{pattern}");
    }
    // An ordinary pattern counts few steps.
    let input = r#"{"p": "(?i)^\\pL[\\p{L}\\d_-]{0,62}@example\\.com$"}"#;
    assert_eq!(
        ends("regex.match(input.p, \"x\")", input, &steps(250_000)),
        None
    );
}

/// The compiled pattern repeats the list of all delimiters for each `*` of a
/// glob, so the size and the steps must count the list for each `*`.
#[test]
fn a_glob_counts_its_delimiters_for_each_star() {
    let delimiters: Vec<Value> = ('\u{4e00}'..'\u{59b8}')
        .map(|c| c.to_string().into())
        .collect();
    let glob = |stars: usize| {
        json::to_json(&Value::object(vec![
            ("g".into(), "*a".repeat(stars).into()),
            ("d".into(), Value::array(delimiters.clone())),
        ]))
    };
    let call = "glob.match(input.g, input.d, \"xa\")";
    let ended = ends(call, &glob(3000), &Options::default());
    assert_eq!(ended, Some(EvalCode::Size));
    assert_eq!(
        ends(call, &glob(30), &steps(100_000)),
        Some(EvalCode::Budget)
    );
    assert_eq!(ends(call, &glob(1), &steps(100_000)), None);
}

/// The key is written once for each of its items.
#[test]
fn a_query_counts_a_key_for_each_item() {
    let input = json::to_json(&Value::object(vec![
        ("k".into(), "&".repeat(1000).into()),
        ("a".into(), Value::array(vec!["".into(); 1000])),
    ]));
    let call = "urlquery.encode_object({input.k: input.a})";
    assert_eq!(ends(call, &input, &steps(20_000)), Some(EvalCode::Budget));
    assert_eq!(ends(call, &input, &size(2_000_000)), Some(EvalCode::Size));
    assert_eq!(ends(call, &input, &steps(1_000_000)), None);
}

#[test]
fn a_match_counts_the_text_and_the_pattern() {
    let input = format!(r#"{{"t": "{}"}}"#, "a".repeat(1_000_000));
    let call = r#"regex.match("(a|b)*c[ab]{500}", input.t)"#;
    assert_eq!(ends(call, &input, &steps(100_000)), Some(EvalCode::Budget));
    assert_eq!(ends(call, &input, &steps(10_000_000)), None);
}

/// Go combines the common beginnings of alternatives before it measures a
/// pattern, so OPA accepts `choices`. This engine can't tell whether Go would
/// accept a pattern of this size, so it ends the evaluation instead of
/// returning that the pattern doesn't match.
#[test]
fn a_pattern_that_may_be_too_large_for_go_ends_the_evaluation() {
    let letter = |n: u8| char::from(b'a' + n % 26);
    let words: Vec<String> = (0..900_u16)
        .map(|n| [n / 676, n / 26, n].map(|part| letter((part % 26) as u8)))
        .map(|letters| letters.iter().collect())
        .collect();
    let choices = format!("^(?:{}){{1,1000}}$", words.join("|"));
    let deep = format!("{}a{}", "(".repeat(1001), ")".repeat(1001));
    for pattern in [choices, deep] {
        let input = json::to_json(&Value::object(vec![("p".into(), pattern.into())]));
        for call in ["match(input.p, \"aab\")", "is_valid(input.p)"] {
            let ended = ends(&format!("regex.{call}"), &input, &Options::default());
            assert_eq!(ended, Some(EvalCode::Size), "{call}");
        }
    }
}

#[test]
fn a_pattern_counts_what_it_takes_to_compile() {
    // A pattern of a few bytes compiles to megabytes.
    let call = r#"regex.match("\\pL{100}", "a")"#;
    assert_eq!(ends(call, "{}", &steps(20_000)), Some(EvalCode::Budget));
    assert_eq!(ends(call, "{}", &size(1 << 20)), Some(EvalCode::Size));
    assert_eq!(ends(call, "{}", &Options::default()), None);
    // Go accepts this pattern, so `undefined` would be a wrong result.
    let call = r#"regex.match("\\pL{1000}", "a")"#;
    assert_eq!(ends(call, "{}", &Options::default()), Some(EvalCode::Size));
    let call = r#"regex.is_valid("\\pL{1000}")"#;
    assert_eq!(
        answers(&format!("p := {call}"), "{}", &steps(1000)).unwrap(),
        ["true"]
    );
}

#[test]
fn groups_count_before_they_are_kept() {
    let input = format!(
        r#"{{"p": "{}", "t": "{}"}}"#,
        "()".repeat(5000),
        "a".repeat(5000)
    );
    let call = "regex.find_all_string_submatch_n(input.p, input.t, -1)";
    assert_eq!(
        ends(call, &input, &Options::default()),
        Some(EvalCode::Size)
    );
}

#[test]
fn a_deep_pattern_is_read_and_run() {
    let pattern = format!("{}a{}", "(".repeat(900), ")".repeat(900));
    let input = format!(r#"{{"p": "{pattern}"}}"#);
    let policy = r#"p := [regex.is_valid(input.p), regex.match(input.p, "a")]"#;
    let answer = answers(policy, &input, &Options::default()).unwrap();
    assert_eq!(answer, ["[true, true]"]);
}

#[test]
fn what_the_crate_cannot_say_ends_the_evaluation() {
    // With `undefined`, `not` would succeed.
    let call = r#"regex.match("(?i)\\p{LC}", "a")"#;
    assert_eq!(
        ends(call, "{}", &Options::default()),
        Some(EvalCode::Internal)
    );
}

#[test]
fn no_width_or_precision_stops_the_program() {
    // Rust's own formatting doesn't support a precision above 65,535.
    for verb in [
        "f", "e", "E", "g", "G", "x", "X", "b", "F", "v", "d", "s", "q", "U", "c", "o",
    ] {
        for precision in ["65535", "65536", "*", "1000001"] {
            for argument in ["1.5", "5", "123456789012345678901234567890", "\"a\""] {
                let call = format!(
                    r#"count(sprintf("%.{precision}{verb}|%-{precision}{verb}", [70000, {argument}, 70000, {argument}])) > 0"#
                );
                assert_eq!(ends(&call, "{}", &Options::default()), None, "{call}");
            }
        }
    }
}

#[test]
fn a_text_stops_at_the_size_limit_while_it_is_written() {
    // The first result would have 200 parts of 10 MB. The others repeat a text
    // of 1 MB. None of them may be created in full.
    let calls = [
        format!(
            r#"sprintf("{}", numbers.range(1, 200))"#,
            "%9999999d".repeat(200)
        ),
        format!(r#"sprintf("{}", [input.t])"#, "%[1]x".repeat(200)),
        r#"sprintf("%v", [[input.t, input.t, input.t, input.t]])"#.into(),
    ];
    let input = format!(r#"{{"t": "{}"}}"#, "a".repeat(1_000_000));
    for call in calls {
        assert_eq!(
            ends(&call, &input, &size(3 << 20)),
            Some(EvalCode::Size),
            "{call}"
        );
    }
}

#[test]
fn a_path_may_be_of_any_length() {
    let input = format!(
        r#"{{"o": {{"a": {{"a": 1, "b": 2}}, "c": 3}}, "p": "{}a", "l": [{}"a"]}}"#,
        "a/".repeat(1_000_000),
        r#""a","#.repeat(200_000),
    );
    // As in OPA, a path that continues below a number has no effect there:
    // `json.filter` keeps the number, and `json.remove` doesn't remove it.
    for (call, wanted) in [
        ("json.filter(input.o, [input.p])", r#"{"a": {"a": 1}}"#),
        ("json.filter(input.o, [input.l])", r#"{"a": {"a": 1}}"#),
        (
            "json.filter(input.o, [input.p, \"a/b\"])",
            r#"{"a": {"a": 1, "b": 2}}"#,
        ),
        (
            "json.remove(input.o, [input.p])",
            r#"{"a": {"a": 1, "b": 2}, "c": 3}"#,
        ),
        (
            "json.remove(input.o, [input.p, \"a/a\"])",
            r#"{"a": {"b": 2}, "c": 3}"#,
        ),
        (
            "json.remove(input.o, [input.l])",
            r#"{"a": {"a": 1, "b": 2}, "c": 3}"#,
        ),
    ] {
        let policy = format!("p := x if x := {call}");
        // The stack size of an ordinary server thread.
        let input = input.clone();
        let thread = std::thread::Builder::new().stack_size(2 << 20);
        let answer = thread.spawn(move || answers(&policy, &input, &Options::default()));
        let answer = answer.expect("a thread").join().expect("no panic");
        assert_eq!(answer.expect("an answer"), [wanted], "{call}");
    }
}

#[test]
fn a_patch_cannot_double_a_document_without_end() {
    let copies = |count: usize| -> String {
        let one = |n| format!(r#"{{"op": "copy", "from": "", "path": "/x{n}"}}"#);
        let all: Vec<String> = (0..count).map(one).collect();
        format!(r#"{{"o": {{"a": 1}}, "ops": [{}]}}"#, all.join(","))
    };
    let patch = "json.patch(input.o, input.ops)";
    for call in [
        patch.to_string(),
        format!("{patch} == {patch}"),
        format!("count({{{patch}}})"),
        format!("json.patch({patch}, [{{\"op\": \"test\", \"path\": \"\", \"value\": {patch}}}])"),
    ] {
        let ended = ends(&call, &copies(45), &Options::default());
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
        // Here the document's size exceeds a `u64`.
        let ended = ends(&call, &copies(900), &Options::default());
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
        assert_eq!(ends(&call, &copies(5), &Options::default()), None, "{call}");
    }
    // The compared values count with their full size, although both take little
    // memory.
    let same = format!("{patch} == {patch}");
    assert_eq!(
        ends(&same, &copies(18), &steps(5_000)),
        Some(EvalCode::Budget)
    );
}

#[test]
fn a_patch_cannot_nest_a_document_without_end() {
    let one = r#"{"op": "copy", "from": "", "path": "/a"}"#;
    let input = format!(
        r#"{{"o": {{"a": 1}}, "ops": [{}{one}]}}"#,
        format!("{one},").repeat(20_000)
    );
    let call = "json.patch(input.o, input.ops)";
    assert_eq!(
        ends(call, &input, &Options::default()),
        Some(EvalCode::Depth)
    );
}

/// The loops before the call make it run at different depths of the stack, to
/// test that the space that is left doesn't matter.
#[test]
fn a_value_that_nests_deep_has_room_wherever_it_is_gone_through() {
    let nest = |open: &str, close: &str| format!("{}1{}", open.repeat(990), close.repeat(990));
    let input = format!(
        r#"{{"a": {}, "o": {}}}"#,
        nest("[", "]"),
        nest("{\"a\": ", "}")
    );
    let evaluate = move || {
        for loops in (0..1000).step_by(40) {
            let before: String = (0..loops).map(|n| format!("some x{n} in [1]; ")).collect();
            for call in [
                "yaml.marshal(input.o)",
                "json.marshal(input.o)",
                "sprintf(\"%v\", [input.o])",
                "object.union_n([input.o, input.o])",
                "{input.a, [input.a]}",
            ] {
                let call = format!("[1 | {before}count({call}) > 0]");
                assert_eq!(ends(&call, &input, &Options::default()), None);
            }
        }
    };
    let small = std::thread::Builder::new().stack_size(2 << 20);
    let thread = small.spawn(evaluate).expect("a thread");
    thread.join().expect("it has room");
}

#[test]
fn json_stops_at_the_size_limit_while_it_is_read_and_written() {
    let input = format!(
        r#"{{"t": "{}", "i": "{}", "d": {}1{}}}"#,
        "<".repeat(1_000_000),
        " ".repeat(100_000),
        "[".repeat(900),
        "]".repeat(900),
    );
    // The results of `json.marshal` and `json.marshal_with_options` would be at
    // least a hundred times the limit. The other calls reach the limit while
    // they build values.
    for call in [
        "json.marshal([input.t | some _ in numbers.range(1, 1000)])",
        "json.marshal([[input.t, n] | some n in numbers.range(1, 1000)])",
        r#"json.marshal_with_options(input.d, {"indent": input.i})"#,
        r#"json.marshal_with_options(numbers.range(1, 10000), {"prefix": input.i})"#,
        // Every two bytes of the text become at least 24 bytes of a value.
        r#"json.unmarshal(sprintf("[%s1]", [replace(input.i, " ", "1,1,1,1,")]))"#,
        r#"[json.unmarshal(concat("", ["[", concat(",", ["[[0]]" | some _ in numbers.range(1, 2000)]), "]"])) | some _ in numbers.range(1, 100)]"#,
    ] {
        assert_eq!(
            ends(call, &input, &size(8 << 20)),
            Some(EvalCode::Size),
            "{call}"
        );
    }
}

#[test]
fn a_key_that_holds_keys_cannot_double_without_end() {
    let mut policy = String::from("x0 := {\"a\"}\n");
    for n in 1..60 {
        policy += &format!("x{n} := {{{{x{}: 1}}: 1}}\n", n - 1);
    }
    policy += "p := count(json.marshal(x59))";
    // Each level escapes the quotes and backslashes of the level inside again.
    let answer = answers(&policy, "{}", &size(8 << 20));
    assert_eq!(answer.expect_err("too large").code, EvalCode::Size);
}

#[test]
fn a_value_that_shares_its_parts_is_printed_within_the_limit() {
    let mut policy = String::from("x0 := [input.t]\n");
    for n in 1..60 {
        policy += &format!("x{n} := [x{0}, x{0}]\n", n - 1);
    }
    for last in [
        r#"p := sprintf("%v", [x59])"#,
        r#"p := sprintf("%d %.3s", [1, x59])"#,
        "p := json.marshal_with_options({}, {x59: 1})",
    ] {
        let policy = format!("{policy}{last}");
        let answer = answers(&policy, r#"{"t": "a"}"#, &size(8 << 20));
        assert_eq!(
            answer.expect_err("too large").code,
            EvalCode::Size,
            "{last}"
        );
    }
}

#[cfg(feature = "json-schema")]
#[test]
fn values_held_against_a_schema_are_written_within_the_limit() {
    // The same text occurs many times, but takes memory only once.
    let input = format!(r#"{{"t": "{}"}}"#, "a".repeat(1 << 20));
    let list = "[input.t | some _ in numbers.range(1, 100)]";
    let pairs = "[[input.t, n] | some n in numbers.range(1, 100)]";
    for call in [
        format!(r#"json.match_schema({{"a": {list}}}, {{"const": 1}})"#),
        format!(r#"json.match_schema({{"a": 1}}, {{"const": {list}}})"#),
        format!(
            r#"json.match_schema({{"a": {pairs}}}, {{"properties": {{"a": {{"uniqueItems": true}}}}}})"#
        ),
    ] {
        let ended = ends(&call, &input, &size(32 << 20));
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
    }
}

#[cfg(feature = "json-schema")]
#[test]
fn long_numbers_in_a_schema_are_paid_for() {
    let input = format!(r#"{{"n": {}7}}"#, "3".repeat(1_000_000));
    for schema in [r#"{"multipleOf": 7}"#, r#"{"maximum": 5}"#] {
        let call =
            format!(r#"json.match_schema({{"a": input.n}}, {{"properties": {{"a": {schema}}}}})"#);
        let ended = ends(&call, &input, &steps(10_000_000));
        assert_eq!(ended, Some(EvalCode::Budget), "{call}");
    }
}

#[test]
fn answers_that_are_kept_for_an_evaluation_take_of_its_size() {
    for call in [
        r#"count([1 | some n in numbers.range(1, 60000); rand.intn(sprintf("%d", [n]), 9) >= 0])"#,
        r#"count([1 | some n in numbers.range(1, 60000); uuid.rfc4122(sprintf("%d", [n]))])"#,
    ] {
        let ended = ends(call, "{}", &size(8 << 20));
        assert_eq!(ended, Some(EvalCode::Size), "{call}");
        assert_eq!(ends(call, "{}", &size(64 << 20)), None, "{call}");
    }
}

#[test]
fn json_that_nests_deeper_than_a_value_may_ends_the_evaluation() {
    let nested =
        |levels: usize| format!(r#"{{"t": "{}{}"}}"#, "[".repeat(levels), "]".repeat(levels));
    for call in [
        "json.unmarshal(input.t)",
        // With `false`, `not` could hide a denial.
        "{1 | not json.is_valid(input.t)}",
        #[cfg(feature = "json-schema")]
        "json.match_schema(input.t, {})",
    ] {
        let depth = Some(EvalCode::Depth);
        assert_eq!(
            ends(call, &nested(1001), &Options::default()),
            depth,
            "{call}"
        );
        assert_eq!(
            ends(call, &nested(1_000_000), &Options::default()),
            depth,
            "{call}"
        );
        assert_eq!(
            ends(call, &nested(990), &Options::default()),
            None,
            "{call}"
        );
    }
}

#[test]
fn work_on_two_long_texts_counts_both() {
    let input = format!(
        r#"{{"a": "{}", "b": "{}", "c": "{}"}}"#,
        "a".repeat(1_000_000),
        "é".repeat(500_000) + "a",
        "a".repeat(500_000) + "b",
    );
    // The time must not grow with the product of the two lengths, as it does if
    // each character of one text is searched for in the other text.
    for call in [
        "count(trim(input.a, input.b))",
        "count(trim_left(input.a, input.b))",
        "count(trim_right(input.a, input.b))",
    ] {
        assert_eq!(ends(call, &input, &Options::default()), None, "{call}");
        assert_eq!(
            ends(call, &input, &steps(500_000)),
            Some(EvalCode::Budget),
            "{call}"
        );
    }
    for call in [
        "indexof_n(input.a, input.c)",
        r#"strings.replace_n({input.c: ""}, input.a)"#,
        "strings.any_prefix_match([input.a | some _ in numbers.range(1, 100)], [input.c | some _ in numbers.range(1, 100)])",
    ] {
        assert_eq!(
            ends(call, &input, &steps(10_000_000)),
            Some(EvalCode::Budget),
            "{call}"
        );
    }
}

#[test]
fn paths_through_a_graph_count_their_length() {
    // Each node leads to the next two, so the number of paths grows
    // exponentially.
    let edges: Vec<String> = (0..60)
        .map(|n| format!(r#""{n}": ["{}", "{}"]"#, n + 1, n + 2))
        .collect();
    let input = format!(r#"{{"g": {{{}}}}}"#, edges.join(","));
    let call = r#"graph.reachable_paths(input.g, ["0"])"#;
    assert_eq!(
        ends(call, &input, &steps(1_000_000)),
        Some(EvalCode::Budget)
    );
}

#[test]
fn a_limit_of_our_own_is_never_an_answer() {
    // OPA has a value for each of these calls. If the result were `undefined`
    // or `false` here, `not` could turn a denial into permission.
    let input = format!(
        r#"{{"terms": "package a\np := {}1{}", "digits": "{}", "big": "{}"}}"#,
        "[".repeat(300),
        "]".repeat(300),
        "1".repeat(20_000),
        " ".repeat(17 << 20),
    );
    for (call, code) in [
        (r#"rego.parse_module("a", input.terms)"#, EvalCode::Depth),
        (r#"rego.parse_module("a", input.big)"#, EvalCode::Size),
        ("units.parse(input.digits)", EvalCode::Size),
        ("units.parse_bytes(input.digits)", EvalCode::Size),
        (r#"units.parse("1e5000")"#, EvalCode::Size),
        (r"regex.match(`\pL{1000}`, input.digits)", EvalCode::Size),
        (
            r#"json.is_valid(concat("", ["[" | some _ in numbers.range(1, 2000)]))"#,
            EvalCode::Depth,
        ),
        (
            r#"net.cidr_merge(["::ffff:10.0.0.0/108", "0.0.0.0/7"])"#,
            EvalCode::Internal,
        ),
    ] {
        assert_eq!(
            ends(call, &input, &Options::default()),
            Some(code),
            "{call}"
        );
    }
}

#[cfg(feature = "graphql")]
#[test]
fn a_schema_this_engine_cannot_judge_is_not_called_invalid() {
    // OPA returns `true` for each of these.
    for call in [
        r#"graphql.schema_is_valid("extend type __Type { x: Int } type Query { a: Int }")"#,
        r#"graphql.is_valid("{ __typename }", "schema { query: E } enum E { A }")"#,
        r#"graphql.is_valid("{ a }", "schema { query: I } input I { a: Int }")"#,
    ] {
        let ended = ends(call, "{}", &Options::default());
        assert_eq!(ended, Some(EvalCode::Internal), "{call}");
    }
}

/// The FIPS module takes some milliseconds to derive the public key of a
/// private key on P-384 or P-521. The other builds need a tenth of a
/// millisecond. The limit on steps has to end a policy that reads a long list
/// of such keys before it takes minutes.
#[cfg(feature = "fips")]
#[test]
fn what_the_fips_module_is_slow_at_costs_more() {
    use super::certificates::{seq, tlv};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let keys = |curve: &[u8], size: usize, count: usize| {
        let named = tlv(0xa0, &[&tlv(6, &[curve])]);
        let der = seq(&[&[2, 1, 1], &tlv(4, &[&vec![1; size]]), &named]);
        let text = STANDARD.encode(der);
        let pem = format!("-----BEGIN EC PRIVATE KEY-----\n{text}\n-----END EC PRIVATE KEY-----\n");
        format!("\"{}\"", STANDARD.encode(pem.repeat(count)))
    };
    let read = "crypto.parse_private_keys(input)";
    let p256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    let budget = Some(EvalCode::Budget);
    for (curve, size, each) in [
        (p256, 32, 2000),
        (&[0x2b, 0x81, 4, 0, 34], 48, 15_000),
        (&[0x2b, 0x81, 4, 0, 35], 66, 45_000),
    ] {
        let one = keys(curve, size, 1);
        assert_eq!(ends(read, &one, &steps(each - 1)), budget);
        assert_eq!(ends(read, &one, &steps(each + 1000)), None);
        let many = keys(curve, size, 40);
        assert_eq!(ends(read, &many, &steps(40 * each - 1)), budget);
    }
    for (call, least) in [
        ("crypto.hmac.equal(\"a\", \"b\")", 1000),
        ("uuid.rfc4122(\"a\")", 1000),
        ("crypto.sha256(\"a\")", 40),
        ("crypto.hmac.sha256(\"a\", \"a-made-up-secret\")", 60),
    ] {
        assert_eq!(ends(call, "0", &steps(least - 1)), budget, "{call}");
        assert_eq!(ends(call, "0", &steps(least + 20)), None, "{call}");
    }
}
