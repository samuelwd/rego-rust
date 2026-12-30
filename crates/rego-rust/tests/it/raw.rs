//! Tests of strings that aren't valid UTF-8. `recorded/raw.jsonl` has OPA's
//! results for the built-in functions. These tests check what must always hold:
//! such a string is never confused with another string, with valid text, or
//! with a value that isn't a string, and a built-in function that doesn't
//! support it ends the evaluation.

use super::{empty, evaluated, p};
use rego_rust::{Engine, EvalCode, Options, Value, ValueRef, json};

fn raw(bytes: &[u8]) -> Value {
    Value::from_bytes(bytes.to_vec())
}

fn object(entries: &[(&str, Value)]) -> Value {
    let entries = entries.iter().map(|(k, v)| (Value::from(*k), v.clone()));
    Value::object(entries.collect())
}

/// Returns the code of the error that ends the evaluation of `p` with this
/// input, or `None` if there is none.
#[track_caller]
fn code(rule: &str, input: &Value) -> Option<EvalCode> {
    let policy = format!("package t\n{rule}");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let ends = engine.eval(&query, &empty(), Some(input), &Options::default());
    ends.err().map(|error| error.code)
}

#[test]
fn text_has_one_form() {
    assert_eq!(raw("é".as_bytes()), Value::from("é"));
    assert_eq!(raw("é".as_bytes()).as_str(), Some("é"));
    assert!(matches!(raw(b"\xff").view(), ValueRef::Bytes(b"\xff")));
    assert_eq!(raw(b"\xff").as_str(), None);
    assert_ne!(raw(b"\xff"), Value::from("\u{fffd}"));
    assert_ne!(raw(b"\xff"), raw(b"\xfe"));
    assert_ne!(raw(b"\xff"), Value::from(""));
}

#[test]
fn strings_stand_in_the_order_of_their_bytes() {
    let ordered: [&[u8]; 9] = [
        b"",
        b"a",
        b"a\x80",
        "a\u{e9}".as_bytes(),
        b"a\xff",
        b"b",
        b"\xc3",
        "\u{e9}".as_bytes(),
        b"\xff",
    ];
    for (a, one) in ordered.iter().enumerate() {
        for (b, other) in ordered.iter().enumerate() {
            assert_eq!(raw(one).cmp(&raw(other)), a.cmp(&b), "{one:?} {other:?}");
        }
        assert!(raw(one) > Value::from(9));
        assert!(raw(one) < Value::array(Vec::new()));
    }
    let set = Value::set(ordered.iter().rev().map(|b| raw(b)).collect());
    let listed: Vec<_> = set.items().expect("a set").iter().collect();
    let wanted: Vec<_> = ordered.iter().map(|b| raw(b)).collect();
    assert_eq!(listed, wanted.iter().collect::<Vec<_>>());
    // Every member is found, whether or not it is valid UTF-8.
    let entries = ordered
        .iter()
        .zip(0_i64..)
        .map(|(b, n)| (raw(b), Value::from(n)));
    let object = Value::object(entries.collect());
    for (bytes, n) in ordered.iter().zip(0_i64..) {
        assert_eq!(object.get(&raw(bytes)), Some(&Value::from(n)));
        assert!(set.get(&raw(bytes)).is_some());
        if let Ok(text) = std::str::from_utf8(bytes) {
            assert_eq!(object.get_str(text), Some(&Value::from(n)));
        }
    }
    assert_eq!(object.get(&raw(b"a\xfe")), None);
    assert_eq!(object.get_str("a\u{fffd}"), None);
}

#[test]
fn what_reads_no_such_string_ends_the_evaluation() {
    let bad = raw(b"a\xff");
    let places = [
        bad.clone(),
        Value::array(vec![1.into(), bad.clone()]),
        Value::set(vec![bad.clone()]),
        Value::object(vec![(bad.clone(), 1.into())]),
        object(&[("k", Value::array(vec![object(&[("k", bad.clone())])]))]),
    ];
    let calls = [
        #[cfg(feature = "graphql")]
        "graphql.is_valid(input.x, \"type Q { a: Int }\")",
        #[cfg(feature = "json-schema")]
        "json.verify_schema(input.x)",
        #[cfg(feature = "json-schema")]
        "json.match_schema(input.x, {\"type\": \"string\"})",
        "strings.render_template(input.x, {})",
        #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
        "io.jwt.decode(input.x)",
        #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
        "io.jwt.verify_hs256(\"a.b.c\", input.x)",
        #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
        "crypto.x509.parse_certificates(input.x)",
        "regex.globs_match(input.x, \"a\")",
        "rego.parse_module(\"a\", input.x)",
        "time.format([0, input.x])",
        "net.cidr_merge([input.x])",
        "uri.parse(input.x)",
        "uri.is_valid(input.x)",
    ];
    for place in places {
        let input = object(&[("x", place)]);
        for call in calls {
            for rule in [
                format!("p := {call}"),
                format!("p if not {call}"),
                format!("default p := false\np if {call}"),
                format!("p := [x | x := {call}]"),
            ] {
                let ends = code(&rule, &input);
                assert_eq!(ends, Some(EvalCode::Internal), "{rule}, {input:?}");
            }
        }
    }
}

/// The check for such strings must find them in every value, however the value
/// was created.
#[test]
fn no_way_of_making_a_value_hides_such_a_string() {
    let bad = raw(b"a\xff");
    let data = object(&[
        ("base", object(&[("k", bad.clone())])),
        ("list", Value::array(vec![bad.clone(), 1.into()])),
    ]);
    let input = object(&[("x", bad.clone()), ("o", object(&[("k", 1.into())]))]);
    for made in [
        "input",
        "data.base",
        "data.list",
        "[input.x]",
        "{input.x}",
        "{input.x: 1}",
        "{\"k\": input.x}",
        "[x | some x in data.list]",
        "{x | some x in data.list}",
        "{x: 1 | some x in data.list}",
        "{1: x | x := input.x}",
        "object.union(input.o, data.base)",
        "object.union_n([input.o, data.base])",
        "object.filter(data.base, [\"k\"])",
        "object.get({1: data.base}, 1, 2)",
        "json.patch(input.o, [{\"op\": \"add\", \"path\": \"/n\", \"value\": input.x}])",
        "json.patch({\"a\": data.base, \"b\": 1}, [{\"op\": \"remove\", \"path\": \"/b\"}])",
        "json.remove(data.base, [\"n\"])",
        "json.filter(data.base, [\"k\"])",
        "array.concat([1], data.list)",
        "array.slice(data.list, 0, 1)",
        "array.reverse(data.list)",
        "data.list | set()",
        "{1} | {input.x}",
        "union({{1}, {input.x}})",
        "{input.x, 1} & {input.x}",
        "{input.x, 1} - {1}",
        "sort(data.list)",
        "split(input.x, \"b\")",
        "[v | walk(input, [_, v])]",
        "{v | walk(data.base, [_, v])}",
        "partial",
        "f(input.x)",
        "o",
        "kept",
        "[x | x := input with input.y as data.base]",
        "[x | x := input with input.o as input.x]",
        "[x | x := data.base with data.base.z as input.x]",
        "$\"{input.x}b\"",
        "sprintf(\"%s\", [input.x])",
        "regex.find_n(\".\", input.x, -1)",
        "regex.find_all_string_submatch_n(\"(.)\", input.x, -1)",
        "urlquery.decode_object(\"a=%ff\")",
        "hex.decode(\"ff\")",
        "graph.reachable({input.x: []}, [input.x])",
        "numbers.range(1, 2) == input",
    ] {
        let rule = format!(
            "partial contains x if some x in data.list
o[x] := 1 if some x in data.list
f(x) := [x]
kept := y if y := [input.x]
made := {made}
p if not uri.is_valid(object.get({{\"made\": made}}, \"made\", 1))
seen := count(json.marshal(made))"
        );
        let policy = format!("package t\n{rule}");
        let engine = Engine::load(&[("t.rego", &policy)]).unwrap_or_else(|e| panic!("{e}: {made}"));
        let ask = |name: &str| {
            let query = engine
                .query(&format!("data.t.{name} = x"))
                .expect("the query loads");
            engine.eval(&query, &data, Some(&input), &Options::default())
        };
        let code = ask("p").err().map(|error| error.code);
        let undefined = ["data.list | set()", "numbers.range(1, 2) == input"];
        if undefined.contains(&made) {
            assert_ne!(code, Some(EvalCode::Internal), "{made}");
        } else {
            assert_eq!(code, Some(EvalCode::Internal), "{made}");
        }
        assert!(ask("seen").is_ok(), "{made}");
    }
}

#[test]
fn such_a_string_is_a_string() {
    let input = object(&[("x", raw(b"a\xff")), ("empty", Value::from(""))]);
    for holds in [
        "is_string(input.x)",
        "type_name(input.x) == \"string\"",
        "input.x != input.empty",
        "input.x != \"a\u{fffd}\"",
        "input.x > \"a\"",
        "input.x == base64.decode(\"Yf8=\")",
        "not input.x == \"a\"",
        "not startswith(input.x, \"b\")",
        "startswith(input.x, \"a\")",
        "input.x in {input.x, \"a\"}",
        "not input.x in {\"a\", \"a\u{fffd}\"}",
        "{input.x: 1}[input.x] == 1",
        "json.marshal(input.x) == \"\\\"a\u{fffd}\\\"\"",
        "hex.encode(input.x) == \"61ff\"",
        "count({input.x, \"a\u{fffd}\"}) == 2",
    ] {
        let policy = format!("package t\np if {holds}");
        for engine in [Engine::load, Engine::load_unindexed] {
            let engine = engine(&[("t.rego", &policy)]).expect("the policy loads");
            let got = evaluated(&engine, "p", &empty(), Some(&input), &Options::default());
            assert_eq!(got, "true", "{holds}");
        }
    }
}

#[test]
fn the_index_passes_over_no_rule_such_a_string_meets() {
    let rules: String = (0..40)
        .map(|n| format!("deny contains {n} if startswith(input.x, \"{n}-\")\n"))
        .chain((0..40).map(|n| format!("deny contains \"e{n}\" if endswith(input.x, \"-{n}\")\n")))
        .chain((0..40).map(|n| format!("deny contains \"c{n}\" if contains(input.x, \"-{n}-\")\n")))
        .chain((0..40).map(|n| format!("deny contains \"n{n}\" if input.x != \"{n}\"\n")))
        .collect();
    let policy = format!("package t\n{rules}");
    let modules = [("t.rego", &*policy)];
    let indexed = Engine::load(&modules).expect("the policy loads");
    let plain = Engine::load_unindexed(&modules).expect("the policy loads");
    for bytes in [&b"7-\xff-8-\xff-9"[..], b"\xff", b"7\xff", b"7-\xc3"] {
        let input = object(&[("x", raw(bytes))]);
        let ask = |engine| evaluated(engine, "deny", &empty(), Some(&input), &Options::default());
        assert_eq!(ask(&indexed), ask(&plain), "{input:?}");
        assert!(ask(&indexed).contains("n39"));
    }
}

#[test]
fn what_leaves_the_engine_is_text() {
    let value = Value::object(vec![
        (raw(b"k\xfe"), raw(b"\xe2\x82")),
        (raw(b"k\xff"), 1.into()),
    ]);
    // Go writes both entries, although their keys are now equal.
    let text = "{\"k\u{fffd}\":\"\u{fffd}\u{fffd}\",\"k\u{fffd}\":1}";
    assert_eq!(json::to_json(&value), text);
    // Rego's notation shows the bytes.
    assert_eq!(p("p := base64.decode(\"/w==\")"), r#""\xff""#);
}

/// Tests properties of pairs of generated strings. The fuzz target `builtins`
/// checks most of them too.
#[test]
fn any_two_strings_keep_their_bytes() {
    let policy = r#"package t
p if {
	hex.decode(hex.encode(input.a)) == input.a
	base64.decode(base64.encode(input.b)) == input.b
	both := concat("", [input.a, input.b])
	startswith(both, input.a)
	endswith(both, input.b)
	contains(both, input.b)
	trim_prefix(both, input.a) == input.b
	trim_suffix(both, input.b) == input.a
	concat(input.a, split(input.b, input.a)) == input.b
	{input.a: 1}[input.a] == 1
	input.a in {input.a, input.b}
	sort([input.b, input.a]) == [min([input.a, input.b]), max([input.a, input.b])]
	count({input.a, input.b}) == {true: 1, false: 2}[input.a == input.b]
	regex.replace(input.a, "x{9}", "") == input.a
	concat("", regex.split("", input.a)) == input.a
	concat("", split(input.a, "")) == input.a
}"#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    const PARTS: [&[u8]; 9] = [
        b"a",
        b"\xff",
        b"\xc3",
        b"\xa9",
        b"\xe2\x82",
        b"\xef\xbf\xbd",
        b"",
        b"\xed\xa0",
        b"\x80",
    ];
    let mut state = 7_u32;
    let mut string = || {
        let mut out = Vec::new();
        for _ in 0..4 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.extend_from_slice(PARTS[(state >> 16) as usize % PARTS.len()]);
        }
        Value::from_bytes(out)
    };
    for _ in 0..500 {
        let input = object(&[("a", string()), ("b", string())]);
        let got = evaluated(&engine, "p", &empty(), Some(&input), &Options::default());
        assert_eq!(got, "true", "{input:?}");
    }
}

/// The loops before the call make it run at different depths of the stack, to
/// test that the space that is left doesn't matter.
#[test]
fn a_value_that_nests_deep_has_room_with_such_a_string_in_it() {
    let nest = |level: fn(Value) -> Value| (0..990).fold(raw(b"\xff"), |below, _| level(below));
    let objects = |bytes: &'static [u8]| {
        (0..990).fold(raw(bytes), |below, _| {
            Value::object(vec![(raw(b"k\xff"), below)])
        })
    };
    let input = object(&[
        ("a", nest(|below| Value::array(vec![below]))),
        ("s", nest(|below| Value::set(vec![below]))),
        ("o", objects(b"\xff")),
        ("p", objects(b"\xfe")),
    ]);
    let evaluate = move || {
        for loops in (0..1000).step_by(90) {
            let before: String = (0..loops).map(|n| format!("some x{n} in [1]; ")).collect();
            for call in [
                "yaml.marshal(input.o)",
                "yaml.marshal(input.s)",
                "json.marshal(input.o)",
                "sprintf(\"%v\", [input.o])",
                "object.union_n([input.o, input.p])",
                "{input.a, [input.a]}",
                "{input.s, input.o, input.p}",
                "sort([input.p, input.o, input.p])",
                "json.patch(input.o, [{\"op\": \"add\", \"path\": hex.decode(\"6bff2f6bfe\"), \"value\": 1}])",
                "[x | walk(input.o, x)]",
            ] {
                let rule = format!("p := [1 | {before}count({call}) > 0]");
                assert_eq!(code(&rule, &input), None, "{call}, {loops}");
            }
            let rule = format!("p := [1 | {before}uri.is_valid(input.o)]");
            assert_eq!(code(&rule, &input), Some(EvalCode::Internal), "{loops}");
        }
        let text = json::to_json(&input);
        assert!(text.contains("\"k\u{fffd}\"") && input.to_string().contains("\\xfe"));
    };
    let small = std::thread::Builder::new().stack_size(2 << 20);
    let thread = small.spawn(evaluate).expect("a thread");
    thread.join().expect("it has room");
}
