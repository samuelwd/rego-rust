//! Tests of values that are nested almost as deep as allowed, in everything
//! that goes through a value level by level: the built-in functions listed
//! here, the evaluator, and a program's own use of a value. The stack must
//! never overflow,
//! regardless of how much of it is already in use. Each test therefore runs on
//! threads with stacks of different sizes. Some functions use more stack at
//! once in an optimized build, so `scripts/check.sh` runs these tests in both
//! builds.

#[cfg(feature = "json-schema")]
use super::is_missing;
use rego_rust::{Engine, Limits, Options, Value};
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::thread;

/// The levels of a value. This leaves room for the levels that a call adds.
const LEVELS: usize = 990;

/// The sizes of the threads' stacks, in units of 64 KiB.
const STACKS: std::ops::Range<usize> = 9..24;

/// Built-in functions with the number of their arguments.
#[cfg(any(
    all(feature = "crypto", feature = "graphql", feature = "json-schema"),
    all(
        any(feature = "fips", feature = "fips-aws-lc"),
        feature = "json-schema"
    )
))]
const CALLS: &[(&str, usize)] = &[
    ("abs", 1),
    ("and", 2),
    ("array.concat", 2),
    ("array.flatten", 1),
    ("array.reverse", 1),
    ("array.slice", 3),
    ("base64.decode", 1),
    ("base64.encode", 1),
    ("base64.is_valid", 1),
    ("base64url.decode", 1),
    ("base64url.encode", 1),
    ("base64url.encode_no_pad", 1),
    ("bits.and", 2),
    ("bits.lsh", 2),
    ("bits.negate", 1),
    ("bits.or", 2),
    ("bits.rsh", 2),
    ("bits.xor", 2),
    ("ceil", 1),
    ("concat", 2),
    ("contains", 2),
    ("count", 1),
    ("crypto.hmac.equal", 2),
    ("crypto.hmac.md5", 2),
    ("crypto.hmac.sha1", 2),
    ("crypto.hmac.sha256", 2),
    ("crypto.hmac.sha512", 2),
    ("crypto.md5", 1),
    ("crypto.parse_private_keys", 1),
    ("crypto.sha1", 1),
    ("crypto.sha256", 1),
    ("crypto.x509.parse_and_verify_certificates", 1),
    ("crypto.x509.parse_and_verify_certificates_with_options", 2),
    ("crypto.x509.parse_certificate_request", 1),
    ("crypto.x509.parse_certificates", 1),
    ("crypto.x509.parse_keypair", 2),
    ("crypto.x509.parse_rsa_private_key", 1),
    ("div", 2),
    ("endswith", 2),
    ("equal", 2),
    ("floor", 1),
    ("format_int", 2),
    ("glob.match", 3),
    ("glob.quote_meta", 1),
    ("graph.reachable", 2),
    ("graph.reachable_paths", 2),
    ("graphql.is_valid", 2),
    ("graphql.parse", 2),
    ("graphql.parse_and_verify", 2),
    ("graphql.parse_query", 1),
    ("graphql.parse_schema", 1),
    ("graphql.schema_is_valid", 1),
    ("gt", 2),
    ("gte", 2),
    ("hex.decode", 1),
    ("hex.encode", 1),
    ("indexof", 2),
    ("indexof_n", 2),
    ("intersection", 1),
    ("io.jwt.decode", 1),
    ("io.jwt.decode_verify", 2),
    ("io.jwt.encode_sign", 3),
    ("io.jwt.encode_sign_raw", 3),
    ("io.jwt.verify_eddsa", 2),
    ("io.jwt.verify_es256", 2),
    ("io.jwt.verify_es384", 2),
    ("io.jwt.verify_es512", 2),
    ("io.jwt.verify_hs256", 2),
    ("io.jwt.verify_hs384", 2),
    ("io.jwt.verify_hs512", 2),
    ("io.jwt.verify_ps256", 2),
    ("io.jwt.verify_ps384", 2),
    ("io.jwt.verify_ps512", 2),
    ("io.jwt.verify_rs256", 2),
    ("io.jwt.verify_rs384", 2),
    ("io.jwt.verify_rs512", 2),
    ("is_array", 1),
    ("is_boolean", 1),
    ("is_null", 1),
    ("is_number", 1),
    ("is_object", 1),
    ("is_set", 1),
    ("is_string", 1),
    ("json.filter", 2),
    ("json.is_valid", 1),
    ("json.marshal", 1),
    ("json.marshal_with_options", 2),
    ("json.match_schema", 2),
    ("json.patch", 2),
    ("json.remove", 2),
    ("json.unmarshal", 1),
    ("json.verify_schema", 1),
    ("lower", 1),
    ("lt", 2),
    ("lte", 2),
    ("max", 1),
    ("min", 1),
    ("minus", 2),
    ("mul", 2),
    ("neq", 2),
    ("net.cidr_contains", 2),
    ("net.cidr_contains_matches", 2),
    ("net.cidr_expand", 1),
    ("net.cidr_intersects", 2),
    ("net.cidr_is_valid", 1),
    ("net.cidr_merge", 1),
    ("numbers.range", 2),
    ("numbers.range_step", 3),
    ("object.filter", 2),
    ("object.get", 3),
    ("object.keys", 1),
    ("object.remove", 2),
    ("object.subset", 2),
    ("object.union", 2),
    ("object.union_n", 1),
    ("or", 2),
    ("plus", 2),
    ("product", 1),
    ("providers.aws.sign_req", 3),
    ("rand.intn", 2),
    ("regex.find_all_string_submatch_n", 3),
    ("regex.find_n", 3),
    ("regex.globs_match", 2),
    ("regex.is_valid", 1),
    ("regex.match", 2),
    ("regex.replace", 3),
    ("regex.split", 2),
    ("regex.template_match", 4),
    ("rem", 2),
    ("replace", 3),
    ("round", 1),
    ("semver.compare", 2),
    ("semver.is_valid", 1),
    ("sort", 1),
    ("split", 2),
    ("sprintf", 2),
    ("startswith", 2),
    ("strings.any_prefix_match", 2),
    ("strings.any_suffix_match", 2),
    ("strings.count", 2),
    ("strings.render_template", 2),
    ("strings.replace_n", 2),
    ("strings.reverse", 1),
    ("strings.split_n", 3),
    ("substring", 3),
    ("sum", 1),
    ("time.add_date", 4),
    ("time.clock", 1),
    ("time.date", 1),
    ("time.diff", 2),
    ("time.format", 1),
    ("time.now_ns", 0),
    ("time.parse_duration_ns", 1),
    ("time.parse_ns", 2),
    ("time.parse_rfc3339_ns", 1),
    ("time.weekday", 1),
    ("to_number", 1),
    ("trim", 2),
    ("trim_left", 2),
    ("trim_prefix", 2),
    ("trim_right", 2),
    ("trim_space", 1),
    ("trim_suffix", 2),
    ("type_name", 1),
    ("union", 1),
    ("units.parse", 1),
    ("units.parse_bytes", 1),
    ("upper", 1),
    ("uri.is_valid", 1),
    ("uri.parse", 1),
    ("urlquery.decode", 1),
    ("urlquery.decode_object", 1),
    ("urlquery.encode", 1),
    ("urlquery.encode_object", 1),
    ("uuid.parse", 1),
    ("uuid.rfc4122", 1),
    ("walk", 1),
    ("yaml.is_valid", 1),
    ("yaml.marshal", 1),
    ("yaml.unmarshal", 1),
];

/// Adds one level around a value.
type Around = fn(Value) -> Value;

const SHAPES: [Around; 4] = [
    |v| Value::array(vec![v]),
    |v| Value::set(vec![v]),
    |v| Value::object(vec![("a".into(), v)]),
    |v| Value::object(vec![(v, 1.into())]),
];

fn deep(around: Around, last: i64) -> Value {
    (0..LEVELS).fold(last.into(), |value, _| around(value))
}

/// Runs `body` on threads with small stacks of different sizes.
fn everywhere(body: impl Fn() + Copy + Send + 'static) {
    let started = STACKS.map(|size| {
        let thread = thread::Builder::new().stack_size(size * 64 * 1024);
        (size, thread.spawn(body).expect("a thread"))
    });
    for (size, thread) in started.collect::<Vec<_>>() {
        let ran = thread.join();
        assert!(ran.is_ok(), "with a stack of {} KiB", size * 64);
    }
}

/// Writing nested object keys takes the most stack. These threads have only a
/// little more than the stack that the library reserves, and that must be
/// enough.
#[test]
fn keys_in_keys_are_written_wherever_the_stack_ends() {
    let started = (512..768).step_by(8).map(|size| {
        let thread = thread::Builder::new().stack_size(size * 1024);
        let write = || {
            let input = input();
            for name in ["json.marshal", "yaml.marshal"] {
                evaluate(&format!("package t\np := {name}(input.a3)"), &input);
            }
        };
        (size, thread.spawn(write).expect("a thread"))
    });
    for (size, thread) in started.collect::<Vec<_>>() {
        assert!(thread.join().is_ok(), "with a stack of {size} KiB");
    }
}

#[test]
fn a_program_may_do_anything_with_a_deep_value() {
    everywhere(|| {
        for around in &SHAPES {
            let (one, same, other) = (deep(*around, 1), deep(*around, 1), deep(*around, 2));
            assert_eq!(one, same);
            assert!(one < other && one != other);
            let hash = |value: &Value| {
                let mut state = DefaultHasher::new();
                value.hash(&mut state);
                state.finish()
            };
            assert_eq!(hash(&one), hash(&same));
            let known: HashSet<Value> = [one.clone(), same, other].into();
            assert_eq!(known.len(), 2);
            assert!(one.to_string().len() > LEVELS);
            assert!(format!("{one:?}").len() > LEVELS);
        }
    });
}

fn input() -> Value {
    let fields = SHAPES.iter().enumerate().flat_map(|(at, around)| {
        [("a", 1), ("b", 1), ("c", 2)]
            .map(|(name, last)| (format!("{name}{at}").into(), deep(*around, last)))
    });
    // `l` has a deep value as an item, and `m` has one as a key.
    let holders = SHAPES.iter().enumerate().flat_map(|(at, around)| {
        let map = Value::object(vec![(deep(*around, 1), 1.into())]);
        [
            (
                format!("l{at}").into(),
                Value::array(vec![deep(*around, 1)]),
            ),
            (format!("m{at}").into(), map),
        ]
    });
    // If this text were written in the policy, the type check would refuse it
    // for functions that don't take a string.
    let text = ("text".into(), Value::from("a"));
    Value::object(fields.chain(holders).chain([text]).collect())
}

/// Evaluates the policy. The result or the error doesn't matter.
fn evaluate(policy: &str, input: &Value) {
    let engine = Engine::load(&[("t.rego", policy)]).expect("it loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let limits = Limits::default().with_steps(3_000_000).with_size(2 << 20);
    for strict in [false, true] {
        let options = Options::default().with_limits(limits).with_strict(strict);
        drop(engine.eval(&query, input, Some(input), &options));
    }
}

#[cfg(any(
    all(feature = "crypto", feature = "graphql", feature = "json-schema"),
    all(
        any(feature = "fips", feature = "fips-aws-lc"),
        feature = "json-schema"
    )
))]
#[test]
fn every_built_in_takes_deep_values() {
    everywhere(|| {
        let input = input();
        for shape in 0..4 {
            let (one, same, other) = (
                format!("input.a{shape}"),
                format!("input.b{shape}"),
                format!("input.c{shape}"),
            );
            let mut policy = String::from("package t\n");
            for (name, arity) in CALLS.iter().filter(|(name, _)| !is_missing(name)) {
                let mut lists = vec![vec![&*one; *arity]];
                for at in 0..*arity {
                    let mut list = vec!["input.text"; *arity];
                    list[at] = &one;
                    lists.push(list);
                }
                if *arity > 1 {
                    let mut list = vec![&*same; *arity];
                    list[0] = &one;
                    lists.push(list.clone());
                    list[0] = &other;
                    lists.push(list);
                }
                for list in lists {
                    let args = list.join(", ");
                    policy.push_str(&format!("p contains 1 if {name}({args})\n"));
                    policy.push_str(&format!(
                        "p contains 1 if {name}({})\n",
                        args.replace("input", "data")
                    ));
                }
            }
            for rule in policy.lines().skip(1) {
                evaluate(&format!("package t\n{rule}"), &input);
            }
        }
    });
}

#[test]
fn the_evaluator_takes_deep_values() {
    everywhere(|| {
        let input = input();
        for shape in 0..4 {
            for rule in [
                "p if input.a == input.b",
                "p if input.a < input.c",
                "p := {input.a, input.b, input.c}",
                "p := {input.a: 1, input.b: 1}",
                "p[input.a] := input.b",
                "p contains input.c",
                "p := [input.a, {input.b}]",
                "p := $\"{input.a}\"",
                "p := [v | walk(input.a, [_, v])]",
                "p := [k | some k, v in {input.a: input.b}; v == input.c]",
                "p if input.a in [input.b, input.c]",
                "p if data.b == input.a",
                "p := v if { v := data.a with data.a.x as input.b }",
                "p := v if { v := data.a with data.a.a.a.x as input.b }",
                "p := v if { v := input with input.a.a.a.x as 1 }",
                "p if { some x in data.l; x == input.b }",
                "p if { x := data.m[input.b]; x }",
                "p := object.get({input.a: 1}, input.b, 2)",
                "p if every x in [input.a, input.c] { x == input.b }",
                "f(x) := x\nf(x) := input.b if x\np := f(input.a)",
                "p := input.a\np := input.b",
                "q[input.a] := 1\nq[input.b] := 1\np := q[input.b]",
                "q[input.a] := 1\nq[input.b] := 2\np := q[input.b]",
                "p := 1 if input.a == \"x\"\np := 2 if input.a == \"y\"\np := 3 if input.b == \"y\"",
            ] {
                let mut rule = rule.to_owned();
                for name in ["a", "b", "c", "l", "m"] {
                    for root in ["input", "data"] {
                        rule = rule
                            .replace(&format!("{root}.{name}"), &format!("{root}.{name}{shape}"));
                    }
                }
                evaluate(&format!("package t\n{rule}"), &input);
            }
        }
    });
}
