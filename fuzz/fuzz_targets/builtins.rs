#![no_main]
//! Built-ins that read a language of their own, on strings from the fuzzer: an
//! answer or an error, within the limits. A zero byte parts the two strings, and
//! they need not be UTF-8.
//! Nothing in them changes what a pattern of the policy's own answers.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, EvalCode, Limits, Options, Query, Value};
use std::sync::LazyLock;

const POLICY: &str = "package fuzz
graph_query := graphql.parse_and_verify(input.a, input.b)
query := graphql.is_valid(input.a, graphql.parse_schema(input.b))
schema := json.match_schema(input.a, input.b)
globs := regex.globs_match(input.a, input.b)
template := strings.render_template(input.a, {\"a\": input.b, \"b\": [1, input.a]})
module := rego.parse_module(input.a, input.b)
matches := regex.match(input.a, input.b)
found := regex.find_all_string_submatch_n(input.a, input.b, -1)
replaced := regex.replace(input.b, input.a, input.b)
one_glob := glob.match(input.a, [], input.b)
colons := glob.match(input.a, [\":\"], input.b)
schema_format := json.match_schema(input.b, {\"format\": \"regex\"})
printed := sprintf(input.a, [input.b, 7, -1.5, 123456789012345678901234567890, [input.b], 3])
read := json.unmarshal(input.a)
written := json.marshal(read)
again := json.unmarshal(written)
yaml_read := yaml.unmarshal(input.a)
yaml_written := yaml.marshal(yaml_read)
filtered := json.filter(json.unmarshal(input.a), [input.b, [input.b]])
removed := json.remove(json.unmarshal(input.a), [input.b, [input.b]])
patched := json.patch(json.unmarshal(input.a), json.unmarshal(input.b))
address := uri.parse(input.a)
query_object := urlquery.decode_object(input.a)
held := net.cidr_contains(input.a, input.b)
merged := net.cidr_merge([input.a, input.b])
older := semver.compare(input.a, input.b)
lasts := time.parse_duration_ns(input.a)
moment := time.parse_ns(input.a, input.b)
shown := time.format([0, input.a, input.b])
amount := units.parse(input.a)
bytes_amount := units.parse_bytes(input.a)
trimmed := trim(input.a, input.b)
raised := upper(input.a)
pieces := split(input.a, input.b)
swapped := replace(input.a, input.b, \"-\")
swapped_all := strings.replace_n({input.b: \"-\", \"\": input.b}, input.a)
turned := strings.reverse(input.a)
part := substring(input.a, 1, 3)
places := indexof_n(input.a, input.b)
id := uuid.parse(input.a)";

/// One answer each, whatever the engine has kept of the fuzzer's patterns.
const FIXED: &str = "package fixed
p if {
	glob.match(\"a*\", [], \"ab\")
	not glob.match(\"a*\", [], \"b\")
	not glob.match(\"*.a\", [\".\"], \"b.b.a\")
	regex.match(\"^a*$\", \"aa\")
	not regex.match(\"^a*$\", \"b\")
}

# Of any two strings.
q if {
	hex.decode(hex.encode(input.a)) == input.a
	base64.decode(base64.encode(input.b)) == input.b
	both := concat(\"\", [input.a, input.b])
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
}";

static ENGINE: LazyLock<(Engine, Vec<Query>, [Query; 2])> = LazyLock::new(|| {
    let engine =
        Engine::load(&[("fuzz.rego", POLICY), ("fixed.rego", FIXED)]).expect("the policy loads");
    // A rule each, since the first error ends an evaluation.
    let names = POLICY.lines().filter_map(|line| line.split_once(" := "));
    let queries = names.map(|(name, _)| engine.query(&format!("data.fuzz.{name} = x")));
    let queries = queries.collect::<Result<_, _>>().expect("each query loads");
    let fixed = ["data.fixed.p", "data.fixed.q"];
    let fixed = fixed.map(|text| engine.query(text).expect("the query loads"));
    (engine, queries, fixed)
});

fuzz_target!(|both: &[u8]| {
    let parts = both.iter().position(|byte| *byte == 0);
    let strings = parts.map_or((both, both), |at| (&both[..at], &both[at + 1..]));
    let (engine, queries, fixed) = &*ENGINE;
    let text = |text: &str| Value::from(text);
    let string = |bytes: &[u8]| Value::from_bytes(bytes.to_vec());
    let input = Value::object(vec![
        (text("a"), string(strings.0)),
        (text("b"), string(strings.1)),
    ]);
    let options = Options::default()
        .with_limits(
            Limits::default()
                .with_steps(1_000_000)
                .with_size(16 * 1024 * 1024)
                .with_depth(100),
        )
        .with_strict(false)
        .with_now_ns(0);
    let data = Value::object(Vec::new());
    for query in queries {
        let _ = engine.eval(query, &data, Some(&input), &options);
    }
    for query in fixed {
        let answers = engine.eval(query, &data, Some(&input), &options);
        // A long input can reach a limit in the second.
        let found = match answers {
            Err(error) if both.len() > 1000 && error.code != EvalCode::Internal => continue,
            answers => answers.map_or(0, |answers| answers.len()),
        };
        assert_eq!(found, 1, "a string or a pattern was taken for another");
    }
});
