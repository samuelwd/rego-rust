//! Tests of templates, patterns, and schemas that are made to be expensive.
//! Each evaluation must have a result or end at a limit, before it uses up the
//! memory, the stack, or the time.

use super::answers;
use rego_rust::{Limits, Options};

/// Returns the code of the error that ends the evaluation.
#[track_caller]
fn ends_with(policy: &str, input: &str) -> &'static str {
    let options = Options::default().with_limits(
        Limits::default()
            .with_steps(2_000_000)
            .with_size(16 * 1024 * 1024),
    );
    match answers(policy, input, &options) {
        Ok(answers) => panic!("it has the answer {answers:.200?}"),
        Err(error) => error.code.as_str(),
    }
}

const BUDGET: &str = "budget_exceeded";
const SIZE: &str = "size_exceeded";
const DEPTH: &str = "depth_exceeded";

#[test]
fn templates_that_never_end() {
    let render = "p := strings.render_template(input.t, {})";
    let ends = |template: &str| {
        let input = format!(r#"{{"t": {:?}}}"#, template);
        ends_with(render, &input)
    };
    assert_eq!(ends("{{range 9223372036854775807}}{{end}}"), BUDGET);
    assert_eq!(
        ends(r#"{{define "a"}}{{template "a"}}{{end}}{{template "a"}}"#),
        DEPTH
    );
    let doubled = "{{$x := `aaaaaaaaaaaaaaaa`}}{{range 99}}{{$x = print $x $x}}{{end}}";
    assert!([BUDGET, SIZE].contains(&ends(doubled)));
    assert_eq!(ends(&"{{if 1}}".repeat(2_000)), DEPTH);
    // The parsed tree of this many would take more than the limit on size.
    assert_eq!(ends(&"{{if 1}}".repeat(100_000)), SIZE);
    let (open, close) = ("(".repeat(2_000), ")".repeat(2_000));
    assert_eq!(ends(&format!("{{{{{open}1{close}}}}}")), DEPTH);
    let wide = ends("{{range 99}}{{printf `%1000000d` 1}}{{end}}");
    assert!([BUDGET, SIZE].contains(&wide));
}

/// The regex crate stores the positions of all groups for each state of a
/// pattern, which would take 40 GB here. Only the functions that return the
/// groups or use them in a replacement need these positions.
#[test]
fn patterns_with_many_groups() {
    // A shorter text is searched with another method, which doesn't use that
    // table.
    let before = "ab".repeat(50);
    let input = format!(r#"{{"p": "{}z", "t": "{before}z"}}"#, "(a)?".repeat(20_000));
    let answer = |call: &str| {
        let options = Options::default();
        let answers = answers(&format!("p := {call}"), &input, &options);
        answers.map_err(|error| error.code.as_str())
    };
    for (call, value) in [
        ("regex.match(input.p, input.t)", "true".to_owned()),
        ("regex.find_n(input.p, input.t, -1)", r#"["z"]"#.to_owned()),
        (
            "regex.split(input.p, input.t)",
            format!(r#"["{before}", ""]"#),
        ),
        (
            r#"regex.replace(input.t, input.p, "b")"#,
            format!(r#""{before}b""#),
        ),
        (
            r#"regex.template_match(concat("", ["{", input.p, "}"]), input.t, "{", "}")"#,
            "false".to_owned(),
        ),
    ] {
        assert_eq!(answer(call), Ok(vec![value]), "{call}");
    }
    for call in [
        "regex.find_all_string_submatch_n(input.p, input.t, -1)",
        r#"regex.replace(input.t, input.p, "$1")"#,
    ] {
        assert_eq!(answer(call), Err(SIZE), "{call}");
        // The error ends the evaluation, so `not` can't turn it into a result.
        let not = format!("true if not {call}");
        assert_eq!(answer(&not), Err(SIZE), "{not}");
    }
}

#[cfg(feature = "json-schema")]
#[test]
fn schemas_that_lead_back_to_themselves() {
    let policy = "p := json.match_schema(input.d, input.s)";
    assert_eq!(
        ends_with(policy, r##"{"d": {}, "s": {"$ref": "#"}}"##),
        DEPTH
    );
    assert_eq!(
        ends_with(
            policy,
            r##"{"d": {}, "s": {"anyOf": [{"$ref": "#"}, {"$ref": "#"}]}}"##
        ),
        DEPTH
    );
    // Each definition refers to the next one twice.
    let mut definitions = String::from(r#""d40": {"type": "string"}"#);
    for at in 0..40 {
        let next = at + 1;
        definitions.push_str(&format!(
            r##", "d{at}": {{"oneOf": [{{"$ref": "#/definitions/d{next}"}}, {{"$ref": "#/definitions/d{next}"}}]}}"##
        ));
    }
    let schema = format!(r##"{{"definitions": {{{definitions}}}, "$ref": "#/definitions/d0"}}"##);
    let code = ends_with(policy, &format!(r#"{{"d": {{}}, "s": {schema}}}"#));
    assert!([BUDGET, SIZE].contains(&code), "{code}");
}

/// Tests deep nesting in keywords that a schema doesn't know, and in a value to
/// compare with.
#[cfg(feature = "json-schema")]
#[test]
fn a_schema_that_nests_deep_has_room() {
    let nest = |open: &str, close: &str| format!("{}1{}", open.repeat(990), close.repeat(990));
    let (objects, arrays) = (nest("{\"k\": ", "}"), nest("[", "]"));
    let input = format!(r#"{{"o": {objects}, "a": {arrays}}}"#);
    let evaluate = move || {
        for loops in (0..1000).step_by(90) {
            let before: String = (0..loops).map(|n| format!("some x{n} in [1]; ")).collect();
            for call in [
                "json.verify_schema(input.o)",
                "json.verify_schema(object.union(input.o, {\"s\": {1}}))",
                "json.match_schema(input.o, {\"const\": input.o})",
                "json.match_schema(input.a, {\"enum\": [input.a]})",
            ] {
                let policy = format!("p := [1 | {before}{call}[0]]");
                let ends = answers(&policy, &input, &Options::default());
                assert!(ends.is_ok(), "{call}, {loops}: {ends:?}");
            }
        }
    };
    let small = std::thread::Builder::new().stack_size(2 << 20);
    let thread = small.spawn(evaluate).expect("a thread");
    thread.join().expect("it has room");
}

#[cfg(feature = "json-schema")]
#[test]
fn a_schema_reaches_nothing_outside_itself() {
    for reference in [
        "http://127.0.0.1/s",
        "https://a.example/s",
        "file:///etc/passwd",
    ] {
        let policy = format!(r#"p := json.verify_schema({{"$ref": "{reference}"}})"#);
        assert_eq!(
            super::p(&policy),
            format!(r#"[false, "jsonschema: remote reference loading disabled: {reference}"]"#)
        );
    }
}

#[test]
fn patterns_whose_overlap_takes_long_to_find() {
    let policy = "p := regex.globs_match(input.a, input.b)";
    let (one, other) = ("[ab]*c*".repeat(3000), "[bc]*a*".repeat(3000));
    let input = format!(r#"{{"a": "{one}d+", "b": "{other}e+"}}"#);
    let code = ends_with(policy, &input);
    assert!([BUDGET, SIZE].contains(&code), "{code}");
}

#[cfg(feature = "graphql")]
#[test]
fn graphql_that_grows_or_leads_back() {
    let policy = "p := graphql.is_valid(input.q, input.s)";
    let schema = "type Query { a(l: [Int]): Int s: Query }";
    let input = |query: &str, schema: &str| format!(r#"{{"q": {query:?}, "s": {schema:?}}}"#);
    let ends = |query: &str, schema: &str| ends_with(policy, &input(query, schema));

    // Each fragment uses the next one twice. If each fragment is only read
    // once, this is cheap.
    let mut doubled = "{ ...F0 } fragment F90 on Query { a }".to_owned();
    for i in 0..90 {
        let next = format!("s {{ ...F{0} }} s {{ ...F{0} }}", i + 1);
        doubled += &format!(" fragment F{i} on Query {{ {next} }}");
    }
    let given = input(&doubled, schema);
    let answer = answers(policy, &given, &Options::default()).unwrap();
    assert_eq!(answer, ["true"]);

    let deep = |open: &str| open.repeat(50_000);
    assert_eq!(ends(&deep("{ s "), schema), DEPTH);
    assert_eq!(ends(&format!("{{ a(l: {}", deep("[")), schema), DEPTH);
    assert_eq!(ends(&format!("{{ a(l: {}", deep("{ a: ")), schema), DEPTH);
    let types = format!("type Query {{ a: {}Int", deep("["));
    assert_eq!(ends("{ a }", &types), DEPTH);

    // The fragments are followed again for every operation.
    let many: String = (0..3000)
        .map(|i| format!("query Q{i} {{ ...F }} "))
        .collect();
    let many = many + "fragment F on Query { a }";
    assert_eq!(ends(&many, schema), BUDGET);
}
