//! Compares calls with the results of OPA 1.22.2 in `recorded/`, one call per
//! line. A line without an `answer` has no result in OPA either. In
//! `limits.jsonl`, `ends` is the code of the error with which this engine ends
//! the evaluation instead.

use super::{empty, is_missing};
use rego_rust::{Engine, Options, Value, json};
use std::fmt::Write as _;

#[cfg(any(
    all(feature = "crypto", feature = "graphql", feature = "json-schema"),
    all(
        any(feature = "fips", feature = "fips-aws-lc"),
        feature = "json-schema"
    )
))]
/// Returns a value as JSON text, after a round trip through JSON. A set becomes
/// an array, and each number keeps its text.
fn as_json(value: &Value) -> String {
    json::to_json(&json::parse(&json::to_json(value)).expect("it is JSON"))
}

/// Tests numbers, strings, and other values at each limit of this engine and
/// just beyond it, in every function that can reach the limit. OPA has a result
/// for each. If this engine has none, the evaluation must end with an error
/// that names the limit. If the call were undefined or `false` instead, a
/// policy that denies something could allow it. A line with `ends` has the code
/// of this error, so that an error can't silently replace a result.
#[cfg(any(
    all(feature = "crypto", feature = "graphql", feature = "json-schema"),
    all(
        any(feature = "fips", feature = "fips-aws-lc"),
        feature = "json-schema"
    )
))]
#[test]
fn a_limit_is_an_answer_or_an_error_and_never_silence() {
    /// The number of calls that use a key that FIPS mode refuses.
    const REFUSED: usize = if cfg!(any(feature = "fips", feature = "fips-aws-lc")) {
        87
    } else {
        0
    };
    let (mut refused, mut wrong) = (0, Vec::new());
    for text in include_str!("recorded/limits.jsonl").lines() {
        if is_missing(text) {
            continue;
        }
        let line = json::parse(text).expect("a line is JSON");
        let call = line.get_str("call").and_then(Value::as_str);
        let policy = format!("package t\np := {}", call.expect("a call"));
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let ends = line.get_str("ends").and_then(Value::as_str);
        match engine.eval(&query, &empty(), None, &Options::default()) {
            Err(error) if error.message.contains("FIPS mode refuses") => refused += 1,
            Err(error) => {
                assert!(!error.message.is_empty(), "{line}");
                if ends != Some(error.code.as_str()) {
                    wrong.push(format!("{line}\n  ours {error}"));
                }
            }
            Ok(results) => {
                let ours = results.first().map(|row| as_json(&row["x"]));
                let theirs = line.get_str("answer").expect("OPA has an answer");
                if ends.is_some() || ours != Some(json::to_json(theirs)) {
                    wrong.push(format!("{line}\n  ours {ours:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(refused, REFUSED, "calls that FIPS mode refuses");
}

/// Runs the calls of a recording and compares the answers. Leaves out functions
/// that this build doesn't have, and MACs that FIPS mode refuses.
#[track_caller]
fn same_as_opa(recording: &str) {
    // FIPS mode refuses these MACs, because their key has only one byte.
    let is_short = |line: &str| {
        let keys = [r#"\"k\")"#, r#"decode(\"fe\"))"#];
        cfg!(any(feature = "fips", feature = "fips-aws-lc"))
            && line.contains("crypto.hmac.sha")
            && keys.iter().any(|key| line.contains(key))
    };
    let calls: Vec<Value> = recording
        .lines()
        .filter(|line| !is_missing(line) && !is_short(line))
        .map(|line| json::parse(line).expect("a line is JSON"))
        .collect();
    let mut policy = String::from("package t\n");
    for (at, call) in calls.iter().enumerate() {
        let text = call
            .get_str("call")
            .and_then(Value::as_str)
            .expect("a call");
        writeln!(policy, "c{at} := {text}").expect("a string takes text");
    }
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t = x").expect("the query loads");
    let results = engine
        .eval(&query, &empty(), None, &Options::default())
        .expect("the policy evaluates");
    let ours = &results[0]["x"];
    let mut wrong = Vec::new();
    for (at, call) in calls.iter().enumerate() {
        // The comparison uses JSON, where a set is an array.
        let ours = ours.get_str(&format!("c{at}")).map(json::to_json);
        let ours = ours.map(|text| json::parse(&text).expect("it is JSON"));
        // Two equal numbers can have different texts, so the texts are
        // compared.
        let text = |answer: Option<&Value>| answer.map(json::to_json);
        if text(ours.as_ref()) != text(call.get_str("answer")) {
            wrong.push(format!("{call}\n  ours {ours:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn templates_are_rendered_as_opa_renders_them() {
    same_as_opa(include_str!("recorded/template.jsonl"));
}

#[cfg(feature = "json-schema")]
#[test]
fn json_schemas_judge_as_opas_do() {
    same_as_opa(include_str!("recorded/schema.jsonl"));
}

#[cfg(feature = "json-schema")]
#[test]
fn addresses_are_read_as_opa_reads_them() {
    same_as_opa(include_str!("recorded/mail.jsonl"));
}

#[test]
fn regular_expressions_are_read_and_found_as_go_does() {
    same_as_opa(include_str!("recorded/regex.jsonl"));
}

#[test]
fn json_is_read_and_written_as_go_does() {
    same_as_opa(include_str!("recorded/json.jsonl"));
}

/// Tests network functions, including IPv4 addresses that are written as IPv6.
/// Such checks often decide who gets access.
#[test]
fn networks_are_read_as_go_reads_them() {
    same_as_opa(include_str!("recorded/net.jsonl"));
}

/// A policy must not get a host that Go refuses, and must get every host that
/// Go accepts.
#[test]
fn addresses_are_read_as_go_reads_them() {
    same_as_opa(include_str!("recorded/uri.jsonl"));
}

#[test]
fn yaml_is_read_and_written_as_opa_does() {
    same_as_opa(include_str!("recorded/yaml.jsonl"));
}

#[test]
fn graphs_uuids_and_strings_are_opas() {
    same_as_opa(include_str!("recorded/misc.jsonl"));
}

#[test]
fn times_and_durations_are_opas() {
    same_as_opa(include_str!("recorded/time.jsonl"));
}

#[test]
fn of_two_equal_numbers_opas_text_stays() {
    same_as_opa(include_str!("recorded/equal.jsonl"));
}

#[test]
fn json_filter_and_remove_follow_a_path_as_opa_does() {
    same_as_opa(include_str!("recorded/json_paths.jsonl"));
}

#[test]
fn sprintf_prints_as_go_does() {
    same_as_opa(include_str!("recorded/sprintf.jsonl"));
}

#[test]
fn patterns_overlap_where_opa_says_so() {
    same_as_opa(include_str!("recorded/globs.jsonl"));
}

#[cfg(feature = "graphql")]
#[test]
fn graphql_is_read_and_judged_as_opa_does() {
    same_as_opa(include_str!("recorded/graphql.jsonl"));
}

#[test]
fn modules_are_written_as_opa_writes_them() {
    same_as_opa(include_str!("recorded/module.jsonl"));
}

/// `recorded/metadata.json` is OPA's result for `data.calls` of
/// `recorded/metadata.rego`.
#[test]
fn annotations_are_read_as_opa_reads_them() {
    let policy = include_str!("recorded/metadata.rego");
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.calls = x").expect("the query loads");
    let results = engine
        .eval(&query, &empty(), None, &Options::default())
        .expect("the policy evaluates");
    let opas = json::parse(include_str!("recorded/metadata.json")).expect("it is JSON");
    assert_eq!(json::to_json(&results[0]["x"]), json::to_json(&opas));
}

#[test]
fn a_block_with_a_fault_in_it_is_refused() {
    for block in [
        "# METADATA\n# title: x\nimport data.a\n",
        "# METADATA\n# scope: package\nq := 1\n",
        "# METADATA\n# scope: nothing\nq := 1\n",
        "# METADATA\n# entrypoint: true\n# scope: rule\nq := 1\n",
        "# METADATA\n# title: [x\nq := 1\n",
        "# METADATA\n#\nq := 1\n",
        "# METADATA\n# authors: [{}]\nq := 1\n",
        "# METADATA\n# scope: document\nq := 1\n# METADATA\n# scope: document\nq := 1\n",
        "q := 1\n# METADATA\n# title: x\n",
    ] {
        let policy = format!("package a\n{block}");
        assert!(Engine::load(&[("a.rego", &policy)]).is_err(), "{block}");
    }
    let sound = "package a\n# METADATA\n# title: x\n# scope: rule\nq := 1\n";
    assert!(Engine::load(&[("a.rego", sound)]).is_ok());
}

/// Each expected result is written in Rego, which shows the bytes.
#[test]
fn strings_that_are_not_utf_8_are_read_as_opa_reads_them() {
    same_as_opa(include_str!("recorded/raw.jsonl"));
}
