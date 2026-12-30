//! Limits on what one request can use.

use std::time::Instant;

use crate::support::{ALLOWED, ALLOWS, EMPTY, JSON, PATIENCE, SLOW, Server, folder_with, with_n};

/// The time limit applies regardless of the budget.
#[test]
fn a_decision_has_a_time() {
    let server = Server::start(
        &folder_with(SLOW),
        &["--budget", "1000000000000", "--decision-timeout", "1"],
    );
    let start = Instant::now();
    let answer = server.decide(&with_n(1_000_000));
    assert_eq!(answer.status, 500, "{}", answer.body);
    assert!(!answer.body.contains("result\""), "{}", answer.body);
    assert!(start.elapsed() < PATIENCE, "{:?}", start.elapsed());
    assert_eq!(server.metric("rego_decisions_total{result=\"error\"}"), 1);
    assert_eq!(server.decide(&with_n(1)).body, ALLOWED);
}

#[test]
fn a_decision_has_a_budget_and_a_size() {
    let server = Server::start(
        &folder_with(SLOW),
        &[
            "--budget=100000",
            "--evaluation-bytes=1000000",
            "--query-api=on",
        ],
    );
    for query in [
        "numbers.range(1, 10000000)",
        "[x | some i in numbers.range(1, 1000); some j in numbers.range(1, 1000); x := i + j]",
    ] {
        let answer = server.post(
            "/v1/query",
            &[JSON],
            format!("{{\"query\":\"x := {query}\"}}").as_bytes(),
        );
        assert!(
            answer.status == 500 && !answer.body.contains("result\""),
            "{query}: {}",
            answer.body
        );
    }
    assert_eq!(server.decide(&with_n(3)).body, ALLOWED);
}

#[test]
fn a_response_has_a_size() {
    let server = Server::start(&folder_with(ALLOWS), &["--response-bytes", "1000"]);
    let ask = |length: usize, parameters: &str| {
        let body = format!("{{\"input\":{{\"given\":\"{}\"}}}}", "a".repeat(length));
        server.post(
            &format!("/v1/data/app/given{parameters}"),
            &[JSON],
            body.as_bytes(),
        )
    };
    assert_eq!(ask(900, "").status, 200);
    let answer = ask(1000, "");
    assert!(
        answer.status == 500 && answer.body.contains("over the limit of 1000 bytes"),
        "{}",
        answer.body
    );
    assert_eq!(server.metric("rego_decisions_total{result=\"error\"}"), 1);
}

/// Deeply nested JSON, YAML, or queries are refused, and don't crash the
/// process.
#[test]
fn deep_documents_are_refused() {
    let mut server = Server::start(&folder_with(ALLOWS), &["--data-writes", "--query-api=on"]);
    let json = format!(
        "{{\"input\":{}{}}}",
        "[".repeat(200_000),
        "]".repeat(200_000)
    );
    let yaml = format!("input: {}{}", "[".repeat(200_000), "]".repeat(200_000));
    let query = format!(
        "{{\"query\":\"{}1{}\"}}",
        "(".repeat(200_000),
        ")".repeat(200_000)
    );
    assert_eq!(server.decide(&json).status, 400);
    assert_eq!(
        server
            .post(
                "/v1/data",
                &[("Content-Type", "application/yaml")],
                yaml.as_bytes()
            )
            .status,
        400
    );
    assert_eq!(
        server.post("/v1/query", &[JSON], query.as_bytes()).status,
        400
    );
    assert_eq!(
        server
            .send("PUT", "/v1/data/deep", &[JSON], json.as_bytes())
            .status,
        400
    );
    assert!(server.runs());
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
}

/// No other limit covers the memory that compiling a query takes.
#[test]
fn a_query_has_a_length() {
    let server = Server::start(&folder_with(ALLOWS), &["--query-api=on"]);
    let ask = |query: &str| {
        let body = format!("{{\"query\":\"{query}\"}}");
        server.post("/v1/query", &[JSON], body.as_bytes())
    };
    let long = |length: usize| format!("x = 1{}", "\\n1".repeat(length));
    let answer = ask(&long(1 << 20));
    assert_eq!(answer.status, 400);
    assert!(
        answer.body.contains("longer than 65536 bytes"),
        "{}",
        answer.body
    );
    assert!(server.peak_memory() < 100, "{} MiB", server.peak_memory());
    // The query has 5 bytes, and 2 more for each line.
    assert_eq!(ask(&long(32_765)).status, 200);
    assert_eq!(ask(&long(32_766)).status, 400);
    assert!(server.peak_memory() < 200, "{} MiB", server.peak_memory());
}

/// With aliases, ten lines of YAML can expand to a billion values.
#[test]
fn yaml_that_grows_is_refused() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    let mut text = String::from("input:\n  l0: &l0 [a, a, a, a, a, a, a, a, a, a]\n");
    for level in 1..12 {
        let before = vec![format!("*l{}", level - 1); 10].join(", ");
        text += &format!("  l{level}: &l{level} [{before}]\n");
    }
    let start = Instant::now();
    let answer = server.post(
        "/v1/data/app/allow",
        &[("Content-Type", "application/yaml")],
        text.as_bytes(),
    );
    assert_eq!(answer.status, 400, "{}", answer.body);
    assert!(
        start.elapsed() < PATIENCE && server.peak_memory() < 600,
        "{} MiB",
        server.peak_memory()
    );
}
