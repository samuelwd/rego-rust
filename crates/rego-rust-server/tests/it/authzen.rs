//! Tests of the AuthZEN routes. The conformance suite of `authzen-rust` tests what the
//! specification requires, and the other tests cover what the server adds.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use authzen_rust_conformance::report::Verdict;
use authzen_rust_conformance::server::{self as suite, Area, Settings};
use rego_rust::{Value, json};

use crate::support::{
    Answer, JSON, OPA_LOG, PATIENT, PRINTS, Server, folder, folder_with, message, strict_log, until,
};

/// A policy that answers from the suite's reference table, by the rules in the suite's
/// README.
const TABLE: &str = r#"package pdp

lent(one, all, keys) := object.union(one, {"properties": properties}) if {
	given := object.get(one, "properties", {})
	own := object.union_n([entry.properties | some entry in all; every key in keys { entry[key] == one[key] }])
	properties := object.union(object.remove(own, object.keys(given)), given)
}

request := object.union(input, {
	"subject": lent(input.subject, data.subjects, ["type", "id"]),
	"resource": lent(input.resource, data.resources, ["type", "id"]),
	"action": lent(input.action, data.actions, ["name"]),
})

holds(rule) if {
	every path, value in rule.when { object.get(request, split(path, "."), "none") == value }
}

first := [rule | some rule in data.rules; holds(rule)][0]

context := {"context": value | value := first.context}

default decision := false

decision := object.union({"decision": first.answer == "permit"}, context) if {
	first.answer != "error"
}

decision := 1 if first.answer == "error"

decision := 2 if first.answer == "error"
"#;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

const RULE: [&str; 2] = ["--authzen-rule", "app/decision"];

fn with_table() -> PathBuf {
    let policies = folder_with(TABLE);
    let table = include_str!(
        "../../../../vendor/authzen-rust/crates/authzen-rust-conformance/data/reference.json"
    );
    std::fs::write(policies.join("data.json"), table).expect("a file");
    policies
}

/// Runs the suite, and fails unless the server meets the requirements and
/// recommendations of the specification.
fn conforms(server: &Server, authorization: Option<String>) {
    let mut settings = Settings::new(format!("http://{}", server.address));
    settings.identifier = Some("https://pdp.example.com".into());
    settings.authorization = authorization;
    settings.areas = BTreeSet::from([
        Area::BasicCore,
        Area::BasicProperties,
        Area::BatchCore,
        Area::BatchProperties,
        Area::Discovery,
    ]);
    let report = suite::run(&settings).expect("a run");
    assert!(report.passed(true), "{report}");
    // The server doesn't offer search or signed metadata. Some cases also need a server
    // that requires credentials.
    let is_expected = |id: &str| {
        let without = ["c-4-", "AR-S", "AR-P", "AR-M02"];
        without.iter().any(|start| id.starts_with(start))
            || (settings.authorization.is_none() && id.starts_with("AR-A"))
    };
    let skipped = report.having(Verdict::Skip).map(|row| row.id);
    let left_out: Vec<_> = skipped.filter(|id| !is_expected(id)).collect();
    assert_eq!(left_out, [""; 0]);
    let passed = report.having(Verdict::Pass).count();
    println!("{passed} cases of the AuthZEN suite passed");
    assert!(passed > 100, "{report}");
}

const ON_TABLE: [&str; 4] = [
    "--authzen-rule",
    "pdp/decision",
    "--authzen-identifier",
    "https://pdp.example.com",
];

#[test]
fn the_conformance_suite_passes() {
    conforms(&Server::start(&with_table(), &ON_TABLE), None);
}

/// The server also passes with tokens, a policy that authorizes requests, and an audit
/// log.
#[test]
fn the_conformance_suite_passes_with_tokens_and_a_log() {
    let policies = with_table();
    let access = "package system.authz\nallow if input.identity == \"pep\"\n";
    std::fs::write(policies.join("authz.rego"), access).expect("a file");
    let file = folder().join("tokens");
    std::fs::write(&file, format!("pep {TOKEN}")).expect("a file");
    let tokens = file.to_str().expect("a name");
    let access = ["--tokens", tokens, "--authorization", "basic"];
    let server = Server::start(&policies, &[&ON_TABLE[..], &access, &OPA_LOG].concat());
    conforms(&server, Some(format!("Bearer {TOKEN}")));
}

const ONE: &str = "/access/v1/evaluation";
const MANY: &str = "/access/v1/evaluations";

/// Permits `alice`, and denies `bob` with the reason in `context.why`. If a request has
/// `context.n`, two nested loops with that many iterations each make its evaluation
/// slow.
const POLICY: &str = r#"package app

decision if input.subject.id == "alice"

decision := {"decision": false, "context": {"reason": input.context.why}} if input.subject.id == "bob"

decision if {
	print("begins")
	every i in numbers.range(1, input.context.n) {
		every j in numbers.range(1, input.context.n) { i + j > 0 }
	}
}
"#;

fn request(who: &str, context: &str) -> String {
    format!(
        r#"{{"subject":{{"type":"user","id":"{who}"}},"action":{{"name":"read"}},"resource":{{"type":"record","id":"1"}},"context":{context}}}"#
    )
}

fn batch(requests: &[String]) -> String {
    format!(r#"{{"evaluations":[{}]}}"#, requests.join(","))
}

fn ask(server: &Server, path: &str, body: &str) -> Answer {
    server.post(path, &[JSON, ("X-Request-ID", "one, two")], body.as_bytes())
}

fn member(line: &str, name: &str) -> Value {
    let line = json::parse(line).expect("a line");
    line.get_str(name).cloned().unwrap_or_else(Value::null)
}

#[test]
fn each_evaluation_is_a_decision_in_the_log() {
    let server = Server::start(&folder_with(POLICY), &[&RULE[..], &OPA_LOG].concat());
    let one = ask(&server, ONE, &request("alice", "{}"));
    assert_eq!((one.status, &*one.body), (200, r#"{"decision":true}"#));
    let requests = [request("bob", r#"{"why":"late"}"#), request("eve", "{}")];
    let two = ask(&server, MANY, &batch(&requests));
    let bodies =
        r#"{"evaluations":[{"decision":false,"context":{"reason":"late"}},{"decision":false}]}"#;
    assert_eq!((two.status, &*two.body), (200, bodies));
    let of_batch = two.header("decision-id").expect("an ID");

    let lines = server.decisions(3);
    let id = one.header("decision-id").expect("an ID");
    for (line, id) in lines.iter().zip([id, of_batch, of_batch]) {
        assert_eq!(member(line, "decision_id"), Value::from(id));
    }
    // Each record also has its own ID, by which receivers distinguish records of one
    // batch.
    let own = |line: &str| member(&line.replace("\"audit_log\"", "\"log\""), "log");
    let own = |line: &str, name: &str| own(line).get_str(name).cloned();
    let ids: BTreeSet<_> = lines.iter().filter_map(|line| own(line, "id")).collect();
    assert!(
        ids.len() == 3 && ids.contains(&Value::from(id)),
        "{lines:?}"
    );
    let details = |line: &str| json::to_json(&own(line, "details").expect("details"));
    for (line, wanted) in lines.iter().zip([
        &["\"answer\":true"][..],
        &["\"answer\":false", "\"index\":0"],
        &["\"answer\":false", "\"index\":1"],
    ]) {
        let details = details(line);
        assert!(wanted.iter().all(|one| details.contains(one)), "{details}");
    }
    assert!(!details(&lines[0]).contains("index"));
    assert_eq!(
        own(&lines[2], "reasons"),
        Some(Value::array(vec!["undefined".into()]))
    );
    for (line, input) in lines
        .iter()
        .zip([&request("alice", "{}"), &requests[0], &requests[1]])
    {
        assert_eq!(member(line, "path"), Value::from("app/decision"));
        assert_eq!(
            Ok(member(line, "input")),
            json::parse(input).map_err(|_| ())
        );
    }
    assert_eq!(member(&lines[0], "result"), Value::from(true));
    // The log distinguishes an undefined result from false.
    assert!(member(&lines[2], "result").is_null() && !lines[2].contains("\"result\""));
}

/// The policy that authorizes requests applies to AuthZEN routes too, and sees the body.
#[test]
fn the_policy_for_access_decides_first() {
    let policies = folder_with(POLICY);
    let access = "package system.authz
default allow := false
allow if {
	input.path == [\"access\", \"v1\", \"evaluation\"]
	input.body.subject.id != \"mallory\"
}
";
    std::fs::write(policies.join("authz.rego"), access).expect("a file");
    let server = Server::start(
        &policies,
        &[&RULE[..], &["--authorization", "basic"]].concat(),
    );
    let alice = request("alice", "{}");
    assert_eq!(ask(&server, ONE, &alice).status, 200);
    let refused = r#"{"code":"unauthorized","error":"request rejected by administrative policy"}"#;
    for (path, body) in [
        (ONE, &request("mallory", "{}")),
        (MANY, &batch(std::slice::from_ref(&alice))),
    ] {
        let answer = ask(&server, path, body);
        assert_eq!((answer.status, &*answer.body), (401, refused));
        assert_eq!(answer.header("x-request-id"), Some("one, two"));
    }
    // The policy can't see a compressed body, so the request is refused.
    let packed = server.post(ONE, &[JSON, ("Content-Encoding", "gzip")], alice.as_bytes());
    assert_eq!(packed.status, 415);
    // With a repeated member, the policy would see the last value, so the crate refuses
    // such a body.
    let twice = alice.replacen('{', r#"{"subject":{"type":"user","id":"mallory"},"#, 1);
    assert_eq!(ask(&server, ONE, &twice).status, 400);
}

#[test]
fn a_body_over_the_limit_is_refused() {
    let small = ["--request-bytes", "1000", "--response-bytes", "1000"];
    for (settings, length) in [(&[][..], 300_000), (&small, 2000)] {
        let server = Server::start(&folder_with(POLICY), &[&RULE[..], settings].concat());
        let long = request("alice", &format!(r#"{{"a":"{}"}}"#, "x".repeat(length)));
        let answer = ask(&server, ONE, &long);
        assert_eq!(answer.status, 413, "{}", answer.body);
        assert!(
            answer
                .body
                .contains(r#""code":"content_too_large","error":"#)
        );
        assert_eq!(answer.header("x-request-id"), Some("one, two"));
    }
}

/// The contexts of a batch share the limit on the response size. An evaluation whose
/// context doesn't fit is an error, not a permit.
#[test]
fn contexts_over_the_limit_are_errors() {
    let policy = "package app\ndecision := {\"decision\": true, \"context\": input.context}\n";
    let server = Server::start(
        &folder_with(policy),
        &[&RULE[..], &["--response-bytes", "1000"]].concat(),
    );
    let one = request("eve", &format!(r#"{{"a":"{}"}}"#, "x".repeat(400)));
    let answer = ask(&server, MANY, &batch(&[one.clone(), one.clone(), one]));
    assert_eq!(answer.body.matches(r#""decision":true"#).count(), 2);
    assert_eq!(answer.body.matches("the limit of 1000 bytes").count(), 1);
}

/// The server and the crate have the same limit for a body.
#[test]
fn the_longest_body_is_let_in() {
    let server = Server::start(&folder_with(POLICY), &RULE);
    let of = |length: usize| {
        let mut body = request("alice", "{}");
        body.push_str(&" ".repeat(length - body.len()));
        ask(&server, ONE, &body).status
    };
    assert_eq!((of(256 << 10), of((256 << 10) + 1)), (200, 413));
}

/// All evaluations of a batch share the time limit of one request.
#[test]
fn a_batch_has_the_time_of_one_request() {
    let more = [
        "--budget",
        "1000000000000",
        "--decision-timeout",
        "4",
        "--threads",
        "1",
    ];
    let server = Server::start(&folder_with(POLICY), &[&RULE[..], &more].concat());
    let slow = request("eve", r#"{"n":1000000}"#);
    let start = Instant::now();
    let answer = ask(
        &server,
        MANY,
        &batch(&[slow.clone(), slow.clone(), slow.clone()]),
    );
    let time = start.elapsed();
    // With separate time limits, the three evaluations would take 12 seconds.
    assert!(time < Duration::from_secs(11), "{time:?}");
    assert_eq!(
        answer.body.matches(r#""status":500"#).count(),
        3,
        "{}",
        answer.body
    );
    let one = ask(&server, ONE, &slow);
    assert_eq!(one.status, 500);
    assert!(!one.body.contains("decision"), "{}", one.body);
}

#[test]
fn a_batch_ends_when_its_client_has_gone() {
    let more = ["--threads", "1", PRINTS];
    let all = [&RULE[..], &PATIENT, &more, &OPA_LOG].concat();
    let server = Server::start(&folder_with(POLICY), &all);
    let slow = request("eve", r#"{"n":1000000}"#);
    let mut client = server.connect();
    let body = batch(&[slow.clone(), slow]);
    client
        .write_all(&message("POST", MANY, &[JSON], body.as_bytes()))
        .expect("a request");
    server.wait_until_begun(1);
    drop(client);
    assert_eq!(ask(&server, ONE, &request("alice", "{}")).status, 200);
    let lines = server.decisions(3);
    let ended = lines.iter().filter(|line| line.contains("cancelled"));
    assert_eq!(ended.count(), 2, "{lines:?}");
}

#[test]
fn what_is_not_logged_is_no_permit() {
    let server = Server::start_with_closed_output(
        &folder_with(POLICY),
        &[&RULE[..], &[&strict_log()]].concat(),
    );
    let alice = request("alice", "{}");
    let refused = until("a refusal", || {
        Some(ask(&server, ONE, &alice)).filter(|answer| answer.status != 200)
    });
    assert_eq!(refused.status, 503);
    assert_eq!(refused.header("retry-after"), Some("1"));
    let answer = ask(&server, MANY, &batch(&[alice.clone(), alice]));
    assert_eq!(answer.status, 503);
    assert!(!answer.body.contains("decision\""), "{}", answer.body);
}

#[test]
fn the_routes_are_there_only_with_a_rule() {
    let alice = request("alice", "{}");
    let without = Server::start(&folder_with(POLICY), &[]);
    let answer = ask(&without, ONE, &alice);
    assert_eq!(answer.status, 404);
    assert!(answer.body.contains("authzen-rule"), "{}", answer.body);

    let server = Server::start(&folder_with(POLICY), &RULE);
    for path in [ONE, "/.well-known/authzen-configuration"] {
        assert_eq!(server.ask(server.admin, "POST", path, &[JSON]).status, 404);
    }
    for path in [
        "/access/v1/search/subject",
        "/access/v1/evaluation/x",
        "/.well-known/authzen-configuration",
    ] {
        let answer = ask(&server, path, &alice);
        assert_eq!(answer.status, 404);
        assert!(
            answer.body.starts_with(r#"{"code":"not_found","error":"#),
            "{}",
            answer.body
        );
    }
    assert_eq!(server.get(ONE).status, 405);
}

#[test]
fn a_rule_that_is_not_there_permits_nothing() {
    let server = Server::start(&folder_with(POLICY), &["--authzen-rule", "app/missing"]);
    server.wait_for_log("there's no rule data.app.missing");
    let answer = ask(&server, ONE, &request("alice", "{}"));
    assert_eq!(
        (answer.status, &*answer.body),
        (200, r#"{"decision":false}"#)
    );
}
