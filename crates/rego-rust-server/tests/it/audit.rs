//! The audit log: on standard output in OPA's format, and in files.

use std::io::{Read as _, Write as _};

use rego_rust::{Value, json};

use crate::support::{
    ALLOWS, EMPTY, JSON, OPA_LOG, PRINTS, Server, audit_config, folder, folder_with, run,
    strict_log, until,
};

const POLICY: &str = "package app
allow := true
bad := 1 / input.zero
no if input.none
";

fn lines(server: &Server, count: usize) -> Vec<Value> {
    server
        .decisions(count)
        .iter()
        .map(|line| json::parse(line).expect("a line of JSON"))
        .collect()
}

fn text<'v>(line: &'v Value, name: &str) -> &'v str {
    line.get_str(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The limit is for the indented text if the client asks for one. The record then has the
/// same error as the response.
#[test]
fn a_response_that_only_indenting_makes_too_long_is_recorded_as_an_error() {
    let server = Server::start(
        &folder_with("package app\n\nlist := numbers.range(1, 30)"),
        &[&OPA_LOG[..], &["--query-api=on", "--response-bytes=120"]].concat(),
    );
    let paths = ["/v1/data/app/list", "/v0/data/app/list", "/v1/query"];
    for (at, path) in paths.iter().enumerate() {
        let body = match *path {
            "/v1/query" => "{\"query\":\"x := numbers.range(1, 30)\"}",
            _ => "{}",
        };
        let ask = |parameters: &str| {
            let answer = server.post(&format!("{path}{parameters}"), &[JSON], body.as_bytes());
            let records = lines(&server, 2 * at + 1 + usize::from(!parameters.is_empty()));
            let last = records.last().expect("a record").clone();
            (
                answer.status,
                detail(&last, "error").contains("over the limit of 120 bytes"),
            )
        };
        assert_eq!(ask(""), (200, false), "{path}");
        assert_eq!(ask("?pretty"), (500, true), "{path}");
    }
    assert_eq!(server.metric("rego_decisions_total{result=\"error\"}"), 3);
}

/// Returns a member of a record's details, from a line in OPA's format.
fn detail(line: &Value, name: &str) -> String {
    let details = line
        .get_str("audit_log")
        .and_then(|own| own.get_str("details"));
    let value = details
        .and_then(|details| details.get_str(name))
        .and_then(Value::as_str);
    value.unwrap_or_default().to_owned()
}

#[test]
fn each_decision_has_a_line() {
    let server = Server::start(
        &folder_with(POLICY),
        &[&OPA_LOG[..], &["--query-api=on"]].concat(),
    );
    let trace = (
        "Traceparent",
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
    );
    let answer = server.post(
        "/v1/data/app/allow",
        &[JSON, trace],
        b"{\"input\":{\"user\":\"alice\"}}",
    );
    let id = answer.header("decision-id").expect("an ID").to_owned();
    assert!(answer.body.contains(&id));
    server.post(
        "/v1/data/app/bad?strict-builtin-errors",
        &[JSON],
        b"{\"input\":{\"zero\":0}}",
    );
    server.post("/v1/data/app/no", &[JSON], b"{\"input\":{}}");
    server.get("/v1/query?q=x:=1");
    // Requests that aren't decisions have no line.
    server.get("/health");
    server.get("/v1/policies");
    server.post("/v1/data/app/allow", &[JSON], b"{");
    let lines = lines(&server, 4);
    assert_eq!(lines.len(), 4);
    let first = &lines[0];
    assert_eq!(
        (text(first, "decision_id"), text(first, "path")),
        (id.as_str(), "app/allow")
    );
    assert_eq!(text(first, "trace_id"), "0af7651916cd43dd8448eb211c80319c");
    assert_eq!(
        (text(first, "msg"), text(first, "level")),
        ("Decision Log", "info")
    );
    assert_eq!(first.get_str("result").and_then(Value::as_bool), Some(true));
    assert!(
        first
            .get_str("input")
            .is_some_and(|input| text(input, "user") == "alice")
    );
    let error = detail(&lines[1], "error");
    assert!(
        error.contains("/a.rego:3: ") && error.contains("divide by zero"),
        "{error}"
    );
    assert!(json::to_json(&lines[1]).contains("\"reasons\":[\"eval_builtin_error\"]"));
    assert_eq!(text(&lines[1], "result"), "indeterminate");
    assert!(lines[2].get_str("result").is_none());
    assert_eq!(detail(&lines[3], "query"), "x:=1");
}

#[test]
fn a_policy_masks_and_drops() {
    let masks = "package app
allow := true
given := input.given
";
    let policies = folder_with(masks);
    let system = "package system.log
mask contains \"/input/password\"
mask contains {\"op\": \"upsert\", \"path\": \"/input/user\", \"value\": \"***\"} if input.input.user
mask contains \"/input/given/token\"
mask contains \"/result/token\" if input.result.token
mask contains sprintf(\"/input/%d\", [to_number(input.input.path)]) if input.input.path
mask contains 7 if input.input.wrong
drop if input.input.quiet
drop := 1 if input.input.broken
drop if to_number(input.input.count) > 1
";
    std::fs::write(policies.join("system.rego"), system).expect("a file");
    let server = Server::start(&policies, &OPA_LOG);
    let ask = |body: &str| server.post("/v1/data/app/given", &[JSON], body.as_bytes());
    ask(
        "{\"input\":{\"password\":\"secret\",\"user\":\"alice\",\"given\":{\"token\":\"secret\",\"n\":1}}}",
    );
    ask("{\"input\":{\"quiet\":true,\"given\":\"secret\"}}");
    // If a mask can't be applied, the whole input and result are removed.
    ask("{\"input\":{\"wrong\":true,\"given\":\"secret\"}}");
    // The same happens if the `drop` rule has a value that isn't a boolean.
    ask("{\"input\":{\"broken\":true,\"given\":\"secret\"}}");
    // The same happens if a built-in function fails in the `mask` or `drop` rule. In the rule
    // of a decision, the expression would only be undefined by default.
    ask("{\"input\":{\"path\":\"x\",\"given\":\"secret\"}}");
    ask("{\"input\":{\"count\":\"x\",\"given\":\"secret\"}}");
    let lines = lines(&server, 5);
    assert_eq!(lines.len(), 5);
    for line in &lines {
        assert!(
            !json::to_json(line).contains("secret") && !json::to_json(line).contains("alice"),
            "{line:?}"
        );
    }
    assert!(
        json::to_json(&lines[0]).contains("\"input\":{\"given\":{\"n\":1},\"user\":\"***\"}"),
        "{:?}",
        lines[0]
    );
    assert!(
        json::to_json(&lines[0])
            .contains("\"erased\":[\"/input/given/token\",\"/input/password\",\"/result/token\"]"),
        "{:?}",
        lines[0]
    );
    for line in &lines[1..] {
        assert!(line.get_str("input").is_none() && line.get_str("result").is_none());
        let line = json::to_json(line);
        assert!(
            line.contains("\"erased\":[\"/input\",\"/result\"]"),
            "{line}"
        );
    }
}

/// All masks of a request share one time limit. The records after that are written without
/// values.
#[test]
fn a_batch_has_one_time_for_its_masks() {
    // Evaluating this mask takes longer than the time limit of a decision.
    let mask = "package system.log
mask contains \"/input/subject/properties\" if {
  print(\"begins\")
  some x in numbers.range(1, 100000000)
  x < 0
}
";
    let policies = folder_with("package app\nallow := true\n");
    std::fs::write(policies.join("system.rego"), mask).expect("a file");
    let more = [
        "--authzen-rule",
        "app/allow",
        "--decision-timeout",
        "1",
        "--budget",
        "1000000000",
        "--evaluation-bytes",
        "17179869184",
        PRINTS,
    ];
    let server = Server::start(&policies, &[&OPA_LOG[..], &more].concat());
    let one = r#"{"subject":{"type":"user","id":"secret"}}"#;
    let body = format!(
        r#"{{"action":{{"name":"read"}},"resource":{{"type":"doc","id":"1"}},"evaluations":[{}]}}"#,
        [one; 20].join(",")
    );
    let answer = server.post("/access/v1/evaluations", &[JSON], body.as_bytes());
    assert_eq!(answer.status, 200, "{}", answer.body);
    // If each mask had its own time limit, all 20 would begin.
    server.wait_until_begun(1);
    let begun = server.log().matches("begins").count();
    assert!((1..20).contains(&begun), "{begun}");
    let lines = lines(&server, 20);
    assert_eq!(lines.len(), 20);
    for line in lines {
        let line = json::to_json(&line);
        assert!(line.contains(r#""erased":["/input","/result"]"#), "{line}");
        assert!(!line.contains("secret"), "{line}");
    }
}

/// An error message can quote a value that a mask removes.
#[test]
fn a_mask_covers_errors() {
    let policy = "package app\nat := time.parse_rfc3339_ns(input.password)\n";
    let mask = "package system.log\nmask contains \"/input/password\" if input.input.hidden\n";
    let policies = folder_with(policy);
    std::fs::write(policies.join("system.rego"), mask).expect("a file");
    let server = Server::start(&policies, &OPA_LOG);
    let path = "/v1/data/app/at?strict-builtin-errors";
    for body in [
        r#"{"input":{"hidden":true,"password":"secret"}}"#,
        r#"{"input":{"hidden":false,"password":"shown"}}"#,
    ] {
        assert_eq!(server.post(path, &[JSON], body.as_bytes()).status, 500);
    }
    let lines = lines(&server, 2);
    assert_eq!(detail(&lines[0], "error"), "");
    assert!(!json::to_json(&lines[0]).contains("secret"));
    assert!(json::to_json(&lines[0]).contains("eval_builtin_error"));
    assert!(
        detail(&lines[1], "error").contains("shown"),
        "{:?}",
        lines[1]
    );
}

/// Nothing reads standard output, so decisions couldn't be recorded.
#[test]
fn without_a_log_there_is_no_decision() {
    let mut server = Server::start_with_closed_output(&folder_with(POLICY), &[&strict_log()]);
    let refused = until("a refusal", || {
        Some(server.decide(EMPTY)).filter(|answer| answer.status != 200)
    });
    assert_eq!(refused.status, 503);
    assert!(
        refused.body.contains("can't be logged") && !refused.body.contains("result\""),
        "{}",
        refused.body
    );
    assert_eq!(server.decide(EMPTY).status, 503);
    assert_eq!(server.get("/health").status, 503);
    let health = server.ask(server.admin, "GET", "/health", &[]);
    assert_eq!(health.status, 503);
    assert!(health.body.contains("\"audit_log\":\"failed\""));
    assert!(
        health
            .body
            .contains(r#""stdout":{"failing":true,"last_error":"write","last_error_at":"#),
        "{}",
        health.body
    );
    assert!(server.metric("rego_unlogged_decisions_total") >= 2);
    assert_eq!(
        server.metric("rego_audit_failing{destination=\"stdout\"}"),
        1
    );
    // Changes of data and policies are refused too.
    assert_eq!(server.change("PUT", "/v1/data/x", "1").status, 503);
    assert!(!server.get("/v1/data/x").body.contains('1'));
    let policy = server.change("PUT", "/v1/policies/new", "package new\nx := 1");
    assert_eq!(policy.status, 503);
    assert_eq!(server.change("GET", "/v1/policies/new", "").status, 404);
    server.wait_for_log("audit records can't be written");
    assert!(server.runs());
}

/// Otherwise a client could add forged lines to the log.
#[test]
fn what_a_policy_prints_is_one_line() {
    let policy = "package app\nallow if print(input.x)\n";
    let server = Server::start(&folder_with(policy), &["--log-print"]);
    let _ = server.decide(r#"{"input":{"x":"a\nb INFO tokens: loaded 1"}}"#);
    server.wait_for_log(r"a\nb INFO");
}

/// Records that still wait are written before the process ends.
#[test]
fn no_line_is_lost_at_the_end() {
    let mut server = Server::start(&folder_with(POLICY), &OPA_LOG);
    for _ in 0..200 {
        assert!(server.decide(EMPTY).body.contains("\"result\":true"));
    }
    server.signal("TERM");
    assert!(server.end().success());
    assert_eq!(server.decisions(200).len(), 200);
}

/// By default, decisions continue if records can't be written, and a metric reports the
/// failure.
#[test]
fn decisions_go_on_without_a_reader() {
    let mut server = Server::start_with_closed_output(&folder_with(POLICY), &OPA_LOG);
    until("a failure", || {
        assert_eq!(server.decide(EMPTY).status, 200);
        (server.metric("rego_audit_failing{destination=\"stdout\"}") == 1).then_some(())
    });
    assert_eq!(server.get("/health").status, 200);
    assert!(server.runs());
}

/// A server that writes its records to a file, and the path of that file.
struct Recorded {
    server: Server,
    file: std::path::PathBuf,
}

impl Recorded {
    fn start(policies: &std::path::Path, settings: &str, arguments: &[&str]) -> Self {
        let file = folder().join("audit.log");
        let config = format!(
            r#"{{"destinations":[{{"type":"file","path":{file:?}}}],"instance":"one"{settings}}}"#
        );
        let config = audit_config(&config);
        let server = Server::start(policies, &[&[&*config], arguments].concat());
        Recorded { server, file }
    }

    /// Stops the server, and returns the records of a type.
    fn records(mut self, kind: &str) -> Vec<Value> {
        self.server.signal("TERM");
        assert!(self.server.end().success(), "{}", self.server.log());
        let text = std::fs::read_to_string(&self.file).expect("the log");
        assert!(!text.contains("undeclared"), "{text}");
        let lines = text
            .lines()
            .map(|line| json::parse(line).expect("a record"));
        lines
            .filter(|line| text_at(line, "/type") == kind)
            .collect()
    }
}

/// Returns the text at a path in a record, or the JSON of a value that isn't a string.
fn text_at(record: &Value, path: &str) -> String {
    let mut names = path.split('/').skip(1);
    let value = names.try_fold(record.clone(), |value, name| match value.items() {
        Some(items) => items.get(name.parse::<usize>().ok()?).cloned(),
        None => value.get_str(name).cloned(),
    });
    let value = value.unwrap_or_else(Value::null);
    value
        .as_str()
        .map_or_else(|| json::to_json(&value), str::to_owned)
}

/// Records contain values from the input, the result, or a query only if a setting names them.
#[test]
fn values_are_left_out_unless_the_settings_name_them() {
    let ask = |settings: &str| {
        let recorded = Recorded::start(&folder_with(POLICY), settings, &["--query-api=on"]);
        let body = r#"{"input":{"user":{"id":"alice","mail":"a@example.com"},"n":12345678901234567890.10}}"#;
        let id = [("X-Request-ID", "r-1"), JSON];
        recorded
            .server
            .post("/v1/data/app/allow", &id, body.as_bytes());
        recorded.server.get("/v1/query?q=x:=%22alice%22");
        recorded.records("access.request.decide")
    };
    let records = ask("");
    assert_eq!(records.len(), 2);
    for record in &records {
        let text = json::to_json(record);
        assert!(
            !text.contains("alice") && !text.contains("example.com"),
            "{text}"
        );
    }
    assert_eq!(
        text_at(&records[0], "/withheld"),
        r#"["/decision/input","/decision/result"]"#
    );
    assert_eq!(text_at(&records[0], "/request_id"), "r-1");
    assert_eq!(text_at(&records[0], "/decision/effect"), "permit");
    assert_eq!(text_at(&records[1], "/decision/effect"), "other");
    assert_eq!(text_at(&records[0], "/service/instance"), "one");

    let records = ask(r#","include":["/decision/input/user/id","/decision/input/n"]"#);
    let input = text_at(&records[0], "/decision/input");
    assert_eq!(
        input,
        r#"{"n":12345678901234567890.10,"user":{"id":"alice"}}"#
    );
}

/// The start and stop of the server, changes, and loads are recorded.
#[test]
fn what_happens_beside_decisions_is_recorded() {
    let policies = folder_with(ALLOWS);
    let start = || Recorded::start(&policies, "", &["--data-writes"]);
    let recorded = start();
    let server = &recorded.server;
    assert_eq!(
        server
            .send("PUT", "/v1/data/users/bob", &[JSON], b"1")
            .status,
        204
    );
    assert_eq!(
        server.change("DELETE", "/v1/data/users/bob", "").status,
        204
    );
    assert_eq!(
        server
            .change("PUT", "/v1/policies/p", "package p\nx := 1")
            .status,
        200
    );
    assert_eq!(server.change("DELETE", "/v1/policies/p", "").status, 200);
    let changes = recorded.records("policy.data.update");
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(
        text_at(&changes[0], "/details"),
        r#"{"method":"PUT","path":"users/bob"}"#
    );
    assert!(text_at(&changes[0], "/address").starts_with("127.0.0.1:"));

    let recorded = start();
    let server = &recorded.server;
    server.change("PUT", "/v1/policies/p", "package p\nx := 1");
    std::fs::write(policies.join("a.rego"), "package").expect("a file");
    for _ in 0..3 {
        assert_eq!(server.reload().status, 500);
    }
    std::fs::write(policies.join("a.rego"), ALLOWS).expect("a file");
    assert_eq!(server.reload().status, 200);
    let file = recorded.file.clone();
    let loads = recorded.records("policy.set.load");
    // `sha256sum a.rego | cut -d' ' -f1 | sort | sha256sum`
    let revision = "sha256:76b3c655207738ef1ae4b83534f4e3cfa659272a59352436783ce6db318cd190";
    assert_eq!(
        text_at(&loads[0], "/details"),
        format!(r#"{{"policies":1,"revision":"{revision}","source":"files"}}"#)
    );
    assert_eq!(text_at(&loads[1], "/outcome"), "failure");
    assert!(
        text_at(&loads[1], "/reason").contains("a.rego"),
        "{:?}",
        loads[1]
    );
    // Failures with the same reason are recorded together, with a count.
    assert!(
        loads.iter().any(|load| text_at(load, "/count") == "2"),
        "{loads:?}"
    );
    let all = std::fs::read_to_string(file).expect("the log");
    let kinds: Vec<String> = all
        .lines()
        .map(|line| text_at(&json::parse(line).expect("a record"), "/type"))
        .collect();
    assert_eq!(
        kinds.first().map(String::as_str),
        Some("server.process.start")
    );
    assert!(kinds.contains(&"server.process.stop".to_owned()));
    let changed = all
        .lines()
        .find(|line| line.contains("policy.document.update"))
        .expect("a change");
    assert!(
        changed.contains(r#""targets":[{"id":"p","kind":"policy"}]"#)
            && changed.contains("sha256:"),
        "{changed}"
    );
    assert!(!changed.contains(revision));
    let start = all.lines().next().expect("a record");
    assert!(
        start.contains("\"settings\":\"data-writes ")
            && start.contains(" audit-config")
            && !start.contains(".json"),
        "{start}"
    );
}

/// Repeated refusals are counted in a few records, so that a stranger can't fill the log.
#[test]
fn refused_callers_are_counted_together() {
    let token = "0123456789abcdef0123456789abcdef";
    let file = folder().join("tokens");
    std::fs::write(&file, format!("app {token}")).expect("a file");
    let policies = folder_with(
        "package system.authz\ndefault allow := false\nallow if input.path[2] == \"open\"\n",
    );
    let arguments = [
        "--tokens",
        file.to_str().expect("a name"),
        "--authorization",
        "basic",
    ];
    let recorded = Recorded::start(&policies, "", &arguments);
    let server = &recorded.server;
    for _ in 0..20 {
        let wrong = [("Authorization", "Bearer 1123456789abcdef0123456789abcdef")];
        assert_eq!(server.post("/v1/data/open", &wrong, b"{}").status, 401);
        let header = format!("Bearer {token}");
        let right = [("Authorization", &*header)];
        assert_eq!(server.post("/v1/data/closed", &right, b"{}").status, 401);
    }
    let file = recorded.file.clone();
    let records = recorded.records("access.caller.refuse");
    let count = |reason: &str| {
        let own = records
            .iter()
            .filter(|one| text_at(one, "/reason") == reason);
        own.map(|one| text_at(one, "/count").parse().unwrap_or(1))
            .sum::<u32>()
    };
    assert_eq!((count("unauthenticated"), count("unauthorized")), (20, 20));
    assert!(records.len() <= 6, "{records:?}");
    let known = records
        .iter()
        .find(|one| text_at(one, "/reason") == "unauthorized")
        .expect("a record");
    assert_eq!(text_at(known, "/actor"), r#"{"id":"app","kind":"token"}"#);
    assert_eq!(text_at(known, "/address"), "127.0.0.1");
    let all = std::fs::read_to_string(file).expect("the log");
    assert!(!all.contains("23456789abcdef"), "{all}");
}

/// Without an audit log, a decision ID would refer to nothing, so responses don't include one.
#[test]
fn without_a_destination_there_is_no_id() {
    let server = Server::start(&folder_with(POLICY), &[]);
    let answer = server.decide(EMPTY);
    assert!(answer.header("decision-id").is_none() && !answer.body.contains("decision_id"));
    let health = server.ask(server.admin, "GET", "/health", &[]).body;
    assert!(!health.contains("audit"), "{health}");
    assert!(
        !server
            .ask(server.admin, "GET", "/metrics", &[])
            .body
            .contains("audit")
    );
}

/// A batch adds no more records once the queue is about half full, so that the records of
/// other requests still fit.
#[test]
fn a_batch_leaves_room_for_the_records_of_others() {
    let batch = |server: &Server, count: usize| {
        let one = r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},"resource":{"type":"record","id":"1"}}"#;
        let body = format!(r#"{{"evaluations":[{}]}}"#, vec![one; count].join(","));
        server.post("/access/v1/evaluations", &[JSON], body.as_bytes())
    };
    // A receiver that accepts connections but never responds.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = silent.local_addr().expect("its address");
    let start = |on_full: &str| {
        let config = audit_config(&format!(
            r#"{{"destinations":[{{"type":"http","url":"http://{address}","queue_records":200,"on_full":"{on_full}"}}]}}"#
        ));
        Server::start(&folder_with(POLICY), &["--authzen-rule=app/allow", &config])
    };
    let waiting = "rego_audit_waiting_records{destination=\"http\"}";
    let server = start("drop");
    for _ in 0..5 {
        assert_eq!(batch(&server, 100).status, 200);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let omitted = server.metric("rego_audit_omitted_records_total");
    let dropped = "rego_audit_records_total{destination=\"http\",result=\"dropped\"}";
    assert!((300..=400).contains(&omitted), "{omitted}");
    assert!(server.metric(waiting) < 160 && server.metric(dropped) == 0);
    // Records of other requests still fit into the queue.
    for _ in 0..30 {
        assert_eq!(server.decide(EMPTY).status, 200);
    }
    assert_eq!(server.metric(dropped), 0);

    // A destination with room gets all records, even if the queue of another one is full.
    let config = format!(
        r#"{{"destinations":[{{"type":"http","url":"http://{address}","queue_records":200}},{{"type":"file","path":{:?}}}]}}"#,
        folder().join("audit.log")
    );
    let arguments = ["--authzen-rule=app/allow", &audit_config(&config)];
    let server = Server::start(&folder_with(POLICY), &arguments);
    for _ in 0..5 {
        assert_eq!(batch(&server, 100).status, 200);
    }
    until("the records", || {
        let sent = "rego_audit_records_total{destination=\"file\",result=\"sent\"}";
        (server.metric(sent) >= 500).then_some(())
    });
    assert_eq!(server.metric("rego_audit_omitted_records_total"), 0);

    let server = start("stop");
    assert_eq!(server.decide(EMPTY).status, 200);
    until("a full queue", || {
        let answer = batch(&server, 100);
        assert!(
            answer.status == 200 || !answer.body.contains("decision\""),
            "{}",
            answer.body
        );
        (answer.status == 503).then_some(())
    });
    assert_eq!(server.decide(EMPTY).status, 200);
}

/// Batches with a few large records also leave memory to others.
#[test]
fn a_batch_has_a_quarter_of_the_bytes_of_a_queue() {
    let start = |on_full: &str| {
        let config = format!(
            r#"{{"destinations":[{{"type":"file","path":{:?},"on_full":"{on_full}"}}],"include":["/decision/input"],"queue_bytes":1048576}}"#,
            folder().join("audit.log")
        );
        let arguments = ["--authzen-rule=app/allow", &audit_config(&config)];
        Server::start(&folder_with(POLICY), &arguments)
    };
    let batch = |server: &Server, count: usize| {
        // Each evaluation inherits the shared context, so each record contains it.
        let body = format!(
            r#"{{"subject":{{"type":"user","id":"alice"}},"action":{{"name":"read"}},"context":{{"x":"{}"}},"evaluations":[{}]}}"#,
            "x".repeat(40_000),
            vec![r#"{"resource":{"type":"record","id":"1"}}"#; count].join(",")
        );
        server.post("/access/v1/evaluations", &[JSON], body.as_bytes())
    };
    let server = start("drop");
    assert_eq!(batch(&server, 20).status, 200);
    let omitted = server.metric("rego_audit_omitted_records_total");
    assert!((10..=16).contains(&omitted), "{omitted}");

    let server = start("stop");
    assert_eq!(batch(&server, 4).status, 200);
    let answer = batch(&server, 20);
    assert!(
        answer.status == 503 && !answer.body.contains("decision\""),
        "{}",
        answer.body
    );
    assert_eq!(server.decide(EMPTY).status, 200);
}

/// Dropped records that no record in the audit log reports are reported in the operational log
/// when the server stops.
#[test]
fn the_end_tells_of_drops_that_no_record_tells_of() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = silent.local_addr().expect("its address");
    let config = audit_config(&format!(
        r#"{{"destinations":[{{"type":"http","url":"http://{address}","queue_records":2}}]}}"#
    ));
    let mut server = Server::start(&folder_with(POLICY), &[&config]);
    let dropped = "rego_audit_records_total{destination=\"http\",result=\"dropped\"}";
    until("a drop", || {
        assert_eq!(server.decide(EMPTY).status, 200);
        (server.metric(dropped) > 0).then_some(())
    });
    server.signal("TERM");
    assert!(server.end().success());
    server.wait_for_log("audit records are lost");
    server.wait_for_log("the audit log has no record of");
    let log = server.log();
    let line = log
        .lines()
        .find(|line| line.contains("the audit log has no record of"));
    assert!(line.is_some_and(|line| !line.contains("count=0")), "{log}");
}

#[test]
fn wrong_settings_end_the_server_before_it_listens() {
    let policies = folder_with(ALLOWS);
    let policies = ["--policies", policies.to_str().expect("a name")];
    let run_with = |more: &[&str]| {
        let output = run(&[&policies[..], more].concat(), &[]);
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.code(), text)
    };
    let file =
        audit_config(r#"{"destinations":[{"type":"stdout"}],"include":["/decision/inputs"]}"#);
    let attributes = audit_config(
        r#"{"destinations":[{"type":"stdout"}],"attributes":[{"category":"a","id":"b"}]}"#,
    );
    for (arguments, error) in [
        (&["--audit-log=xml"][..], "the format must be"),
        (&["--audit-include=/decision"], "needs audit-log"),
        (&["--audit-log=json", &file], "audit-config can't"),
        (&["--audit-config=/none"], "\"/none\""),
        (&[&file], "/decision/inputs"),
        (&[&attributes], "attributes is for XACML"),
        (
            &["--audit-log=json", "--audit-include=/decision/inputs"],
            "/decision/inputs",
        ),
    ] {
        let (code, found) = run_with(arguments);
        assert!(
            code == Some(2) && found.contains(error) && !found.contains("listening"),
            "{arguments:?}: {code:?} {found}"
        );
    }
    // A failure of the first load is recorded too.
    let log = folder().join("audit.log");
    let config = audit_config(&format!(
        r#"{{"destinations":[{{"type":"file","path":{log:?}}}]}}"#
    ));
    let (code, text) = run_with(&[&config, "--tokens=a-token-in-place-of-its-file"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("tokens: No such file") && !text.contains("in-place"),
        "{text}"
    );
    let text = std::fs::read_to_string(log).expect("the log");
    assert!(
        text.contains(r#""part":"tokens""#) && text.contains(r#""outcome":"failure""#),
        "{text}"
    );
    assert!(text.contains("server.process.stop"), "{text}");
}

/// `stop` refuses decisions only while records can't be queued. A receiver that refuses
/// records doesn't stop decisions, but the log and a metric report it.
#[test]
fn a_receiver_that_refuses_records_is_told_of() {
    let receiver = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = receiver.local_addr().expect("its address");
    std::thread::spawn(move || {
        for stream in receiver.incoming() {
            let mut stream = stream.expect("a connection");
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let _ = stream.read_to_end(&mut Vec::new());
            let refusal =
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(refusal.as_bytes());
        }
    });
    let config = audit_config(&format!(
        r#"{{"destinations":[{{"type":"http","url":"http://{address}","on_full":"stop"}}]}}"#
    ));
    let server = Server::start(&folder_with(POLICY), &[&config]);
    assert_eq!(server.decide(EMPTY).status, 200);
    server.wait_for_log("audit records were dropped or refused");
    assert_eq!(server.decide(EMPTY).status, 200);
    assert!(server.metric("rego_audit_records_total{destination=\"http\",result=\"refused\"}") > 0);
}
