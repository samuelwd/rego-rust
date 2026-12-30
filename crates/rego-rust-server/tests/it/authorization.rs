//! Authorization of requests by the policy `system.authz`.

use std::fs::write;

use rego_rust::{Value, json};

use crate::support::{
    ALLOWED, EMPTY, JSON, OPA_LOG, PATIENT, PRINTS, Server, exchange, folder, message,
};

const ASKED: &str = r#"{"subject":{"type":"user","id":"a"},"action":{"name":"read"},"resource":{"type":"doc","id":"1"}}"#;
const APP: &str = "package app\nallow := true\n";

fn start(authz: &str, more: &[&str]) -> Server {
    let policies = folder();
    write(policies.join("app.rego"), APP).expect("a file");
    if !authz.is_empty() {
        write(
            policies.join("authz.rego"),
            format!("package system.authz\n{authz}\n"),
        )
        .expect("a file");
    }
    Server::start(
        &policies,
        &[&["--authorization", "basic"][..], more].concat(),
    )
}

/// If the policy fails, has no valid answer, or denies access, the main and admin listeners
/// refuse every request, whatever its path.
#[test]
fn a_policy_that_fails_lets_nobody_in() {
    for (authz, status) in [
        ("", 500),
        ("allow if input.none", 500),
        ("allow := 1 / input.zero", 500),
        (
            "allow if { some x in numbers.range(1, 1000000000); x < 0 }",
            500,
        ),
        ("allow := \"yes\"", 401),
        ("allow := 1", 401),
        ("allow := null", 401),
        ("allow := {\"allowed\": \"true\"}", 401),
        ("allow := {}", 401),
        ("default allow := false", 401),
    ] {
        let server = start(authz, &["--budget", "10000", "--data-writes"]);
        for (method, path) in [
            ("GET", "/v1/data/app/allow"),
            ("POST", "/v1/data/app/allow"),
            ("POST", "/v0/data/app/allow"),
            ("POST", "/"),
            ("GET", "/v1/query?q=true"),
            ("PUT", "/v1/data/x"),
            ("GET", "/health"),
            ("GET", "/none"),
            ("GET", "/v1/policies"),
        ] {
            let answer = server.send(method, path, &[JSON], EMPTY.as_bytes());
            assert_eq!(
                answer.status, status,
                "{authz}: {method} {path}: {}",
                answer.body
            );
            assert!(!answer.body.contains("result\""), "{}", answer.body);
        }
        assert_eq!(
            server.ask(server.admin, "GET", "/metrics", &[]).status,
            status
        );
        assert_eq!(
            server.ask(server.admin, "POST", "/reload", &[]).status,
            status
        );
        let warning = "no rule data.system.authz.allow";
        if authz.is_empty() {
            server.wait_for_log(warning);
        } else {
            assert!(!server.log().contains(warning), "{}", server.log());
        }
    }
}

#[test]
fn the_policy_sees_the_request() {
    let authz = "default allow := false
allow if {
  input.path == [\"v1\", \"data\", \"app\", \"allow\"]
  input.method == \"POST\"
  input.params == {\"metrics\": [\"\"], \"x\": [\"1\", \"2\"]}
  input.headers[\"X-Team\"] == [\"a\", \"b\"]
  not input.headers.Host
  not input.identity
  input.body == {\"input\": {\"n\": 1}}
}
allow := {\"allowed\": false, \"reason\": \"no such door\"} if input.path == [\"door\"]";
    let server = start(authz, &[]);
    let headers = [JSON, ("X-Team", "a"), ("x-team", "b")];
    let answer = server.post(
        "/v1/data/app/allow?x=1&x=2&metrics",
        &headers,
        b"{\"input\":{\"n\":1}}",
    );
    assert!(
        answer.status == 200 && answer.body.contains("\"result\":true"),
        "{}",
        answer.body
    );
    let answer = server.post(
        "/v1/data/app/allow?x=1&x=2&metrics",
        &headers,
        b"{\"input\":{\"n\":2}}",
    );
    assert_eq!(answer.status, 401);
    assert!(
        answer
            .body
            .contains("request rejected by administrative policy"),
        "{}",
        answer.body
    );
    let answer = server.get("/door");
    assert!(
        answer.status == 401 && answer.body.contains("no such door"),
        "{}",
        answer.body
    );
}

#[test]
fn a_token_is_passed_or_its_name() {
    let authz = "allow := input.identity == \"secret-0123456789abcdef0123456789abcdef\"";
    let server = start(authz, &["--authentication", "token"]);
    let ask = |server: &Server, headers: &[(&str, &str)]| {
        server
            .post("/v1/data/app/allow", headers, EMPTY.as_bytes())
            .status
    };
    let token = "Bearer secret-0123456789abcdef0123456789abcdef";
    assert_eq!(ask(&server, &[("Authorization", token)]), 200);
    assert_eq!(ask(&server, &[("Authorization", "Bearer other")]), 401);
    // Without a token, `input.identity` is undefined, and so is the decision.
    assert_eq!(ask(&server, &[]), 500);
    assert_eq!(
        ask(
            &server,
            &[("Authorization", token), ("Authorization", token)]
        ),
        500
    );
    // With a token file, the policy sees the name of the token, not the token itself.
    let file = folder().join("tokens");
    write(
        &file,
        "app secret-0123456789abcdef0123456789abcdef\nold old-0123456789abcdef0123456789abcdef",
    )
    .expect("a file");
    let server = start(
        "allow := input.identity == \"app\"",
        &["--tokens", file.to_str().expect("a name")],
    );
    assert_eq!(ask(&server, &[("Authorization", token)]), 200);
    assert_eq!(
        ask(
            &server,
            &[(
                "Authorization",
                "Bearer old-0123456789abcdef0123456789abcdef"
            )]
        ),
        401
    );
    assert_eq!(ask(&server, &[]), 401);
}

/// An error in the policy is logged, but a client doesn't learn its location or details.
#[test]
fn an_error_of_the_policy_is_told_to_the_log() {
    let server = start("allow := 1 if input.path\nallow := 2 if input.path", &[]);
    let answer = server.decide(EMPTY);
    assert_eq!(answer.status, 500);
    assert!(
        answer.body.contains("eval_conflict_error"),
        "{}",
        answer.body
    );
    assert!(
        !answer.body.contains("rego\"") && !answer.body.contains("row"),
        "{}",
        answer.body
    );
    server.wait_for_log("authz.rego:3:1");
}

/// A change waits for other changes, and one of those can revoke the permission for it.
#[test]
fn a_change_needs_the_right_when_it_is_made() {
    let authz = "default allow := false
allow if input.path[2] == \"closed\"
allow if {
  input.path[1] == \"data\"
  input.path[2] == \"x\"
  not data.closed
  print(\"begins\")
  every i in numbers.range(1, 1000) { every j in numbers.range(1, ROUNDS) { i + j > 0 } }
}";
    // Tries again with a longer evaluation if the slow change was made before the other one.
    let is_refused = |rounds: &str| {
        let authz = authz.replace("ROUNDS", rounds);
        let server = start(
            &authz,
            &[&PATIENT[..], &["--data-writes", "--threads=2", PRINTS]].concat(),
        );
        std::thread::scope(|scope| {
            let slow = scope.spawn(|| server.send("PUT", "/v1/data/x", &[JSON], b"1").status);
            server.wait_until_begun(1);
            let closed = server.send("PUT", "/v1/data/closed", &[JSON], b"true");
            assert_eq!(closed.status, 204);
            slow.join().expect("a status") == 401
        })
    };
    assert!(["1000", "8000", "64000"].into_iter().any(is_refused));
}

/// The audit log doesn't contain bearer tokens, although the policy can see them.
#[test]
fn the_log_has_no_token() {
    let server = start(
        "allow := input.identity == \"a-secret\"",
        &[&["--authentication", "token"][..], &OPA_LOG].concat(),
    );
    for token in ["Bearer a-secret", "Bearer b-secret"] {
        server.post(
            "/v1/data/app/allow",
            &[("Authorization", token)],
            EMPTY.as_bytes(),
        );
    }
    let lines = server.decisions(1);
    assert!(
        lines.len() == 1 && !lines[0].contains("secret") && !server.log().contains("secret"),
        "{lines:?}"
    );
}

/// The policy can change between two requests on one connection.
#[test]
fn each_request_is_asked_about() {
    let policies = folder();
    let authz = |text: &str| {
        write(
            policies.join("authz.rego"),
            format!("package system.authz\n{text}"),
        )
        .expect("a file")
    };
    write(policies.join("app.rego"), APP).expect("a file");
    authz("allow := true");
    let server = Server::start(&policies, &["--authorization", "basic"]);
    let mut stream = server.connect();
    let ask = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    assert_eq!(
        exchange(&mut stream, &ask).expect("an answer").body,
        ALLOWED
    );
    authz("default allow := false\nallow if input.path == [\"none\"]");
    assert_eq!(server.reload().status, 200);
    assert_eq!(exchange(&mut stream, &ask).expect("an answer").status, 401);
}

/// For each API, the policy sees a name with URL-encoded characters exactly as the server
/// uses it.
#[test]
fn the_policy_sees_the_names_that_are_answered() {
    let authz = "default allow := false
allow if not input.headers[\"X-Show\"]
allow := {\"allowed\": false, \"reason\": json.marshal(input.path)} if input.headers[\"X-Show\"]";
    let more = [
        "--authzen-rule",
        "app/allow",
        "--policy-writes",
        "--data-writes",
    ];
    let server = start(authz, &more);
    let shown = |method: &str, path: &str| {
        let answer = server.send(method, path, &[JSON, ("X-Show", "1")], b"{}");
        assert_eq!(answer.status, 401, "{path}");
        let body = json::parse(&answer.body).expect("JSON");
        let reason = body.get_str("message").or_else(|| body.get_str("error"));
        reason.and_then(Value::as_str).expect("a reason").to_owned()
    };
    for (written, name) in [
        ("a%2Fb", "a/b"),
        ("a%3Fb", "a?b"),
        ("a%23b", "a#b"),
        ("a%25b", "a%b"),
        ("a%253Fb", "a%3Fb"),
    ] {
        let quoted = json::to_json(&name.into());
        let put = server.change("PUT", &format!("/v1/data/odd/{written}"), &quoted);
        assert_eq!(put.status, 204, "{written}: {}", put.body);
        let all = server.get("/v1/data/odd");
        assert!(
            all.body.contains(&format!("{quoted}:{quoted}")),
            "{}",
            all.body
        );
        for (method, version) in [("GET", "v1"), ("POST", "v0")] {
            let path = format!("/{version}/data/odd/{written}");
            let answer = server.send(method, &path, &[JSON], b"{}");
            assert!(
                answer.status == 200 && answer.body.contains(&quoted),
                "{path}: {}",
                answer.body
            );
            assert_eq!(
                shown(method, &path),
                format!("[\"{version}\",\"data\",\"odd\",{quoted}]")
            );
        }
        // The slashes in a policy ID separate names in the path that the policy sees.
        let path = format!("/v1/policies/{written}");
        assert_eq!(
            server.change("PUT", &path, "package other\n").status,
            200,
            "{path}"
        );
        let ids = server.get("/v1/policies").body;
        assert!(ids.contains(&format!("\"id\":{quoted}")), "{path}: {ids}");
        let names = quoted.replace('/', "\",\"");
        assert_eq!(
            shown("GET", &path),
            format!("[\"v1\",\"policies\",{names}]")
        );
        assert_eq!(server.change("DELETE", &path, "").status, 200, "{path}");
    }
    // A path that only resembles a route isn't matched to it.
    for end in [
        "%3Fx", "%23x", "%3F", "%23", "%2F", "%252F", "%00", "/", "//",
    ] {
        for (method, path) in [
            ("POST", "/access/v1/evaluation"),
            ("POST", "/access/v1/evaluations"),
            ("GET", "/v1/policies/app.rego"),
            ("GET", "/health"),
            ("GET", "/metrics"),
            ("POST", "/v1/query"),
        ] {
            let path = format!("{path}{end}");
            let answer = server.send(method, &path, &[JSON], ASKED.as_bytes());
            assert!(
                matches!(answer.status, 400 | 404 | 500),
                "{path}: {} {}",
                answer.status,
                answer.body
            );
        }
    }
    for path in [
        "/access%2Fv1/evaluation",
        "//access/v1/evaluation",
        "/access//v1/evaluation",
    ] {
        let answer = server.send("POST", path, &[JSON], ASKED.as_bytes());
        assert!(
            matches!(answer.status, 400 | 404),
            "{path}: {}",
            answer.body
        );
    }
    // The same path, with one letter percent-encoded.
    let same = "/access/v1/%65valuation";
    let answer = server.send("POST", same, &[JSON], ASKED.as_bytes());
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(shown("POST", same), "[\"access\",\"v1\",\"evaluation\"]");
}

/// The policy controls access to the AuthZEN routes, however the path is written.
#[test]
fn no_spelling_of_a_path_gets_past_the_policy() {
    let authz = "default allow := true
allow := false if input.path == [\"access\", \"v1\", \"evaluation\"]
allow := false if input.path == [\"access\", \"v1\", \"evaluations\"]";
    let server = start(authz, &["--authzen-rule", "app/allow"]);
    for base in ["/access/v1/evaluation", "/access/v1/evaluations"] {
        for end in ["", "%3F", "%3Fx=1", "%23", "?x", "%2F", "/", "%00"] {
            let path = format!("{base}{end}");
            let answer = server.send("POST", &path, &[JSON], ASKED.as_bytes());
            assert!(answer.status != 200, "{path}: {}", answer.body);
            assert!(!answer.body.contains("decision"), "{path}: {}", answer.body);
        }
    }
}
