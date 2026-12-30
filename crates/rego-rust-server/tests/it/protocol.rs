//! Requests that the server refuses: unknown hosts, web pages, and unsupported methods and
//! paths.

use std::io::{Read as _, Write as _};
use std::time::Duration;

use crate::support::{
    ALLOWED, ALLOWS, EMPTY, JSON, Server, connect, exchange, folder_with, message, read_answer, run,
};

#[test]
fn an_invalid_setting_has_an_exit_code_of_its_own() {
    let code = |arguments: &[&str]| {
        let output = run(arguments, &[]);
        assert!(!output.stderr.is_empty(), "{arguments:?}");
        output.status.code()
    };
    assert_eq!(code(&["--policies=/none", "--threads=0"]), Some(2));
    assert_eq!(code(&["--policies=/none", "--listen=127.0.0.1:0"]), Some(1));
}

/// `GET /v1/data` leaves out the package `system`, which contains the policies that
/// authorize requests and their data.
#[test]
fn everything_is_without_the_package_system() {
    let folder = folder_with("package app\nallow := true\n");
    std::fs::create_dir(folder.join("system")).expect("a folder");
    std::fs::write(folder.join("system/data.json"), r#"{"kept":1}"#).expect("a file");
    let server = Server::start(&folder, &[]);
    let all = r#"{"app":{"allow":true}}"#;
    assert_eq!(
        server.get("/v1/data").body,
        format!("{{\"result\":{all}}}\n")
    );
    assert!(!server.post("/v1/data", &[], b"{}").body.contains("system"));
    assert_eq!(server.post("/v0/data", &[], b"").body, format!("{all}\n"));
    assert_eq!(server.get("/v1/data/system/kept").body, "{\"result\":1}\n");
}

#[test]
fn an_undefined_decision_is_not_false() {
    let server = Server::start(
        &folder_with("package app\nno := false\nmaybe if input.x\n"),
        &[],
    );
    for (path, status, body) in [
        ("/v1/data/app/no", 200, "{\"result\":false}\n"),
        ("/v1/data/app/maybe", 200, "{}\n"),
        ("/v1/data/app/none", 200, "{}\n"),
        ("/v0/data/app/no", 200, "false\n"),
        ("/v0/data/app/maybe", 404, ""),
    ] {
        let answer = server.post(path, &[JSON], b"{\"input\":{}}");
        assert_eq!(answer.status, status, "{path}: {}", answer.body);
        assert!(
            body.is_empty() && answer.body.contains("undefined_document") || answer.body == body,
            "{}",
            answer.body
        );
    }
}

/// A route that isn't supported responds with an error that can't be mistaken for a
/// decision.
#[test]
fn what_is_left_out_says_so() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    for (path, methods) in [
        ("/v1/compile", &["POST"][..]),
        ("/v1/compile/filters/a", &["POST"]),
        ("/v1/config", &["GET"]),
        ("/v1/status", &["GET"]),
    ] {
        assert_eq!(server.send("PATCH", path, &[JSON], b"[]").status, 405);
        for method in methods {
            let answer = server.send(method, path, &[JSON], EMPTY.as_bytes());
            assert_eq!(answer.status, 501, "{method} {path}");
            assert!(
                answer.body.contains("isn't supported by this server"),
                "{}",
                answer.body
            );
            assert!(
                answer.body.contains("\"code\": \"unsupported\""),
                "{}",
                answer.body
            );
        }
    }
    for path in ["/none", "/v2/data", "/v1", "/metrics", "/reload"] {
        assert_eq!(server.get(path).status, 404, "{path}");
    }
}

/// A path isn't normalized, because the response would then be for a different path than
/// the one requested.
#[test]
fn a_path_is_not_cleaned() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    for path in [
        "/v1/data/app/allow/",
        "/v1/data//app/allow",
        "/v1/data/app/x/../allow",
        "/v1/data/app/%2e%2e/allow",
    ] {
        let answer = server.get(path);
        // A percent-encoded dot is part of an ordinary name, and no rule has that name.
        let expected = if path.contains('%') {
            "{}\n"
        } else {
            "invalid_parameter"
        };
        assert!(answer.body.contains(expected), "{path}: {}", answer.body);
        assert!(!answer.body.contains("result\""), "{path}: {}", answer.body);
    }
}

#[test]
fn a_name_that_is_not_ours_is_refused() {
    let server = Server::start(&folder_with(ALLOWS), &["--allowed-host", "opa.example"]);
    let ask = |head: &str| {
        let mut stream = server.connect();
        let text = format!("GET /v1/data/app/allow HTTP/1.1\r\n{head}\r\n");
        exchange(&mut stream, text.as_bytes())
            .expect("an answer")
            .status
    };
    for (head, status) in [
        ("Host: opa.example:8181\r\n", 200),
        ("Host: LOCALHOST\r\n", 200),
        ("Host: 10.0.0.1\r\n", 200),
        ("Host: [::1]:8181\r\n", 200),
        ("Host: rebound.example\r\n", 421),
        ("Host: opa.example.\r\n", 421),
        ("Host:\r\n", 421),
        ("", 400),
        ("Host: localhost\r\nHost: localhost\r\n", 400),
        ("Host: a@localhost\r\n", 400),
    ] {
        assert_eq!(ask(head), status, "{head:?}");
    }
    let answer = exchange(
        &mut connect(server.admin),
        b"POST /reload HTTP/1.1\r\nHost: rebound.example\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(answer.expect("an answer").status, 421);
}

/// Requests that a proxy in front of the server could interpret differently.
#[test]
fn an_ambiguous_request_is_refused() {
    let server = Server::start(&folder_with(ALLOWS), &["--query-api=on"]);
    let head = "Host: localhost\r\n\r\n";
    let fragment = format!("GET /v1/data/app/allow#x HTTP/1.1\r\n{head}");
    let good = format!("GET /v1/data/app/allow?x=%23 HTTP/1.1\r\nX: #\r\n{head}");
    let with_body = message(
        "POST",
        "/v1/data/app/allow",
        &[],
        b"{\"input\":{\"#\":\"#\"}}",
    );
    let mut stream = server.connect();
    for message in [good.as_bytes(), &with_body, good.as_bytes()] {
        let answer = exchange(&mut stream, message).expect("an answer");
        assert_eq!((answer.status, &*answer.body), (200, ALLOWED));
    }
    let answer = exchange(&mut stream, fragment.as_bytes()).expect("an answer");
    assert_eq!(answer.status, 400);
    // A request that arrives byte by byte is interpreted in the same way.
    let mut stream = server.connect();
    for byte in good.as_bytes() {
        stream.write_all(&[*byte]).expect("a byte");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        read_answer(&mut stream, false).expect("an answer").status,
        200
    );
    // The rest of an unneeded body isn't read as the next request line.
    let mut stream = server.connect();
    let unread = |headers: &[(&str, &str)]| message("GET", "/health", headers, b"#");
    let whole = unread(&[("Content-Length", "1")]);
    for (message, status) in [(&whole[..], 200), (&whole, 200), (fragment.as_bytes(), 400)] {
        let answer = exchange(&mut stream, message).expect("an answer");
        assert_eq!(answer.status, status);
    }
    // If the body is incomplete, the end of the request is unknown, so the connection is
    // closed. It's also closed after `Expect: 100-continue`, because the client may never
    // send the body.
    for headers in [
        &[("Content-Length", "2")][..],
        &[("Content-Length", "1"), ("Expect", "100-continue")],
    ] {
        let answer = exchange(&mut server.connect(), &unread(headers)).expect("an answer");
        assert_eq!(
            (answer.status, answer.header("connection")),
            (200, Some("close"))
        );
    }
    // The fragment is also detected if the request arrives in parts after an empty line.
    let mut stream = server.connect();
    for part in [
        "\r\n",
        "GET /v1/data/app/al",
        "low#",
        &format!(" HTTP/1.1\r\n{head}"),
    ] {
        stream.write_all(part.as_bytes()).expect("a part");
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        read_answer(&mut stream, false).expect("an answer").status,
        400
    );

    for codings in [
        "gzip, chunked",
        "chunked, chunked",
        "chunked\r\nTransfer-Encoding: chunked",
    ] {
        let message = format!(
            "POST /v1/data/app/allow HTTP/1.1\r\nTransfer-Encoding: {codings}\r\nHost: localhost\r\n\r\n0\r\n\r\n"
        );
        let answer = exchange(&mut server.connect(), message.as_bytes()).expect("an answer");
        assert_eq!(answer.status, 501, "{codings}");
        assert_eq!(answer.header("connection"), Some("close"));
    }
    for path in ["/v1/data/app/allow?input=1&input=2", "/v1/query?q=1&x&q=2"] {
        assert_eq!(server.get(path).status, 400, "{path}");
    }
}

#[test]
fn a_web_page_is_refused() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    for origin in ["https://example.com", "null", "http://localhost"] {
        let answer = server.post(
            "/v1/data/app/allow",
            &[JSON, ("Origin", origin)],
            EMPTY.as_bytes(),
        );
        assert_eq!(answer.status, 403, "{origin}");
        assert!(!answer.body.contains("result\""));
    }
    // A browser can request an image for a page without sending an `Origin`.
    for site in ["cross-site", "same-site", "", "Same-Origin"] {
        for path in ["/v1/data/app/allow", "/health", "/none"] {
            for address in [server.address, server.admin] {
                let answer = server.ask(address, "GET", path, &[("Sec-Fetch-Site", site)]);
                assert_eq!(answer.status, 403, "{site} {path}");
            }
        }
    }
    for site in ["none", "same-origin"] {
        let answer = server.ask(
            server.address,
            "GET",
            "/health",
            &[("Sec-Fetch-Site", site)],
        );
        assert_eq!(answer.status, 200, "{site}");
    }
}

/// Two servers in a chain must agree on where a request ends. If a request has both a
/// length and chunks, the chunks take precedence, and nothing after them is read
/// (RFC 9112, section 6.1).
#[test]
fn a_request_with_two_lengths_ends_the_connection() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    let line = "POST /v1/data/app/allow HTTP/1.1\r\nHost: localhost\r\n";
    for head in [
        "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{} ",
        "Content-Length: +2\r\n\r\n{}",
        "Transfer-Encoding: gzip, chunked, gzip\r\n\r\n",
    ] {
        let mut stream = server.connect();
        stream
            .write_all(format!("{line}{head}").as_bytes())
            .expect("the request");
        let next = message("GET", "/v1/data/app/allow", &[], b"");
        let _ = stream.write_all(&next);
        let mut text = Vec::new();
        let _ = stream.read_to_end(&mut text);
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.starts_with("HTTP/1.1 400") && !text.contains("result\""),
            "{head:?}: {text}"
        );
        assert_eq!(text.matches("HTTP/1.1").count(), 1, "{text}");
    }
    for head in [
        "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
    ] {
        let mut stream = server.connect();
        let next = "GET /v1/data/app/allow HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let _ = stream.write_all(format!("{line}{head}{next}").as_bytes());
        let mut text = Vec::new();
        let _ = stream.read_to_end(&mut text);
        let text = String::from_utf8_lossy(&text);
        assert_eq!(text.matches("HTTP/1.1").count(), 1, "{text}");
    }
}

#[test]
fn each_listener_has_its_own_paths() {
    let server = Server::start(&folder_with(ALLOWS), &["--query-api=on"]);
    let ask = |method, path| server.ask(server.admin, method, path, &[]).status;
    assert_eq!(
        (
            ask("GET", "/metrics"),
            ask("POST", "/reload"),
            ask("GET", "/health")
        ),
        (200, 200, 200)
    );
    assert_eq!((ask("POST", "/metrics"), ask("GET", "/reload")), (405, 405));
    // The admin listener doesn't make decisions.
    assert_eq!(
        (
            ask("GET", "/v1/data/app/allow"),
            ask("GET", "/v1/query?q=true")
        ),
        (405, 404)
    );
    assert_eq!(
        (ask("POST", "/"), ask("POST", "/v0/data/app/allow")),
        (404, 404)
    );
    for (method, path) in [
        ("DELETE", "/v1/query"),
        ("GET", "/"),
        ("GET", "/v0/data/app/allow"),
        ("POST", "/health"),
    ] {
        let answer = server.send(method, path, &[], b"");
        assert!(
            answer.status == 405 && answer.header("allow").is_some(),
            "{method} {path}: {answer:?}"
        );
    }
}

#[test]
fn queries_are_off() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    for answer in [
        server.get("/v1/query?q=true"),
        server.post("/v1/query", &[JSON], b"{\"query\":\"true\"}"),
    ] {
        assert_eq!(answer.status, 403);
        assert!(answer.body.contains("query-api = on"), "{}", answer.body);
    }
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
}

/// `HEAD` is refused: its response has no body, so a client could miss that there's no
/// decision.
#[test]
fn head_is_no_decision() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    assert_eq!(
        server
            .ask(server.address, "HEAD", "/v1/data/app/allow", &[])
            .status,
        405
    );
}

/// As in OPA, a column counts characters, and a query has no file name.
#[test]
fn an_error_has_the_place_that_opa_gives() {
    let policy =
        "package app\nbad := x if { \"\u{e9}\u{1f600}\" != input.y; x := 1 / input.zero }\n";
    let policies = folder_with(policy);
    let arguments = ["--log-policy-errors", "--log-print", "--query-api=on"];
    let server = Server::start(&policies, &arguments);
    let answer =
        server.get("/v1/data/app/bad?strict-builtin-errors&input=%7B%22zero%22:0,%22y%22:1%7D");
    let name = policies
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a name");
    assert_eq!(answer.status, 500);
    for part in [
        format!("\"file\": \"{name}/a.rego\""),
        "\"row\": 2,".into(),
        "\"col\": 37\n".into(),
    ] {
        assert!(answer.body.contains(&part), "{part}: {}", answer.body);
    }
    let query = "/v1/query?q=x%20=%20%22%C3%A9%22%3B%20nothing(1)";
    let answer = server.get(query);
    for part in ["\"file\": \"\"", "\"row\": 1,", "\"col\": 10"] {
        assert!(
            answer.status == 400 && answer.body.contains(part),
            "{part}: {}",
            answer.body
        );
    }
    std::fs::write(
        policies.join("a.rego"),
        "package app\nx := [\"\u{e9}\", nothing(1)]",
    )
    .expect("a file");
    let answer = server.reload();
    assert!(
        answer.body.contains(&format!("{name}/a.rego:2:12: ")),
        "{}",
        answer.body
    );
    let printed = "package app\nallow if { \"\u{e9}\" == \"\u{e9}\"; print(1) }";
    std::fs::write(policies.join("a.rego"), printed).expect("a file");
    assert_eq!(server.reload().status, 200);
    server.decide(EMPTY);
    server.wait_for_log(&format!("location=\"{name}/a.rego:2:24\""));
}
