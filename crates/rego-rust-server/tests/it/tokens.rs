//! Authentication with bearer tokens.

use std::fs::write;

use crate::support::{ALLOWS, EMPTY, OPA_LOG, Server, exchange, folder, folder_with, message, run};

const FIRST: &str = "first-0123456789abcdef0123456789abcdef";
const SECOND: &str = "second+/0123456789abcdef0123456789abcdef==";

fn decide(server: &Server, authorization: &[&str]) -> crate::support::Answer {
    let headers: Vec<_> = authorization
        .iter()
        .map(|value| ("Authorization", *value))
        .collect();
    server.post("/v1/data/app/allow", &headers, EMPTY.as_bytes())
}

#[test]
fn only_a_client_with_a_token_is_answered() {
    let file = folder().join("tokens");
    write(
        &file,
        format!("# Old and new\n\napp {FIRST}\r\n app\t{SECOND} \n"),
    )
    .expect("a file");
    let name = file.to_str().expect("a name");
    let server = Server::start(
        &folder_with(ALLOWS),
        &[&["--tokens", name][..], &OPA_LOG].concat(),
    );
    let bearer = |token: &str| format!("Bearer {token}");
    for good in [bearer(FIRST), bearer(SECOND), format!("bearer  {FIRST}")] {
        assert!(
            decide(&server, &[&good]).body.contains("\"result\":true"),
            "{good}"
        );
    }
    let (first, second) = (bearer(FIRST), bearer(SECOND));
    let longer = format!("{first}0");
    for bad in [
        &[][..],
        &[""],
        &["Bearer"],
        &["Bearer "],
        &[&longer],
        &[&first[..first.len() - 1]],
        &[FIRST],
        &["Bearer app"],
        &["Basic YXBwOmFwcA=="],
        &[&format!("Basic {FIRST}")],
        // With two tokens, it's unclear which one is meant.
        &[&first, &second],
    ] {
        let answer = decide(&server, bad);
        assert_eq!(
            (answer.status, answer.header("www-authenticate")),
            (401, Some("Bearer")),
            "{bad:?}"
        );
        assert!(answer.header("decision-id").is_none() && !answer.body.contains("result"));
    }
    assert_eq!(server.get("/v1/data").status, 401);
    assert_eq!(
        server
            .send("GET", "/v1/data", &[("Authorization", &first)], b"")
            .status,
        200
    );
    assert_eq!(server.get("/health").status, 200);
    assert_eq!(server.metric("rego_http_responses_total{code=\"401\"}"), 12);
    assert_eq!(server.metric("rego_decisions_total{result=\"defined\"}"), 4);
    server.wait_for_log("a client without a valid token was refused");
    assert!(
        server.decisions(4)[0].contains("\"app\""),
        "{:?}",
        server.decisions(4)
    );
    // After a reload, the removed token is refused, also on open connections.
    let ask = |token: &str| message("GET", "/v1/data", &[("Authorization", token)], b"");
    let mut open = server.connect();
    assert_eq!(
        exchange(&mut open, &ask(&first)).expect("an answer").status,
        200
    );
    write(&file, format!("app {SECOND}")).expect("a file");
    assert_eq!(server.reload().status, 200);
    assert_eq!(
        exchange(&mut open, &ask(&first)).expect("an answer").status,
        401
    );
    assert_eq!(decide(&server, &[&second]).status, 200);
    // A file without tokens is refused, and doesn't turn authentication off.
    for wrong in ["", "# none"] {
        write(&file, wrong).expect("a file");
        assert_eq!(server.reload().status, 500);
        assert_eq!(
            (
                decide(&server, &[&second]).status,
                decide(&server, &[]).status
            ),
            (200, 401)
        );
    }
    for token in [FIRST, SECOND] {
        assert!(!server.log().contains(&token[..12]), "{}", server.log());
        assert!(
            server
                .decisions(4)
                .iter()
                .all(|line| !line.contains(&token[..12]))
        );
    }
}

#[test]
fn the_body_is_not_awaited() {
    let file = folder().join("tokens");
    write(&file, format!("app {FIRST}")).expect("a file");
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--tokens", file.to_str().expect("a name")],
    );
    let mut message = message("POST", "/v1/data", &[], &[b' '; 1000]);
    message.truncate(message.len() - 1000);
    let answer = exchange(&mut server.connect(), &message).expect("an answer");
    assert_eq!(
        (answer.status, answer.header("connection")),
        (401, Some("close"))
    );
}

#[test]
fn a_token_file_that_is_wrong_is_not_quoted() {
    let policies = folder_with(ALLOWS);
    let file = folder().join("tokens");
    for (text, reason) in [
        (String::new(), "there's no token"),
        (FIRST.to_owned(), "line 1: a line must have"),
        (format!("app {FIRST} more"), "line 1: a line must have"),
        ("app\nsecret 0123456789".into(), "line 1: a line must have"),
        (
            "app secret-0123456789".into(),
            "line 1: the token is shorter",
        ),
        (
            format!("app {FIRST}\napp {FIRST},"),
            "line 2: the token has a character",
        ),
        (
            format!("app {FIRST}\n\nother {FIRST}"),
            "line 3: the token is there twice",
        ),
    ] {
        write(&file, &text).expect("a file");
        let names = [
            policies.to_str().expect("a name"),
            file.to_str().expect("a name"),
        ];
        let output = run(
            &[
                "--policies",
                names[0],
                "--tokens",
                names[1],
                "--listen",
                "127.0.0.1:0",
            ],
            &[],
        );
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{log}");
        assert!(log.contains(reason) && !log.contains("0123456789"), "{log}");
    }
}

/// A user may write the secret itself in the setting that expects its file
/// name.
#[test]
fn a_secret_in_place_of_its_file_is_not_quoted() {
    let policies = folder_with(ALLOWS);
    let policies = ["--policies", policies.to_str().expect("a name")];
    for (setting, others) in [("tokens", &[][..]), ("tls-key", &["--tls-cert=/none"])] {
        let own = format!("--{setting}={FIRST}");
        let output = run(&[&policies[..], &[&own], others].concat(), &[]);
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(1));
        assert!(error.contains(setting) && !error.contains(FIRST), "{error}");
    }
}
