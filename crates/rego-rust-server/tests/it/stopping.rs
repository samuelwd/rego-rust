//! Stopping the server, and what the log contains.

use std::net::TcpStream;

use crate::support::{
    ALLOWED, ALLOWS, EMPTY, PATIENT, PRINTS, SLOW, Server, exchange, folder, folder_with, message,
    until, with_n,
};

#[test]
fn requests_that_run_are_finished() {
    let arguments = [
        &["--threads", "1", "--shutdown-timeout", "60", PRINTS][..],
        &PATIENT,
    ]
    .concat();
    let mut server = Server::start(&folder_with(SLOW), &arguments);
    let mut idle = server.connect();
    let entry = message("GET", "/v1/data/none", &[], b"");
    assert_eq!(exchange(&mut idle, &entry).expect("an answer").status, 200);
    let mut running = server.connect();
    let slow = with_n(1500);
    let client = std::thread::spawn(move || {
        exchange(
            &mut running,
            &message("POST", "/v1/data/app/allow", &[], slow.as_bytes()),
        )
    });
    server.wait_until_begun(1);
    server.signal("TERM");
    server.wait_for_log("stopping");
    let ready = || server.ask(server.admin, "GET", "/health", &[]);
    let stopping = until("503", || {
        Some(ready()).filter(|answer| answer.status == 503)
    });
    assert!(stopping.body.contains("the server is stopping"));
    until("no new connections", || {
        TcpStream::connect(server.address).err()
    });
    assert!(!client.is_finished(), "the slow request was too quick");
    // Idle connections are closed at once.
    assert!(exchange(&mut idle, &entry).is_err());
    let answer = client.join().expect("the client").expect("an answer");
    assert_eq!(answer.body, ALLOWED);
    assert!(server.end().success());
}

/// The delay gives a load balancer time to notice that the server isn't ready.
#[test]
fn new_connections_are_accepted_during_the_delay() {
    let mut server = Server::start(&folder_with(ALLOWS), &["--shutdown-delay", "600"]);
    server.signal("TERM");
    server.wait_for_log("stopping");
    for address in [server.address, server.admin] {
        assert_eq!(server.ask(address, "GET", "/health", &[]).status, 503);
    }
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
    assert!(server.runs());
    // A second signal ends the delay early.
    server.signal("TERM");
    assert!(server.end().success());
}

/// During the shutdown delay, the server closes each connection after its next
/// response so clients can reconnect elsewhere.
#[test]
fn open_connections_end_with_the_next_response_during_the_delay() {
    let arguments = ["--shutdown-delay", "600"];
    let mut server = Server::start(&folder_with(ALLOWS), &arguments);
    let asked = [
        (
            message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes()),
            200,
        ),
        (message("GET", "/v1/data/none", &[], b""), 200),
        (message("POST", "/v1/data/app/allow", &[], b"{"), 400),
        (message("PUT", "/v1/data/x", &[], b"1"), 403),
        (message("GET", "/none", &[], b""), 404),
    ];
    let mut open: Vec<TcpStream> = asked.iter().map(|_| server.connect()).collect();
    for (stream, (request, status)) in open.iter_mut().zip(&asked) {
        let answer = exchange(stream, request).expect("an answer");
        assert_eq!(answer.status, *status);
        assert_eq!(answer.header("connection"), None);
    }
    server.signal("TERM");
    server.wait_for_log("stopping");
    for (stream, (request, status)) in open.iter_mut().zip(&asked) {
        let answer = exchange(stream, request).expect("an answer");
        assert_eq!(answer.status, *status);
        assert_eq!(
            answer.header("connection"),
            Some("close"),
            "{}",
            answer.head
        );
        assert!(exchange(stream, request).is_err());
    }
    let health = server.ask(server.address, "GET", "/health", &[]);
    assert_eq!(
        (health.status, health.header("connection")),
        (503, Some("close"))
    );
    assert!(server.runs());
}

/// The server authenticates clients until it stops.
#[test]
fn a_server_that_stops_asks_for_the_token_still() {
    let file = folder().join("tokens");
    std::fs::write(&file, "one 0123456789abcdef0123456789abcdef").expect("a file");
    let file = file.to_str().expect("a name");
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--shutdown-delay", "600", "--tokens", file],
    );
    server.signal("TERM");
    server.wait_for_log("stopping");
    let refused = server.decide(EMPTY);
    assert_eq!(
        (refused.status, refused.header("connection")),
        (401, Some("close"))
    );
}

#[test]
fn a_request_that_takes_too_long_does_not_hold_the_server() {
    let arguments = [
        &["--threads", "1", "--shutdown-timeout", "1", PRINTS][..],
        &PATIENT,
    ]
    .concat();
    let mut server = Server::start(&folder_with(SLOW), &arguments);
    let mut stream = server.connect();
    let slow = with_n(4000);
    let client = std::thread::spawn(move || {
        exchange(
            &mut stream,
            &message("POST", "/v1/data/app/allow", &[], slow.as_bytes()),
        )
    });
    server.wait_until_begun(1);
    server.signal("TERM");
    assert!(server.end().success());
    server.wait_for_log("open connections are closed connections=1");
    // The client gets no response, so it can't mistake one for a decision.
    assert!(client.join().expect("the client").is_err());
}

#[test]
fn the_log_has_nothing_of_a_request_or_policy() {
    let server = Server::start(&folder_with(SLOW), &["--budget=1000", "--query-api=on"]);
    server.decide("{\"input\":{\"n\":\"secret-value\"}}");
    assert_eq!(server.decide(&with_n(500)).status, 500);
    server.decide("{\"secret-value\"");
    server.get("/v1/data/secret/value?secret-value=1");
    server.get("/v1/query?q=secret_value");
    let log = server.log();
    // The four lines report that the policies are loaded, the memory for long calls,
    // and the two addresses. A FIPS build has one more, which names its module.
    let lines = 4 + usize::from(cfg!(feature = "fips-aws-lc"));
    assert_eq!(log.lines().count(), lines, "{log}");
    assert!(!log.contains("secret"), "{log}");
}
