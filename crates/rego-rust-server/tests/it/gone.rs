//! What a client that doesn't wait for its answer leaves behind.

use std::io::Write as _;
use std::time::Duration;

use crate::support::{
    JSON, OPA_LOG, PATIENT, PRINTS, SLOW, Server, folder, folder_with, message, until, with_n,
};

/// One that nothing interrupts, for a long text.
const SEARCH: &str = r#"package app

default allow := false

allow if regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.text)

found := is_found if {
	print("begins")
	is_found := regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.text)
}
"#;

const THREADS: [&str; 2] = ["--threads", "2"];

/// The time that an evaluation has is far longer than this waits.
#[test]
fn an_evaluation_ends_when_its_client_has_gone() {
    let server = Server::start(
        &folder_with(SLOW),
        &[&PATIENT[..], &THREADS, &OPA_LOG, &[PRINTS]].concat(),
    );
    let slow = message(
        "POST",
        "/v1/data/app/allow",
        &[JSON],
        with_n(1_000_000).as_bytes(),
    );
    let mut clients: Vec<_> = (0..2).map(|_| server.connect()).collect();
    for client in &mut clients {
        client.write_all(&slow).expect("a request");
    }
    server.wait_until_begun(2);
    drop(clients);
    assert_eq!(server.decide(&with_n(1)).status, 200);
    // The log has these too, though nobody has got them.
    let lines = server.decisions(3);
    let ended = lines.iter().filter(|line| line.contains("cancelled"));
    assert_eq!(ended.count(), 2, "{lines:?}");
    assert!(
        lines.iter().all(|line| line.contains("\"input\"")),
        "{lines:?}"
    );
}

/// Calls that nobody waits for any more count for the client that has left them.
#[test]
fn a_client_does_not_fill_the_engine_with_calls() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let tokens = ["--tokens", file.to_str().expect("a name")];
    let server = Server::start(
        &folder_with(SEARCH),
        &[&PATIENT[..], &THREADS, &tokens, &[PRINTS]].concat(),
    );
    // A search remembers what it has seen, so the text never repeats itself.
    let mut last = 7_u32;
    let bits: String = (0..1 << 20)
        .map(|_| {
            last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if last >> 31 == 0 { '0' } else { '1' }
        })
        .collect();
    let body = |length: usize| format!("{{\"input\":{{\"text\":\"{}\"}}}}", &bits[..length]);
    let ask = |token: &str, length: usize| {
        let authorization = format!("Bearer {token}");
        let headers = [JSON, ("Authorization", &*authorization)];
        server.post("/v1/data/app/found", &headers, body(length).as_bytes())
    };
    // The pattern is compiled, and kept.
    assert_eq!(ask(one, 20_000).status, 200);
    let authorization = format!("Bearer {one}");
    let headers = [JSON, ("Authorization", &*authorization)];
    let long = message(
        "POST",
        "/v1/data/app/found",
        &headers,
        body(1 << 20).as_bytes(),
    );
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    // The first evaluation was the one above.
    for call in 2..16.max(cores * 4) + 6 {
        let mut client = server.connect();
        client.write_all(&long).expect("a request");
        server.wait_until_begun(call);
        // From the message to the search it takes no time.
        std::thread::sleep(Duration::from_millis(50));
    }
    let busy = until("its share", || {
        let answer = ask(one, 20_000);
        (answer.status == 503).then_some(answer)
    });
    assert!(busy.body.contains("engine_busy"), "{}", busy.body);
    assert_eq!(busy.header("retry-after"), Some("1"));
    let answer = ask(other, 20_000);
    assert_eq!(
        (answer.status, &*answer.body),
        (200, "{\"result\":false}\n")
    );
}
