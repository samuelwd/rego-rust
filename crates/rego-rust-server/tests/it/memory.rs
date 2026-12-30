//! Measures the memory of a server whose clients all use as much as they can. The
//! result is used in `docs/server.md`. This is a measurement, so it doesn't run with
//! the other tests:
//!
//! ```sh
//! cargo test --release --locked -p rego-rust-server memory -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::support::{Server, folder_with, message, read_answer};

/// The defaults of `--request-bytes` and `--response-bytes`.
const MOST: usize = 4 << 20;
const CONNECTIONS: usize = 256;

/// Builds as many values as `--evaluation-bytes` allows.
const POLICY: &str = "package app
given := input.given
many := count([[x, y] | some x in numbers.range(1, 1000000); some y in numbers.range(1, 1000000)])
";

/// Builds a document that repeats `piece` until the size limit is reached.
fn filled(start: &str, piece: impl Fn(usize) -> String, end: &str) -> String {
    let mut text = start.to_owned();
    for number in 0.. {
        let piece = piece(number);
        if text.len() + piece.len() + end.len() > MOST {
            break;
        }
        text += &piece;
    }
    text + end
}

/// Requests that need much memory to parse, evaluate, or answer. Each has a name, a
/// path, a content type, and a body.
fn requests() -> [(&'static str, &'static str, &'static str, String); 5] {
    let json = "application/json";
    let large = "a".repeat(MOST - 100);
    [
        (
            "small values",
            "/v1/data/app/many",
            json,
            filled("{\"input\":[", |_| "[],".into(), "[]]}"),
        ),
        (
            "small members",
            "/v1/data/app/many",
            json,
            filled("{\"input\":{", |at| format!("\"{at}\":0,"), "\"\":0}}"),
        ),
        (
            "yaml",
            "/v1/data/app/many",
            "application/yaml",
            filled("input:\n", |_| "- -\n".into(), ""),
        ),
        ("evaluation", "/v1/data/app/many", json, "{}".into()),
        (
            "response",
            "/v1/data/app/given",
            json,
            format!("{{\"input\":{{\"given\":\"{large}\"}}}}"),
        ),
    ]
}

#[test]
#[ignore = "a measurement, for a release build on a quiet machine"]
fn the_memory_of_the_worst_clients() {
    let requests = requests();
    // Measures each kind of request separately, and then all of them together.
    let kinds: Vec<_> = requests.chunks(1).chain([&requests[..]]).collect();
    for kinds in kinds {
        let server = Server::start(&folder_with(POLICY), &["--connections-per-address", "256"]);
        let before = server.peak_memory();
        let names: Vec<&str> = kinds.iter().map(|kind| kind.0).collect();
        let start = Instant::now();
        let filler = "a".repeat(50_000);
        let mut held: Vec<TcpStream> = Vec::new();
        std::thread::scope(|scope| {
            let clients: Vec<_> = (0..CONNECTIONS)
                .map(|number| {
                    let (_, path, kind, body) = &kinds[number % kinds.len()];
                    let (server, filler) = (&server, &filler);
                    scope.spawn(move || {
                        let headers = [("Content-Type", *kind), ("X-Large", filler.as_str())];
                        let text = message("POST", path, &headers, body.as_bytes());
                        let mut stream = server.connect();
                        // If the server has no memory for the body, it responds
                        // before everything is sent.
                        let _ = stream.write_all(&text[..text.len() - 1]);
                        (stream, text[text.len() - 1])
                    })
                })
                .collect();
            for client in clients {
                let (mut stream, last) = client.join().expect("a client");
                let _ = stream.write_all(&[last]);
                held.push(stream);
            }
        });
        std::thread::sleep(Duration::from_secs(5));
        let mut statuses = BTreeMap::new();
        for stream in &mut held {
            let status = read_answer(stream, false).map_or(0, |answer| answer.status);
            *statuses.entry(status).or_insert(0) += 1;
        }
        let peak = server.peak_memory();
        println!(
            "{names:?}: {before} MiB, {peak} at most, {statuses:?} in {:?}",
            start.elapsed()
        );
    }
}
