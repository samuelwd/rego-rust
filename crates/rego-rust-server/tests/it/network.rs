//! A policy can't use the network or read runtime information unless the settings
//! allow it.

use std::fs::write;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;

use crate::support::{Server, folder, folder_with};

const POLICY: &str = "package app
status := http.send({\"method\": \"GET\", \"url\": input.url, \"raise_error\": false}).status_code
runtime := opa.runtime()
found := net.lookup_ip_addr(\"localhost\")
";

#[test]
fn a_policy_reaches_and_learns_nothing_by_default() {
    let server = Server::start(
        &folder_with("package app\nallow := true\n"),
        &["--query-api", "on"],
    );
    // `POLICY` can't be loaded without these functions, so each one is tried in a
    // query.
    for query in [
        "opa.runtime()",
        "http.send({\"method\":\"GET\",\"url\":\"http://127.0.0.1:1\"})",
        "net.lookup_ip_addr(\"localhost\")",
    ] {
        let body = format!("{{\"query\":\"x := {}\"}}", query.replace('"', "\\\""));
        let answer = server.post("/v1/query", &[], body.as_bytes());
        let has_nothing =
            answer.status != 200 || answer.body.contains("\"x\":{}") || answer.body == "{}\n";
        assert!(has_nothing, "{query}: {}", answer.body);
    }
}

#[test]
fn a_host_that_is_named_is_reached() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a connection");
            let mut head = [0; 4096];
            let _ = stream.read(&mut head);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        }
    });
    let runtime = folder().join("runtime.json");
    write(&runtime, "{\"config\":{\"labels\":{\"region\":\"eu\"}}}").expect("a file");
    let host = address.to_string();
    let named = [
        "--runtime",
        runtime.to_str().expect("a name"),
        "--network-host",
        &host,
        "--network-private",
        "127.0.0.0/8",
    ];
    let server = Server::start(&folder_with(POLICY), &named);
    let ask = |port: u16| {
        let body = format!("{{\"input\":{{\"url\":\"http://127.0.0.1:{port}/\"}}}}");
        server
            .post("/v1/data/app/status", &[], body.as_bytes())
            .body
    };
    assert_eq!(ask(address.port()), "{\"result\":204}\n");
    assert_ne!(ask(address.port() ^ 1), "{\"result\":204}\n");
    assert!(
        server
            .get("/v1/data/app/runtime")
            .body
            .contains("\"region\":\"eu\"")
    );
}
