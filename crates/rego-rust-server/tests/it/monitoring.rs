//! `--metrics-listen`, which offers only the metrics and the health.

use std::net::SocketAddr;

use crate::support::{ALLOWS, Answer, Server, folder, folder_with, run};

const LISTEN: [&str; 2] = ["--metrics-listen", "127.0.0.1:0"];

fn start(policy: &str, more: &[&str]) -> (Server, SocketAddr) {
    let mut server = Server::start(&folder_with(policy), &[&LISTEN[..], more].concat());
    let address = server.logged_address("listening for metrics");
    (server, address)
}

/// Returns the exit codes of the health check for `live` and `ready`.
fn check(settings: &[&str]) -> [Option<i32>; 2] {
    ["live", "ready"].map(|what| {
        let all = [&["--health-check", what], settings].concat();
        run(&all, &[]).status.code()
    })
}

#[test]
fn it_has_metrics_and_health_and_nothing_else() {
    let (server, address) = start(
        ALLOWS,
        &["--query-api", "on", "--data-writes", "--policy-writes"],
    );
    let ask = |method: &str, path: &str| server.ask(address, method, path, &[]);
    let metrics = ask("GET", "/metrics");
    assert_eq!(metrics.status, 200);
    assert!(metrics.body.contains("rego_decisions_total"));
    let health = ask("GET", "/health");
    assert_eq!(health.status, 200);
    assert!(
        health.body.contains("\"policies\":{\"loaded_at\":"),
        "{}",
        health.body
    );
    // Each response closes its connection, so a client can't hold one of the
    // few places.
    assert_eq!(health.header("connection"), Some("close"));

    for path in [
        "/",
        "/health/ready",
        "/health/",
        "/metrics/",
        "/%6detrics",
        "/v1/data",
        "/v1/data/app/allow",
        "/v0/data/app/allow",
        "/v1/query?q=1",
        "/v1/policies",
        "/v1/policies/app.rego",
        "/v1/compile",
        "/v1/config",
        "/v1/status",
        "/access/v1/evaluation",
        "/reload",
    ] {
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            assert_eq!(ask(method, path).status, 404, "{method} {path}");
        }
    }
    for path in ["/metrics", "/health"] {
        for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            let answer = ask(method, path);
            assert_eq!(answer.status, 405, "{method} {path}");
            assert_eq!(answer.header("allow"), Some("GET"));
        }
    }
    assert_eq!(server.decide("{}").status, 200);
}

/// The message of `print` shows whether anything was evaluated.
#[test]
fn it_evaluates_nothing() {
    let policy = "package system
main := true
authz.allow if { print(\"evaluated\"); input.path != [\"none\"] }
health.live if { print(\"evaluated\") }
";
    let (server, address) = start(policy, &["--authorization", "basic", "--log-print"]);
    let statuses = ["/metrics", "/health", "/health/live", "/v1/data"]
        .map(|path| server.ask(address, "GET", path, &[]).status);
    assert_eq!(statuses, [200, 200, 404, 404]);
    assert!(!server.log().contains("evaluated"));
    // The admin listener does evaluate the policy that authorizes requests.
    server.ask(server.admin, "GET", "/metrics", &[]);
    server.wait_for_log("evaluated");
}

#[test]
fn a_web_page_cannot_use_it() {
    let (server, address) = start(ALLOWS, &[]);
    let ask =
        |headers: &[(&str, &str)]| -> Answer { server.ask(address, "GET", "/metrics", headers) };
    assert_eq!(ask(&[("Origin", "http://page.invalid")]).status, 403);
    assert_eq!(ask(&[("Sec-Fetch-Site", "cross-site")]).status, 403);
}

/// The health check uses only the metrics listener, even if there are other
/// listeners.
#[test]
fn the_health_check_asks_it() {
    let (server, address) = start(ALLOWS, &[]);
    let at = address.to_string();
    // Nothing listens on the other addresses.
    let settings = [
        "--listen=127.0.0.1:1",
        "--admin-listen=127.0.0.1:2",
        "--metrics-listen",
        &at,
    ];
    assert_eq!(check(&settings), [Some(0), Some(0)]);
    drop(server);
    assert_eq!(check(&settings), [Some(1), Some(1)]);
}

/// Without its bundle, the server can't make decisions, but the process is
/// healthy.
#[test]
fn it_is_live_and_not_ready_without_a_bundle() {
    let folder = folder();
    let nobody = [
        "--bundle-service=http://127.0.0.1:9",
        "--bundle-download=app=app.tar.gz",
    ];
    let mut server = Server::start(&folder, &[&LISTEN[..], &nobody].concat());
    let address = server.logged_address("listening for metrics");
    let health = server.ask(address, "GET", "/health", &[]);
    assert_eq!(health.status, 503);
    assert!(
        health.body.contains("\"app\":{\"active\":false"),
        "{}",
        health.body
    );
    assert_eq!(server.ask(address, "GET", "/metrics", &[]).status, 200);
    let at = address.to_string();
    assert_eq!(check(&["--metrics-listen", &at]), [Some(0), Some(1)]);
}

/// Other machines can reach the metrics listener without an additional setting.
#[test]
fn it_listens_on_all_addresses() {
    let folder = folder_with(ALLOWS);
    let mut server = Server::start_by_environment(&[
        ("REGO_SERVER_POLICIES", folder.to_str().expect("a name")),
        ("REGO_SERVER_LISTEN", "127.0.0.1:0"),
        ("REGO_SERVER_METRICS_LISTEN", "0.0.0.0:0"),
    ]);
    let all = server.logged_address("listening for metrics");
    let address = SocketAddr::from(([127, 0, 0, 1], all.port()));
    assert_eq!(server.ask(address, "GET", "/metrics", &[]).status, 200);
    let all = all.to_string();
    assert_eq!(check(&["--metrics-listen", &all]), [Some(0), Some(0)]);
}
