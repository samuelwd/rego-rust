//! Clients that are slow, send large requests, or open many connections.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::support::{
    ALLOWED, ALLOWS, EMPTY, JSON, Over, PATIENCE, PATIENT, PROGRAM, SLOW, Server, connect,
    exchange, folder, folder_with, message, read_answer, run, until, with_n,
};

/// Reads until the connection ends, including by a reset.
fn rest(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn slow_headers_end_the_connection() {
    let server = Server::start(&folder_with(ALLOWS), &["--header-timeout", "1"]);
    let start = Instant::now();
    let mut stream = server.connect();
    stream
        .write_all(b"POST /v1/data HTTP/1.1\r\nX-Slow: ")
        .expect("the start");
    // Sending one byte at a time doesn't extend the time limit.
    while stream.write_all(b"a").is_ok() {
        assert!(start.elapsed() < PATIENCE, "the server waits");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!rest(&mut stream).starts_with("HTTP/1.1 200"));
    // An idle connection ends too.
    assert!(!rest(&mut server.connect()).starts_with("HTTP/1.1 200"));
    assert!(start.elapsed() < PATIENCE, "the server waits");
}

#[test]
fn a_slow_body_has_status_408() {
    let server = Server::start(&folder_with(ALLOWS), &["--body-timeout", "1"]);
    let mut stream = server.connect();
    let head = "POST /v1/data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{\"input\"";
    let answer = exchange(&mut stream, head.as_bytes()).expect("an answer");
    assert_eq!(
        (answer.status, answer.header("connection")),
        (408, Some("close"))
    );
    assert_eq!(rest(&mut stream), "");
}

#[test]
fn a_large_body_has_status_400_before_it_is_read() {
    let server = Server::start(&folder_with(ALLOWS), &["--request-bytes", "1000"]);
    // The length in the header is over the limit, so the request is refused before any of
    // the body is sent.
    let mut stream = server.connect();
    let head = "POST /v1/data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1001\r\n\r\n";
    assert_eq!(
        exchange(&mut stream, head.as_bytes())
            .expect("an answer")
            .status,
        400
    );
    // Without a length, the request is refused once the chunks exceed the limit.
    let chunk = format!("384\r\n{}\r\n", " ".repeat(900));
    let head =
        "POST /v1/data/app/allow HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    let answer = exchange(
        &mut server.connect(),
        format!("{head}{chunk}{chunk}").as_bytes(),
    )
    .expect("an answer");
    assert_eq!(
        (answer.status, answer.header("connection")),
        (400, Some("close"))
    );
    // A body of exactly the limit, in two chunks, is accepted.
    let body = "{\"input\":{}}";
    let body = format!("{body}{}", " ".repeat(1000 - body.len()));
    let (first, second) = body.split_at(500);
    let chunks = format!("{head}1f4\r\n{first}\r\n1f4\r\n{second}\r\n0\r\n\r\n");
    let answer = exchange(&mut server.connect(), chunks.as_bytes()).expect("an answer");
    assert!(answer.status == 200 && answer.body == ALLOWED, "{answer:?}");
}

#[test]
fn large_headers_are_refused() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    let mut stream = server.connect();
    let message = message(
        "POST",
        "/v1/data",
        &[("X-Large", &"a".repeat(200_000))],
        b"",
    );
    // The server may stop reading before everything is sent.
    let _ = stream.write_all(&message);
    assert!(!rest(&mut stream).starts_with("HTTP/1.1 200"));
    assert_eq!(server.decide(EMPTY).status, 200);
}

/// Hyper reads each chunk into 8 KB or more. A chunk of a single byte must not keep that
/// memory.
#[test]
fn a_body_in_small_pieces_takes_no_more_memory() {
    // A slow machine needs more than the usual 10 seconds for a million chunks.
    let server = Server::start(&folder_with(ALLOWS), &["--body-timeout=600"]);
    let before = server.peak_memory();
    let head = "POST /v1/data HTTP/1.1\r\nHost: localhost\r\n";
    let chunks = format!(
        "{head}Transfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n",
        "1\r\n \r\n".repeat(1_000_000)
    );
    let start = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let answer = exchange(&mut server.connect(), chunks.as_bytes());
                assert_eq!(answer.expect("an answer to a million chunks").status, 200);
            });
        }
        // Sends each byte with a write of its own, so that the server reads few bytes at a
        // time.
        for _ in 0..8 {
            scope.spawn(|| {
                let mut stream = server.connect();
                stream.set_nodelay(true).expect("no delay");
                stream
                    .write_all(format!("{head}Content-Length: 1000000\r\n\r\n").as_bytes())
                    .expect("the start");
                for _ in 0..20_000 {
                    if start.elapsed() > Duration::from_secs(8) || stream.write_all(b" ").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            });
        }
    });
    let after = server.peak_memory();
    // Each connection may take 1 MB for its body, and the memory for growing the buffer.
    assert!(after < before + 48, "{before} to {after} MiB");
}

#[test]
fn a_known_client_keeps_its_place() {
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--connections=3", "--connections-per-address=3"],
    );
    let entry = message("GET", "/v1/data/app/allow", &[], b"");
    let mut open: Vec<TcpStream> = (0..3).map(|_| server.connect()).collect();
    for stream in &mut open {
        assert_eq!(exchange(stream, &entry).expect("an answer").status, 200);
    }
    assert_eq!(rest(&mut server.connect()), "");
    assert_eq!(server.metric("rego_refused_connections_total"), 1);
    // The open connections continue, and a new connection can take the place of one that
    // ends.
    assert_eq!(
        exchange(&mut open[0], &entry).expect("an answer").status,
        200
    );
    open.pop();
    until("a free place", || {
        exchange(&mut server.connect(), &entry).ok()
    });
}

/// If the limit on open files were lower than the server needs, connections would be refused
/// and reloads couldn't read files.
#[test]
fn the_connections_fit_the_limit_on_open_files() {
    let policies = folder_with(ALLOWS);
    let start = |connections: &str| {
        std::process::Command::new("sh")
            .args(["-c", "ulimit -n 250 && exec \"$@\"", "sh", PROGRAM])
            .args(["--listen", "127.0.0.1:0", "--connections", connections])
            .args(["--policies", policies.to_str().expect("a name")])
            .output()
            .expect("the program runs")
    };
    let refused = start("101");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{error}");
    assert!(
        error.contains("connections = 101 needs a limit of 251 open files, and it's 250"),
        "{error}"
    );
    // With enough open files, the server starts to load, and fails at the invalid policy.
    std::fs::write(policies.join("b.rego"), "x").expect("a file");
    let refused = start("100");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("b.rego"), "{error}");
}

/// Connections without a request, or without authentication, don't keep others out.
#[test]
fn strangers_make_room() {
    let token = "0123456789abcdef0123456789abcdef";
    let file = folder().join("tokens");
    std::fs::write(&file, format!("app {token}")).expect("a file");
    let tokens = ["--tokens", file.to_str().expect("a name")];
    let server = Server::start(
        &folder_with(ALLOWS),
        &[&tokens[..], &["--connections", "8"]].concat(),
    );
    let authorization = format!("Bearer {token}");
    let message = message(
        "POST",
        "/v1/data/app/allow",
        &[("Authorization", &authorization)],
        b"{}",
    );
    let mut known = server.connect();
    assert_eq!(
        exchange(&mut known, &message).expect("an answer").status,
        200
    );
    let _idle: Vec<TcpStream> = (0..20).map(|_| server.connect()).collect();
    assert_eq!(
        exchange(&mut server.connect(), &message)
            .expect("an answer")
            .status,
        200
    );
    assert_eq!(
        exchange(&mut known, &message).expect("an answer").status,
        200
    );
    server.wait_for_log("too many connections are open");
    // The admin listener has few places, and idle connections must not take them all.
    // Otherwise the health check would fail and an orchestrator would restart the server.
    let _idle: Vec<TcpStream> = (0..40).map(|_| connect(server.admin)).collect();
    let check = run(
        &[
            "--health-check=ready",
            "--admin-listen",
            &server.admin.to_string(),
        ],
        &[],
    );
    assert!(check.status.success(), "{check:?}");
}

#[test]
fn an_address_has_a_limit_of_its_own() {
    let server = Server::start(&folder_with(ALLOWS), &["--connections-per-address", "2"]);
    let entry = message("GET", "/v1/data/app/allow", &[], b"");
    let mut open: Vec<TcpStream> = (0..2).map(|_| server.connect()).collect();
    assert_eq!(
        exchange(&mut open[1], &entry).expect("an answer").status,
        200
    );
    // The first connection hasn't sent a request, so it's displaced.
    let mut third = server.connect();
    assert_eq!(exchange(&mut third, &entry).expect("an answer").status, 200);
    assert_eq!(rest(&mut open[0]), "");
    assert_eq!(rest(&mut server.connect()), "");
    assert_eq!(
        exchange(&mut open[1], &entry).expect("an answer").status,
        200
    );
}

/// Clients behind a proxy share one address. If one client has all connections of the
/// address, another client can still connect.
#[test]
fn a_client_does_not_keep_its_address() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let tokens = file.to_str().expect("a name");
    let ask = |stream: &mut TcpStream, token: &str, path: &str| {
        let authorization = [("Authorization", &*format!("Bearer {token}"))];
        exchange(stream, &message("GET", path, &authorization, b"")).map(|answer| answer.status)
    };
    for path in ["/v1/data/app/allow", "/none"] {
        let server = Server::start(
            &folder_with(ALLOWS),
            &["--tokens", tokens, "--connections-per-address", "4"],
        );
        let mut held: Vec<TcpStream> = (0..4).map(|_| server.connect()).collect();
        for stream in &mut held {
            ask(stream, one, path).expect("an answer");
        }
        let mut new = server.connect();
        let status = ask(&mut new, other, "/v1/data/app/allow").expect("an answer");
        assert_eq!(status, 200, "{path}");
        // Only one connection of the first client was displaced.
        let open = held
            .iter_mut()
            .filter_map(|stream| ask(stream, one, path).ok());
        assert_eq!(open.count(), 3);
    }
}

/// A connection isn't recognized while the body of its request is incomplete, so it can be
/// displaced.
#[test]
fn an_unfinished_request_makes_room() {
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--connections=3", "--connections-per-address=3"],
    );
    let _open: Vec<TcpStream> = (0..3).map(|_| unfinished(&server, "", 100, 1)).collect();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(server.decide(EMPTY).status, 200);

    let policy =
        "package system.authz\ndefault allow := false\nallow if input.path == [\"health\"]\n";
    let folder = folder_with(ALLOWS);
    std::fs::write(folder.join("authz.rego"), policy).expect("a file");
    for authorization in ["--authorization=off", "--authorization=basic"] {
        let server = Server::start(&folder, &[authorization]);
        let head = "PUT /v1/data/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n1";
        let _open: Vec<TcpStream> = (0..32)
            .map(|_| {
                let mut stream = connect(server.admin);
                stream.write_all(head.as_bytes()).expect("the start");
                stream
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        for _ in 0..3 {
            let health = server.ask(server.admin, "GET", "/health", &[]);
            assert_eq!(health.status, 200, "{authorization}");
        }
    }
}

/// A connection that only asked for the health isn't recognized, so it can be displaced.
#[test]
fn a_health_check_does_not_hold_a_connection() {
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--connections=3", "--connections-per-address=3"],
    );
    let ask = |stream: &mut TcpStream, path: &str| {
        exchange(stream, &message("GET", path, &[], b"")).expect("an answer")
    };
    let mut open: Vec<TcpStream> = (0..3).map(|_| server.connect()).collect();
    for stream in &mut open {
        assert_eq!(ask(stream, "/health").status, 200);
    }
    // A connection that has asked for a decision stays open.
    assert_eq!(ask(&mut open[0], "/v1/data/app/allow").status, 200);
    assert_eq!(ask(&mut server.connect(), "/v1/data/app/allow").status, 200);
    assert_eq!(rest(&mut open[1]), "");
    assert_eq!(ask(&mut open[0], "/v1/data/app/allow").status, 200);
    // A health check ends the recognition that the connection had from an earlier request.
    assert_eq!(ask(&mut open[0], "/health").status, 200);
    // The places of closed connections may take a moment to become free.
    let _known = [(); 3].map(|()| {
        until("a place", || {
            let mut stream = server.connect();
            let entry = message("GET", "/v1/data/app/allow", &[], b"");
            let answer = exchange(&mut stream, &entry).ok()?;
            (answer.status == 200).then_some(stream)
        })
    });
    assert_eq!(rest(&mut open[0]), "");
    for path in ["/health", "/metrics", "/none"] {
        let mut stream = connect(server.admin);
        assert_eq!(ask(&mut stream, path).header("connection"), Some("close"));
    }
}

/// Of four places, one client can take two, so another client is still answered.
#[test]
fn a_client_does_not_fill_the_queue() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let arguments = [
        "--tokens",
        file.to_str().expect("a name"),
        "--threads",
        "2",
        "--queue",
        "2",
    ];
    let server = Server::start(&folder_with(SLOW), &[&arguments[..], &PATIENT].concat());
    let ask = |token: &str, n: u32| {
        let authorization = format!("Bearer {token}");
        server.post(
            "/v1/data/app/allow",
            &[("Authorization", &authorization)],
            with_n(n).as_bytes(),
        )
    };
    std::thread::scope(|scope| {
        // A slow request is refused only while a quick request of the same client holds a
        // place, so it's sent again.
        let slow = || {
            until("a place", || {
                Some(ask(one, 1000)).filter(|answer| answer.status != 503)
            })
        };
        let running: Vec<_> = (0..2).map(|_| scope.spawn(slow)).collect();
        let is_over = || running.iter().any(|one| one.is_finished());
        until("its share", || {
            assert!(!is_over(), "the slow requests were too quick");
            Some(ask(one, 1)).filter(|answer| answer.status == 503)
        });
        // Both threads are busy, so this request waits in the queue.
        assert_eq!(ask(other, 1).status, 200);
        for one in running {
            assert_eq!(one.join().expect("an answer").status, 200);
        }
    });
    server.wait_for_log("client=token \"one\"");
    assert_eq!(ask(one, 1).status, 200);
}

/// With one thread, a second client gets its turn before all waiting requests of the first
/// client have been evaluated.
#[test]
fn a_client_with_many_requests_does_not_go_first() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let tokens = file.to_str().expect("a name");
    let arguments = ["--tokens", tokens, "--threads=1", "--queue=20"];
    let server = Server::start(&folder_with(SLOW), &[&arguments[..], &PATIENT].concat());
    let ask = |token: &str, n: u32| {
        let authorization = format!("Bearer {token}");
        let headers = [("Authorization", &*authorization)];
        server.post("/v1/data/app/allow", &headers, with_n(n).as_bytes())
    };
    let done = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                assert_eq!(ask(one, 700).status, 200);
                done.fetch_add(1, Ordering::Relaxed);
            });
        }
        until("the first", || {
            (done.load(Ordering::Relaxed) > 0).then_some(())
        });
        assert_eq!(ask(other, 1).status, 200);
        let done = done.load(Ordering::Relaxed);
        assert!(done < 5, "{done} of 8 went first");
    });
}

/// With one thread and one place in the queue, another request is refused at once, and the
/// network threads aren't blocked.
#[test]
fn a_full_queue_has_status_503() {
    let arguments = [&["--threads", "1", "--queue", "1"][..], &PATIENT].concat();
    let server = Server::start(&folder_with(SLOW), &arguments);
    let slow = with_n(1000);
    let quick = with_n(1);
    // Three clients send requests without a pause, so one request runs, one waits, and one
    // is refused.
    let is_over = AtomicBool::new(false);
    let ask = || {
        while !is_over.load(Ordering::Relaxed) {
            let answer = server.decide(&slow);
            assert!(answer.status == 503 || answer.body == ALLOWED);
        }
    };
    std::thread::scope(|scope| {
        let _over = Over(&is_over);
        (0..3).for_each(|_| drop(scope.spawn(ask)));
        let busy = until("a full queue", || {
            Some(server.decide(&quick)).filter(|answer| answer.status != 200)
        });
        assert_eq!((busy.status, busy.header("retry-after")), (503, Some("1")));
        assert!(!busy.body.contains("result") && busy.body.contains("\"code\""));
        // The network threads aren't blocked: the health check needs no place in the queue.
        let health = server.ask(server.address, "GET", "/health", &[]);
        assert_eq!(health.status, 200);
    });
    assert_eq!(server.decide(&quick).status, 200);
    assert!(server.metric("rego_http_responses_total{code=\"503\"}") >= 1);
}

/// A client that doesn't read its responses can hold a connection only for a limited time.
#[test]
fn a_client_that_does_not_read_is_cut_off() {
    let server = Server::start(
        &folder_with(ALLOWS),
        &["--connections", "1", "--body-timeout", "1"],
    );
    let large = format!("{{\"input\":{{\"given\":\"{}\"}}}}", "a".repeat(900_000));
    let message = message("POST", "/v1/data/app/given", &[JSON], large.as_bytes());
    let mut stream = server.connect();
    let first = exchange(&mut stream, &message).expect("an answer");
    assert!(first.status == 200 && first.body.len() > 900_000);
    // This is far more than the buffers of both sockets hold.
    let wrote_all = (0..60).all(|_| stream.write_all(&message).is_ok());
    assert!(!wrote_all, "the server took everything");
    until("a free place", || {
        let mut other = server.connect();
        other
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .ok()?;
        read_answer(&mut other, false).ok()
    });
    drop(stream);
}

/// Builds a text of `input.n` thousand bytes.
const LARGE: &str =
    "package app\nlarge := concat(\"\", [x | some i in numbers.range(1, input.n); x := input.x])\n";

fn large(thousands: u32) -> String {
    let x = "a".repeat(1000);
    format!("{{\"input\":{{\"n\":{thousands},\"x\":\"{x}\"}}}}")
}

/// A response counts toward the memory limit until it's sent or its client is disconnected.
#[test]
fn a_response_counts_until_it_is_sent() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let folder = folder_with(LARGE);
    let file = folder.join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let arguments = [
        "--tokens",
        file.to_str().expect("a name"),
        "--buffer-bytes=8000000",
        "--request-bytes=2000000",
        "--gzip-request-bytes=2000000",
        "--response-bytes=2000000",
        "--body-timeout=3",
    ];
    let server = Server::start(&folder, &arguments);
    let ask = |token: &str| {
        let authorization = format!("Bearer {token}");
        let headers = [("Authorization", &*authorization), JSON];
        message(
            "POST",
            "/v1/data/app/large",
            &headers,
            large(1900).as_bytes(),
        )
    };
    // The responses to the first client aren't read. The second client can still use its own
    // share.
    let send = || {
        let mut stream = server.connect();
        stream.write_all(&ask(one)).expect("a request");
        stream
    };
    let status = |token: &str| {
        let answer = exchange(&mut server.connect(), &ask(token));
        answer.expect("an answer").status
    };
    // Tries again if the unread connections were closed before the last request arrived.
    let unread = until("the client's part", || {
        let unread = [send(), send()];
        (status(one) == 503).then_some(unread)
    });
    assert_eq!(status(other), 200);
    // The unread connections are closed after `--body-timeout`.
    until("memory", || (status(one) == 200).then_some(()));
    drop(unread);
}

/// The kernel must buffer only little of an unread response, because the server's limits
/// don't count that memory.
#[cfg(target_os = "linux")]
#[test]
fn a_response_does_not_wait_in_the_system() {
    let server = Server::start(&folder_with(LARGE), &["--body-timeout=5"]);
    let mut stream = server.connect();
    let ask = message(
        "POST",
        "/v1/data/app/large",
        &[JSON],
        large(4000).as_bytes(),
    );
    // The kernel would enlarge the buffers for a client that has read quickly.
    for _ in 0..3 {
        let answer = exchange(&mut stream, &ask).expect("an answer");
        assert_eq!(answer.body.len(), 4_000_000 + 14);
    }
    // The responses are larger than the receive buffer of the client.
    stream.write_all(&ask.repeat(4)).expect("the requests");
    let port = format!(":{:04X}", server.address.port());
    let waiting = || {
        let sockets = std::fs::read_to_string("/proc/net/tcp").expect("the sockets");
        let of = |line: &str| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (sent, _) = fields.get(4)?.split_once(':')?;
            let is_own = fields.get(1)?.ends_with(&port) && *fields.get(3)? == "01";
            usize::from_str_radix(sent, 16).ok().filter(|_| is_own)
        };
        sockets.lines().filter_map(of).max()
    };
    until("a response that waits", || {
        waiting().filter(|bytes| *bytes > 0)
    });
    for _ in 0..20 {
        let bytes = waiting().unwrap_or_default();
        assert!(bytes < 600_000, "the system has {bytes}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Starts a request whose body is incomplete.
fn unfinished(server: &Server, headers: &str, length: usize, sent: usize) -> TcpStream {
    let mut stream = server.connect();
    let head = format!(
        "POST /v1/data/app/allow HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {length}\r\n\r\n"
    );
    let _ = stream.write_all(&[head.as_bytes(), &b" ".repeat(sent)].concat());
    stream
}

/// Memory for a body is taken as its bytes arrive, not for the length that the header
/// announces.
#[test]
fn a_length_alone_holds_no_memory() {
    let policy = "package system.authz\nallow := input.headers[\"X-Good\"][0] == \"yes\"\n";
    let folder = folder_with(ALLOWS);
    std::fs::write(folder.join("authz.rego"), policy).expect("a file");
    let server = Server::start(&folder, &["--authorization=basic"]);
    let _open: Vec<TcpStream> = (0..40)
        .map(|_| unfinished(&server, "", 4 << 20, 0))
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let good = ("X-Good", "yes");
    let large = format!("{{\"input\":{{\"x\":\"{}\"}}}}", "a".repeat(1 << 20));
    let answer = server.post("/v1/data/app/allow", &[good], large.as_bytes());
    assert_eq!((answer.status, &*answer.body), (200, ALLOWED));
}

/// Unrecognized clients together have a limited share of the memory, and so does each
/// client.
#[test]
fn a_client_does_not_take_all_memory() {
    let (one, other) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let folder = folder_with(ALLOWS);
    let file = folder.join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let small = [
        "--buffer-bytes=4000000",
        "--request-bytes=1000000",
        "--gzip-request-bytes=1000000",
        "--response-bytes=1000000",
        "--body-timeout=600",
    ];
    let tokens = ["--tokens", file.to_str().expect("a name")];
    let server = Server::start(&folder, &[&small[..], &tokens].concat());
    let of = |token: &str| format!("Authorization: Bearer {token}\r\n");
    // The bodies are sent one after the other. If all grew at once, none might reach its
    // end.
    let hold = |server: &Server, headers: &str| -> Vec<TcpStream> {
        let hold = |_| {
            let stream = unfinished(server, headers, 1_000_000, 999_999);
            std::thread::sleep(Duration::from_millis(200));
            stream
        };
        (0..4).map(hold).collect()
    };
    let _open = hold(&server, &of(one));
    let large = format!("{{\"input\":{{\"x\":\"{}\"}}}}", "a".repeat(900_000));
    let ask = |token: &str, body: &str| {
        let authorization = format!("Bearer {token}");
        let headers = [("Authorization", &*authorization)];
        server.post("/v1/data/app/allow", &headers, body.as_bytes())
    };
    let refused = read_answer(
        &mut unfinished(&server, &of(one), 1_000_000, 100_000),
        false,
    );
    assert_eq!(refused.expect("an answer").status, 503);
    assert_eq!(ask(other, &large).status, 200);
    // Small bodies don't count toward the limit, so they are always accepted.
    assert_eq!(ask(one, EMPTY).status, 200);
    assert_eq!(server.change("PUT", "/v1/data/x", &large).status, 204);

    let policy = "package system.authz\nallow := input.headers[\"X-Good\"][0] == \"yes\"\n";
    std::fs::write(folder.join("authz.rego"), policy).expect("a file");
    let server = Server::start(&folder, &[&small[..], &["--authorization=basic"]].concat());
    let good = ("X-Good", "yes");
    let mut known = server.connect();
    let path = "/v1/data/app/allow";
    let first = exchange(&mut known, &message("POST", path, &[good], b"{}"));
    assert_eq!(first.expect("an answer").status, 200);
    let _open = hold(&server, "");
    let refused = read_answer(&mut unfinished(&server, "", 1_000_000, 100_000), false);
    assert_eq!(refused.expect("an answer").status, 503);
    let second = exchange(
        &mut known,
        &message("POST", path, &[good], large.as_bytes()),
    );
    assert_eq!(second.expect("an answer").status, 200);
    assert_eq!(server.post(path, &[good], b"{}").status, 200);
}
