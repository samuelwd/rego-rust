//! Tests of `http.send`, `net.lookup_ip_addr`, and `opa.runtime`. The servers
//! belong to the tests and listen on loopback, so nothing leaves the machine.

use rego_rust::{Engine, EvalCode, Host, Limits, Network, Options, Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// Reads one request, including its body.
fn request(stream: &mut impl Read) -> String {
    let mut all = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&all).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let head = head.to_ascii_lowercase();
            let length = head.split("content-length: ").nth(1);
            let length = length.and_then(|l| l.split("\r\n").next()?.parse().ok());
            if body.len() >= length.unwrap_or(0) {
                return text;
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return text,
            Ok(count) => all.extend(&buffer[..count]),
        }
    }
}

/// Starts a server that gives these answers, one for each connection. Returns
/// its port, and the requests that it receives. `{port}` in an answer stands
/// for the server's port.
fn server(answers: &[&str]) -> (u16, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = channel();
    let port_text = port.to_string();
    let answers: Vec<String> = answers
        .iter()
        .map(|a| a.replace("{port}", &port_text))
        .collect();
    std::thread::spawn(move || {
        for answer in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = sender.send(request(&mut stream));
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    (port, receiver)
}

fn loopback() -> Network {
    Network::to(["127.0.0.1"])
}

fn engine(policy: &str, network: Network) -> Engine {
    let host = Host::default().with_network(network);
    Engine::load_with_host(&[("t.rego", &format!("package t\n{policy}"))], host).unwrap()
}

fn eval(engine: &Engine, now_ns: Option<i64>) -> Result<Value, String> {
    let query = engine.query("data.t.p = x").unwrap();
    let mut options = Options::default().with_strict(true);
    options.now_ns = now_ns;
    let none = json::parse("{}").unwrap();
    let results = engine.eval(&query, &none, None, &options);
    let mut results = results.map_err(|error| error.to_string())?;
    Ok(results.pop().expect("p has a value").remove("x").unwrap())
}

/// The parts of the value are shared, so it takes little memory until it is
/// written.
#[test]
fn a_request_is_written_no_longer_than_the_size_limit() {
    let mut large = Value::from("aaaaaaaa");
    for _ in 0..40 {
        large = Value::array(vec![large.clone(), large]);
    }
    let input = Value::object(vec![("large".into(), large)]);
    for field in [
        r#""headers": {"a": input.large}"#,
        r#""headers": {input.large: "a"}"#,
        r#""body": input.large"#,
        r#""enable_redirect": input.large"#,
        r#""max_retry_attempts": input.large"#,
        r#""force_cache": true, "force_cache_duration_seconds": input.large"#,
        r#"input.large: 1"#,
    ] {
        let policy = format!(
            r#"p := http.send({{"method": "get", "url": "http://127.0.0.1:1", "raise_error": false, {field}}})"#
        );
        let engine = engine(&policy, loopback());
        let query = engine.query("data.t.p = x").unwrap();
        let options = Options::default().with_limits(Limits::default().with_size(1 << 20));
        let ended = engine.eval(&query, &Value::null(), Some(&input), &options);
        // Putting a large value into an object already counts steps, before the
        // value is written.
        let limits = [EvalCode::Size, EvalCode::Budget];
        assert!(limits.contains(&ended.unwrap_err().code), "{field}");
    }
}

/// Returns the response of `http.send` to a request, or the message of the
/// error.
fn sent(network: Network, request: &str) -> Result<Value, String> {
    eval(
        &engine(&format!("p := http.send({request})"), network),
        None,
    )
}

fn term(value: &Value, name: &str) -> String {
    value
        .get_str(name)
        .map(Value::to_string)
        .unwrap_or_default()
}

#[track_caller]
fn refused(answer: Result<Value, String>, why: &str) {
    let message = answer.expect_err("the request is refused");
    assert!(message.contains(why), "{message}");
}

#[test]
fn a_policy_that_needs_the_host_is_refused_without_it() {
    for call in [
        r#"http.send({"method": "get", "url": "http://127.0.0.1"})"#,
        r#"net.lookup_ip_addr("localhost")"#,
        "opa.runtime()",
        "x if x := time.now_ns() with time.now_ns as opa.runtime",
    ] {
        let policy = format!("package t\np := {call}");
        let error = Engine::load(&[("t.rego", &policy)]).err().unwrap();
        assert_eq!(error.code.as_str(), "unsupported", "{error}");
        let names = ["http.send", "net.lookup_ip_addr", "opa.runtime"];
        let name = names.iter().find(|name| call.contains(*name)).unwrap();
        assert!(error.message.contains(name), "{error}");
    }
}

#[test]
fn opa_runtime_gives_what_the_host_gives() {
    let host = Host::default().with_runtime(json::parse(r#"{"env": {"A": "b"}}"#).unwrap());
    let policy = "package t\np := opa.runtime().env";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).unwrap();
    assert_eq!(eval(&engine, None).unwrap().to_string(), r#"{"A": "b"}"#);
}

#[test]
fn a_request_and_its_response() {
    let answer = "HTTP/1.1 201 Created\r\nContent-Type: application/json; charset=utf-8\r\n\
                  Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 12\r\n\r\n{\"a\": [1.0]}";
    let (port, asked) = server(&[answer]);
    let request = format!(
        r#"{{"method": "post", "url": "http://127.0.0.1:{port}/a%20b?q=1&r#f",
            "body": {{"b": "<x>"}}, "headers": {{"x-api-key": "k", "content-length": "99"}}}}"#
    );
    let got = sent(loopback(), &request).unwrap();
    assert_eq!(term(&got, "status"), r#""201 Created""#);
    assert_eq!(term(&got, "status_code"), "201");
    assert_eq!(term(&got, "body"), r#"{"a": [1.0]}"#);
    assert_eq!(term(&got, "raw_body"), r#""{\"a\": [1.0]}""#);
    let headers = r#"{"content-length": ["12"], "content-type": ["application/json; charset=utf-8"], "set-cookie": ["a=1", "b=2"]}"#;
    assert_eq!(term(&got, "headers"), headers);

    let asked = asked.recv().unwrap().to_ascii_lowercase();
    assert!(
        asked.starts_with("post /a%20b?q=1&r http/1.1\r\n"),
        "{asked}"
    );
    assert!(asked.contains(&format!("host: 127.0.0.1:{port}\r\n")));
    assert!(asked.contains("x-api-key: k\r\n"));
    assert!(asked.contains("content-length: 21\r\n"), "{asked}");
    assert!(asked.ends_with(r#"{"b":"\u003cx\u003e"}"#), "{asked}");
}

#[test]
fn hosts_and_addresses_not_allowed() {
    let get = |url: &str| format!(r#"{{"method": "get", "url": "{url}"}}"#);
    refused(
        sent(loopback(), &get("http://example.com/")),
        "disallowed host: example.com",
    );
    refused(
        sent(loopback(), &get("http://127.0.0.2/")),
        "disallowed host",
    );
    refused(
        sent(loopback(), &get("file:///etc/passwd")),
        "unsupported protocol scheme",
    );
    // OPA supports these options and this engine doesn't. An undefined result
    // would hide the difference, so the requests must be errors.
    let files = r#"{"method": "get", "url": "http://127.0.0.1:1/", "tls_ca_cert_file": "/a"}"#;
    for request in [&get("unix://127.0.0.1/x?socket=%2Frun%2Fa.sock"), files] {
        let error = sent(loopback(), request).expect_err("it is not supported");
        assert!(error.contains("eval_internal_error"), "{error}");
    }
    refused(
        sent(loopback(), &get("http://127.0.0.1@example.com/")),
        "disallowed host: example.com",
    );
    // The name is allowed, but its address isn't.
    let named = || Network::to(["localhost"]);
    let other_port = Network::to(["localhost", "127.0.0.1:2"]);
    refused(
        sent(other_port, &get("http://localhost:1/")),
        "disallowed address",
    );
    refused(
        sent(named(), &get("http://localhost:1/")),
        "disallowed address",
    );
    // Other notations of an address that isn't allowed.
    for name in ["2130706433", "0x7f.1", "127.1"] {
        let url = format!("http://{name}:1/");
        refused(sent(Network::to([name]), &get(&url)), "address");
    }
    // Only one port is allowed.
    let port = Network::to(["127.0.0.1:1"]);
    refused(
        sent(port.clone(), &get("http://127.0.0.1:2/")),
        "disallowed host",
    );
    refused(
        sent(port, &get("http://127.0.0.1:1/")),
        "connection refused",
    );
}

#[test]
fn a_private_network_may_be_allowed() {
    let (port, _asked) = server(&[OK]);
    let network = Network::to(["LOCALHOST"]).with_private(vec![
        ("127.0.0.0".parse().unwrap(), 8),
        ("::1".parse().unwrap(), 128),
    ]);
    let request = format!(r#"{{"method": "get", "url": "http://localhost:{port}/"}}"#);
    assert_eq!(
        term(&sent(network, &request).unwrap(), "raw_body"),
        r#""ok""#
    );
}

#[test]
fn redirects_are_followed_when_asked_and_checked_each_time() {
    let to = |code: u16, url: &str| {
        format!("HTTP/1.1 {code} Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n")
    };
    let get = |port: u16, more: &str| {
        format!(r#"{{"method": "post", "body": 1, "url": "http://127.0.0.1:{port}/a/b"{more}}}"#)
    };
    let follow = r#", "enable_redirect": true, "headers": {"authorization": "s", "x-a": "b"}"#;

    let (port, _asked) = server(&[&to(302, "/c")]);
    assert_eq!(
        term(&sent(loopback(), &get(port, "")).unwrap(), "status_code"),
        "302"
    );

    let (port, asked) = server(&[&to(302, "../c?d"), OK]);
    let got = sent(loopback(), &get(port, follow)).unwrap();
    assert_eq!(term(&got, "raw_body"), r#""ok""#);
    let _first = asked.recv().unwrap();
    let second = asked.recv().unwrap().to_ascii_lowercase();
    assert!(second.starts_with("get /c?d http/1.1"), "{second}");
    assert!(second.contains("authorization: s"), "{second}");

    // A 307 redirect keeps the method and the body. A redirect to another
    // origin drops the `authorization` header, but keeps `x-a`.
    let (other, asked) = server(&[OK]);
    let (port, _first) = server(&[&to(307, &format!("http://127.0.0.1:{other}/x"))]);
    sent(loopback(), &get(port, follow)).unwrap();
    let second = asked.recv().unwrap().to_ascii_lowercase();
    assert!(second.starts_with("post /x http/1.1"), "{second}");
    assert!(second.ends_with("\r\n\r\n1"), "{second}");
    assert!(!second.contains("authorization"), "{second}");
    assert!(second.contains("x-a: b"), "{second}");

    for url in [
        "http://169.254.169.254/latest",
        "//example.com/",
        "file:///etc/passwd",
    ] {
        let (port, _asked) = server(&[&to(302, url)]);
        let why = if url.starts_with("file") {
            "scheme"
        } else {
            "disallowed host"
        };
        refused(sent(loopback(), &get(port, follow)), why);
    }

    let round = to(302, "/again");
    let (port, _asked) = server(&[&*round; 20]);
    refused(
        sent(loopback(), &get(port, follow)),
        "stopped after 10 redirects",
    );
}

#[test]
fn limits_on_size_time_and_count() {
    let get = |port: u16, more: &str| {
        format!(r#"{{"method": "get", "url": "http://127.0.0.1:{port}/"{more}}}"#)
    };
    let small = |max_body| loopback().with_max_body(max_body);
    let (port, _asked) = server(&[OK, OK]);
    assert!(sent(small(2), &get(port, "")).is_ok());
    refused(sent(small(1), &get(port, "")), "too large");
    let endless = format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(100_000));
    let (port, _asked) = server(&[&endless]);
    refused(sent(small(1000), &get(port, "")), "too large");
    let wide = format!("HTTP/1.1 200 OK\r\nA: {}\r\n\r\n", "a".repeat(200_000));
    let (port, _asked) = server(&[&wide]);
    assert!(sent(loopback(), &get(port, "")).is_err());
    let body = r#", "raw_body": "abc""#;
    refused(
        sent(small(2), &get(1, body)),
        "body of the request is too large",
    );

    // A server that accepts the connection but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let started = std::time::Instant::now();
    let short = r#", "timeout": "50ms""#;
    refused(sent(loopback(), &get(port, short)), "deadline exceeded");
    let network = loopback().with_time(Duration::from_millis(100));
    let late = "budget_exceeded: the evaluation's requests took too long";
    // This limit covers all requests of an evaluation. Exceeding it ends the
    // evaluation, even though the policy asks for errors as values.
    let quiet = r#", "timeout": 0, "raise_error": false"#;
    refused(sent(network.clone(), &get(port, quiet)), late);
    let many = r#", "timeout": "10ms", "max_retry_attempts": 1000000"#;
    refused(sent(network, &get(port, many)), late);
    assert!(started.elapsed() < Duration::from_secs(4));

    let network = loopback().with_max_requests(3);
    let (port, _asked) = server(&[OK; 5]);
    let policy = format!(
        r#"p := [r.status | some i in numbers.range(1, 4)
            r := http.send({{"method": "get", "raise_error": false,
                "url": sprintf("http://127.0.0.1:{port}/%d", [i])}})]"#
    );
    let many = "budget_exceeded: the evaluation made too many requests";
    refused(eval(&engine(&policy, network), None), many);
}

#[test]
fn errors_as_values() {
    let request = r#"{"method": "get", "url": "http://127.0.0.1:1/", "raise_error": false}"#;
    let got = sent(loopback(), request).unwrap();
    assert_eq!(term(&got, "status_code"), "0");
    let error = got.get_str("error").unwrap();
    assert_eq!(term(error, "code"), r#""eval_http_send_network_error""#);
    let request = r#"{"method": "get", "url": "http://b.example/", "raise_error": false}"#;
    let got = sent(loopback(), request).unwrap();
    let error = got.get_str("error").unwrap();
    assert_eq!(term(error, "code"), r#""eval_http_send_internal_error""#);
    assert_eq!(term(error, "message"), r#""disallowed host: b.example""#);
    for (more, why) in [
        (r#", "tls_ca_cert_file": "/etc/passwd""#, "reads no file"),
        (
            r#", "tls_client_key_env_variable": "HOME""#,
            "reads no file",
        ),
        (r#", "tls_insecure_skip_verify": true"#, "not allowed here"),
        (r#", "tls_client_cert": "x", "tls_client_key": "y""#, ""),
        (r#", "headers": {"a": "b\r\nc: d"}"#, ""),
        (r#", "headers": {"a": 1}"#, "invalid type for headers value"),
        (r#", "timeout": true"#, "'timeout' must be one of"),
    ] {
        let request = format!(r#"{{"method": "get", "url": "https://127.0.0.1:1/"{more}}}"#);
        refused(sent(loopback(), &request), why);
    }
}

/// Each header is looked up in the ignored ones, not compared with each of
/// them.
#[test]
fn many_headers_and_many_ignored() {
    let names = "[n | some i in numbers.range(1, 100000); n := sprintf(\"%s%d\", [P, i])]";
    let (sent, ignored) = (names.replace('P', "\"a\""), names.replace('P', "\"b\""));
    let request = format!(
        r#"{{"method": "get", "url": "http://127.0.0.1:1", "cache_ignored_headers": {ignored},
            "headers": {{n: "" | some n in {sent}}}}}"#
    );
    let start = std::time::Instant::now();
    refused(
        self::sent(Network::to(["localhost"]), &request),
        "127.0.0.1",
    );
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

/// The network functions can replace other functions if the host has enabled
/// them.
#[test]
fn a_function_of_the_network_replaces_another() {
    let (port, _asked) = server(&["HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n7"]);
    let policy = format!(
        r#"f(x) := object.get(x, "none", 0)
p := y.raw_body if y := f({{"method": "get", "url": "http://127.0.0.1:{port}/"}}) with f as http.send"#
    );
    assert_eq!(eval(&engine(&policy, loopback()), None), Ok("7".into()));
    let policy = "p := y if y := upper(\"127.0.0.1\") with upper as net.lookup_ip_addr";
    let found = eval(&engine(policy, loopback()), None).expect("an address");
    assert_eq!(found.to_string(), "{\"127.0.0.1\"}");
}

#[test]
fn the_same_request_is_sent_once() {
    let fresh = "HTTP/1.1 200 OK\r\nDate: Mon, 05 Jan 2026 10:00:00 GMT\r\n\
                 Cache-Control: max-age=60\r\nContent-Length: 1\r\n\r\n";
    let answers = [1, 2, 3].map(|body| format!("{fresh}{body}"));
    let (port, _asked) = server(&answers.each_ref().map(String::as_str));
    let get = format!(r#"{{"method": "get", "url": "http://127.0.0.1:{port}/""#);
    let policy = format!("p := [http.send({get}}}).raw_body, http.send({get}}}).raw_body]");
    let twice = eval(&engine(&policy, loopback()), None).unwrap();
    assert_eq!(twice.to_string(), r#"["1", "1"]"#);

    // The engine keeps the response for as long as the response allows.
    let policy = format!(r#"p := http.send({get}, "cache": true}}).raw_body"#);
    let engine = engine(&policy, loopback());
    let at = |seconds: i64| Some((1_767_607_200 + seconds) * 1_000_000_000);
    let body = |now| eval(&engine, now).unwrap().to_string();
    assert_eq!(body(at(0)), r#""2""#);
    assert_eq!(body(at(59)), r#""2""#);
    assert_eq!(body(at(60)), r#""3""#);
}

#[test]
fn look_ups_are_for_allowed_names() {
    let look = |name: &str| format!("p := net.lookup_ip_addr({name:?})");
    let found = eval(
        &engine(&look("localhost"), Network::to(["localhost"])),
        None,
    );
    assert!(found.unwrap().to_string().contains("1"));
    let found = eval(&engine(&look("10.0.0.0"), Network::to([""])), None);
    assert_eq!(found.unwrap().to_string(), r#"{"10.0.0.0"}"#);
    refused(
        eval(&engine(&look("internal.example"), loopback()), None),
        "disallowed host",
    );
    // One evaluation looks up each name only once.
    let twice = "a := net.lookup_ip_addr(\"localhost\")
f(x) := net.lookup_ip_addr(x)
p := a == f(\"localhost\")";
    let once = Network::to(["localhost"]).with_max_requests(1);
    let found = eval(&engine(twice, once), None);
    assert_eq!(found.unwrap().to_string(), "true");
}

/// One address can serve many sites, and the `Host` header says which.
#[test]
fn a_host_header_is_held_to_the_list() {
    let (port, asked) = server(&[OK; 3]);
    let get = |host: &str| {
        format!(
            r#"{{"method": "get", "url": "http://127.0.0.1:{port}/", "headers": {{"hOst": "{host}"}}}}"#
        )
    };
    for name in ["admin.example", "admin.example:80", "127.0.0.1:1x"] {
        let why = format!("disallowed host: {name}");
        refused(sent(loopback(), &get(name)), &why);
    }
    let one_port = || Network::to([format!("127.0.0.1:{port}")]);
    refused(sent(one_port(), &get("127.0.0.1:1")), "disallowed host");
    let both = Network::to(["127.0.0.1", "Site.example"]);
    let any = loopback().with_allow_other_names(true);
    for (network, name) in [
        (one_port(), format!("127.0.0.1:{port}")),
        (both, "site.example:8080".into()),
        (any, "admin.example".into()),
    ] {
        assert!(sent(network, &get(&name)).is_ok(), "{name}");
        let asked = asked.recv().unwrap().to_ascii_lowercase();
        assert!(asked.contains(&format!("\r\nhost: {name}\r\n")), "{asked}");
    }
}

fn with_body(kind: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// Parsing the body counts like `json.unmarshal` and `yaml.unmarshal`, and uses
/// the time that is allowed for requests.
#[test]
fn reading_a_response_is_held_to_the_limits() {
    let ends = |answer: &str, limits: Limits, time: u64| {
        let (port, _asked) = server(&[answer]);
        let network = loopback().with_time(Duration::from_millis(time));
        let policy = format!(
            r#"p := http.send({{"method": "get", "url": "http://127.0.0.1:{port}/", "raise_error": false}})"#
        );
        let engine = engine(&policy, network);
        let options = Options::default().with_limits(limits);
        let query = engine.query("not data.t.p").unwrap();
        let none = json::parse("{}").unwrap();
        let ended = engine.eval(&query, &none, None, &options);
        ended.map_or_else(|error| error.code.as_str(), |_| "")
    };
    let steps = |steps| Limits::default().with_steps(steps);
    let list = format!("[{}1]", "1,".repeat(100_000));
    let (as_json, as_yaml) = ("application/json", "application/yaml");
    // The request itself counts 100,000 steps.
    let json_list = with_body(as_json, &list);
    assert_eq!(ends(&json_list, steps(290_000), 10_000), "budget_exceeded");
    assert_eq!(ends(&json_list, steps(400_000), 10_000), "");
    let yaml_list = with_body(as_yaml, &list.replacen('1', "a", 1));
    assert_eq!(ends(&yaml_list, steps(900_000), 10_000), "budget_exceeded");
    assert_eq!(ends(&yaml_list, steps(1_300_000), 10_000), "");
    let size = Limits::default().with_size(2 * list.len() as u64);
    assert_eq!(ends(&json_list, size, 10_000), "size_exceeded");
    // Parsing this body takes about ten times as long as the time limit.
    let long = with_body(as_yaml, &format!("[{}a]", "a: 1,".repeat(400_000)));
    let any = steps(1 << 40).with_size(1 << 40);
    assert_eq!(ends(&long, any, 30), "budget_exceeded");
    let (open, close) = ("[".repeat(2_000), "]".repeat(2_000));
    for kind in [as_json, as_yaml] {
        let deep = with_body(kind, &format!("{open}{close}"));
        assert_eq!(ends(&deep, steps(1 << 40), 10_000), "depth_exceeded");
    }
}

/// The HTTP library accepts at most 128 headers and 64 KiB of headers. OPA
/// accepts more, so treating such a response as a failed request would be a
/// wrong result.
#[test]
fn a_response_with_too_many_headers_ends_the_evaluation() {
    let many = |headers: String| format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 2\r\n\r\nok");
    let numbered = |count: usize| many((0..count).map(|n| format!("X-{n}: a\r\n")).collect());
    let get = |answer: &str| {
        let (port, _asked) = server(&[answer]);
        let quiet = r#""raise_error": false"#;
        let request = format!(r#"{{"method": "get", "url": "http://127.0.0.1:{port}/", {quiet}}}"#);
        sent(loopback(), &request)
    };
    assert_eq!(term(&get(&numbered(100)).unwrap(), "status_code"), "200");
    refused(get(&numbered(200)), "size_exceeded");
    let long = many(format!("X: {}\r\n", "a".repeat(200_000)));
    refused(get(&long), "size_exceeded");
}

/// Starts a server with a certificate for `name`. Returns its port and the
/// authority that signed the certificate.
fn tls_server(name: &str) -> (u16, String) {
    let (port, authority, _shown) = tls_server_that_gives(name, OK);
    (port, authority)
}

/// Accepts any client certificate, and clients without one.
#[derive(Debug)]
struct AnyClient(rustls::crypto::WebPkiSupportedAlgorithms);

impl rustls::server::danger::ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn verify_client_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, signed, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, signed, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Starts a TLS server that gives this answer, in which `{port}` stands for its
/// port. Also returns, for each request, whether the client showed a
/// certificate.
fn tls_server_that_gives(name: &str, answer: &str) -> (u16, String, Receiver<bool>) {
    tls_server_by(rustls::crypto::aws_lc_rs::default_provider(), name, answer)
}

/// Starts a TLS server with the cipher suites and groups of this provider.
fn tls_server_by(
    provider: rustls::crypto::CryptoProvider,
    name: &str,
    answer: &str,
) -> (u16, String, Receiver<bool>) {
    let mut authority = rcgen::CertificateParams::default();
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key = rcgen::KeyPair::generate().unwrap();
    let authority_cert = authority.self_signed(&authority_key).unwrap();
    let issuer = rcgen::Issuer::new(authority, authority_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();

    let algorithms = provider.signature_verification_algorithms;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(Arc::new(AnyClient(algorithms)))
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = answer.replace("{port}", &port.to_string());
    let (sender, shown) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, stream.unwrap());
            let asked = request(&mut stream);
            if !asked.is_empty() {
                let _ = sender.send(stream.conn.peer_certificates().is_some());
                let _ = stream.write_all(answer.as_bytes());
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });
    (port, authority_cert.pem(), shown)
}

/// OPA shows the client certificate to every server that a redirect leads to.
/// This engine doesn't show it to another origin, even if only the port
/// differs.
#[test]
fn a_client_certificate_is_not_shown_to_another_host() {
    let (other, other_authority, shown_to_other) = tls_server_that_gives("127.0.0.1", OK);
    let to =
        |url: &str| format!("HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n");
    let away = to(&format!("https://127.0.0.1:{other}/"));
    let (first, authority, shown) = tls_server_that_gives("127.0.0.1", &away);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example".to_owned()]).unwrap();
    let cert = cert.self_signed(&key).unwrap();
    let request = |port: u16| {
        format!(
            r#"{{"method": "get", "url": "https://127.0.0.1:{port}/", "enable_redirect": true,
                "tls_ca_cert": {:?}, "tls_client_cert": {:?}, "tls_client_key": {:?}}}"#,
            format!("{authority}{other_authority}"),
            cert.pem(),
            key.serialize_pem()
        )
    };
    // A direct request shows the certificate to the second server.
    sent(loopback(), &request(other)).unwrap();
    assert!(shown_to_other.recv().unwrap());
    let got = sent(loopback(), &request(first)).unwrap();
    assert_eq!(term(&got, "raw_body"), r#""ok""#);
    assert!(shown.recv().unwrap());
    assert!(!shown_to_other.recv().unwrap());
}

#[test]
fn certificates_are_checked() {
    let (port, authority) = tls_server("service.example");
    let get =
        |more: &str| format!(r#"{{"method": "get", "url": "https://127.0.0.1:{port}/"{more}}}"#);
    let trusted = format!(r#", "tls_ca_cert": {authority:?}"#);
    let named = r#", "tls_server_name": "service.example""#;
    let host = r#", "headers": {"host": "service.example"}"#;
    let listed = || {
        Network::to(
            ["127.0.0.1", "service.example:PORT"].map(|h| h.replace("PORT", &port.to_string())),
        )
    };
    // The server has a certificate for this name, but the host didn't allow the
    // name.
    for name in [named, host] {
        let request = get(&format!("{trusted}{name}"));
        refused(
            sent(loopback(), &request),
            "disallowed host: service.example",
        );
    }
    // First the certificate isn't trusted, and then it is trusted but has
    // another name.
    refused(sent(listed(), &get(named)), "tls: ");
    refused(sent(loopback(), &get(&trusted)), "tls");
    for name in [named, host] {
        let got = sent(listed(), &get(&format!("{trusted}{name}"))).unwrap();
        assert_eq!(term(&got, "raw_body"), r#""ok""#);
    }
    let network = listed().with_authorities(authority);
    assert!(sent(network, &get(named)).is_ok());

    // As in OPA, no certificate is valid for a name with a port, but the port doesn't
    // matter if the certificate isn't checked.
    let with_port = format!(r#", "headers": {{"host": "service.example:{port}"}}"#);
    let request = get(&format!("{trusted}{with_port}"));
    refused(sent(listed(), &request), "tls: ");
    let skipped = get(&format!(r#"{with_port}, "tls_insecure_skip_verify": true"#));
    let network = listed().with_allow_unverified_tls(true);
    let got = sent(network, &skipped).unwrap();
    assert_eq!(term(&got, "raw_body"), r#""ok""#);

    let unverified = r#", "tls_insecure_skip_verify": true"#;
    refused(sent(loopback(), &get(unverified)), "not allowed here");
    let network = loopback().with_allow_unverified_tls(true);
    refused(sent(network.clone(), &get("")), "tls");
    assert!(sent(network, &get(unverified)).is_ok());
}

/// Tests of TLS in FIPS mode. Requests fail if the server offers only algorithms
/// that the module doesn't approve: X25519 alone, ChaCha20-Poly1305, or TLS 1.2
/// without the extended master secret. They fail even if
/// `tls_insecure_skip_verify` turns off the check of the certificate. Requests
/// with approved algorithms succeed.
mod tls_in_fips_mode {
    use super::*;
    use rustls::crypto::aws_lc_rs::{cipher_suite as suite, default_provider, kx_group};

    const IS_FIPS: bool = cfg!(feature = "fips-aws-lc");

    /// Sends a request to the server on this port. If `is_approved` is false,
    /// the request must fail in FIPS mode and succeed in other builds.
    #[track_caller]
    fn ask(port: u16, authority: &str, is_approved: bool) {
        for more in ["", r#", "tls_insecure_skip_verify": true"#] {
            let mut network = loopback();
            network.allow_unverified_tls = true;
            let url = format!("https://127.0.0.1:{port}/");
            let given = format!(r#""url": "{url}", "tls_ca_cert": {authority:?}{more}"#);
            let got = sent(network, &format!(r#"{{"method": "get", {given}}}"#));
            match is_approved || !IS_FIPS {
                true => assert_eq!(term(&got.unwrap(), "status_code"), "200"),
                false => refused(got, "tls: "),
            }
        }
    }

    /// A client key that only FIPS mode refuses ends the evaluation, so that
    /// `not` can't turn the refusal into a permit.
    #[test]
    fn a_client_key_that_is_not_approved_ends_the_evaluation() {
        let (port, authority, _shown) = tls_server_that_gives("127.0.0.1", OK);
        for (pem, is_approved) in [
            (include_str!("rsa/2048.pem"), true),
            (include_str!("rsa/2049.pem"), false),
        ] {
            let key = rcgen::KeyPair::from_pem(pem).unwrap();
            let params = rcgen::CertificateParams::new(vec!["client".to_owned()]).unwrap();
            let cert = params.self_signed(&key).unwrap().pem();
            let policy = format!(
                r#"reached if http.send({{"method": "get", "url": "https://127.0.0.1:{port}/",
                    "tls_ca_cert": {authority:?}, "tls_client_cert": {cert:?},
                    "tls_client_key": {pem:?}, "raise_error": false}}).status_code == 200
                p if not reached"#
            );
            let engine = engine(&policy, loopback());
            let query = engine.query("data.t.p = x").unwrap();
            let data = json::parse("{}").unwrap();
            let got = engine.eval(&query, &data, None, &Options::default());
            match is_approved || !IS_FIPS {
                true => assert!(got.unwrap().is_empty()),
                false => assert_eq!(got.unwrap_err().code.as_str(), "eval_internal_error"),
            }
        }
    }

    #[test]
    fn groups() {
        for (group, is_approved) in [
            (kx_group::X25519MLKEM768, true),
            (kx_group::SECP256R1, true),
            (kx_group::SECP384R1, true),
            (kx_group::X25519, false),
        ] {
            let mut provider = default_provider();
            provider.kx_groups = vec![group];
            let (port, authority, _shown) = tls_server_by(provider, "127.0.0.1", OK);
            ask(port, &authority, is_approved);
        }
    }

    #[test]
    fn cipher_suites() {
        for (suite, is_approved) in [
            (suite::TLS13_AES_128_GCM_SHA256, true),
            (suite::TLS13_AES_256_GCM_SHA384, true),
            (suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, true),
            (suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, true),
            (suite::TLS13_CHACHA20_POLY1305_SHA256, false),
            (suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, false),
        ] {
            let mut provider = default_provider();
            provider.cipher_suites = vec![suite];
            let (port, authority, _shown) = tls_server_by(provider, "127.0.0.1", OK);
            ask(port, &authority, is_approved);
        }
    }

    /// Returns whether the program `openssl` has the option `-no_ems`, which turns off
    /// the extended master secret. OpenSSL 3.0 doesn't have it. Panics in a FIPS build
    /// without the option, because the test would then not cover the refusal.
    fn can_leave_out_the_extended_master_secret() -> bool {
        let help = std::process::Command::new("openssl")
            .args(["s_server", "-help"])
            .output();
        let help = help.expect("the program `openssl`");
        let can = [help.stdout, help.stderr]
            .iter()
            .any(|text| String::from_utf8_lossy(text).contains("-no_ems"));
        assert!(
            can || !IS_FIPS,
            "this test needs a later version of OpenSSL, such as 3.5"
        );
        can
    }

    /// Uses `openssl` as the server, because a rustls server can't turn off the
    /// extended master secret.
    #[test]
    fn tls_1_2_without_the_extended_master_secret() {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap().pem();
        let folder = std::env::temp_dir().join(format!("rego-ems-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("both.pem");
        std::fs::write(&file, format!("{cert}{}", key.serialize_pem())).unwrap();
        for (more, is_approved) in [(None, true), (Some("-no_ems"), false)] {
            if more.is_some() && !can_leave_out_the_extended_master_secret() {
                continue;
            }
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
            let port = port.unwrap().port();
            let mut server = std::process::Command::new("openssl")
                .args(["s_server", "-www", "-tls1_2"])
                .args(["-accept", &format!("127.0.0.1:{port}")])
                .arg("-cert")
                .arg(&file)
                .args(more)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("the program `openssl`, version 3 or later");
            let is_up = (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
            });
            let asked = std::panic::catch_unwind(|| ask(port, &cert, is_approved));
            server.kill().unwrap();
            server.wait().unwrap();
            assert!(is_up, "the server starts");
            asked.unwrap();
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
