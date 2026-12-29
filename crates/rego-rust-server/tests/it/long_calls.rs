//! The memory of calls that nothing interrupts: which are refused while some still run
//! that nobody waits for, and which never are.

use crate::support::{JSON, OPA_LOG, Server, folder_with};

/// `search` leaves a call behind that goes on for minutes. The others make short ones.
const POLICY: &str = r#"package app

search if regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.text)

parsed := count(yaml.unmarshal(input.text))

read := count(json.unmarshal(input.text))

plain := count(input.text)

guarded if not is_bad

is_bad if yaml.unmarshal(input.text) == 0
"#;

/// Bits in no order, as a search remembers what it has seen.
fn bits(length: usize) -> String {
    let mut last = 7_u32;
    let bit = |_| {
        last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if last >> 31 == 0 { '0' } else { '1' }
    };
    (0..length).map(bit).collect()
}

fn ask(server: &Server, rule: &str, text: &str) -> (u16, String) {
    let text = text.replace('\n', "\\n");
    let body = format!("{{\"input\":{{\"text\":\"{text}\"}}}}");
    let answer = server.post(&format!("/v1/data/app/{rule}"), &[JSON], body.as_bytes());
    (answer.status, answer.body)
}

/// A list as YAML, long enough for a thread of its own.
fn list() -> String {
    "- 1\n".repeat(20_000)
}

/// Asks from as many clients at once as there are threads, and gives what isn't 200.
fn refused(server: &Server, times: usize, rule: &str, text: &str) -> Vec<(u16, String)> {
    let some = || {
        let all = (0..times).map(|_| ask(server, rule, text));
        all.filter(|(status, _)| *status != 200).collect::<Vec<_>>()
    };
    std::thread::scope(|scope| {
        let all: Vec<_> = (0..4).map(|_| scope.spawn(some)).collect();
        let all = all.into_iter();
        all.flat_map(|one| one.join().expect("no panic")).collect()
    })
}

/// One client on all threads, with the largest texts, while nobody has given up: the
/// limit is a byte, and doesn't count.
#[test]
fn an_evaluation_that_somebody_waits_for_is_never_refused_for_memory() {
    let server = Server::start(
        &folder_with(POLICY),
        &[
            "--threads=4",
            "--long-call-bytes=1",
            "--decision-timeout=600",
        ],
    );
    let numbers = format!("[{}1]", "1,".repeat(1_000_000));
    assert_eq!(refused(&server, 3, "read", &numbers), []);
    assert_eq!(refused(&server, 10, "parsed", &list()), []);
}

/// The same client goes on with its short calls beside a long one that it has left.
#[test]
fn an_abandoned_call_leaves_room_for_short_ones() {
    let server = Server::start(
        &folder_with(POLICY),
        &["--threads=4", "--decision-timeout=3"],
    );
    let figure = format!("bytes={}", 4_u64 * 4 * (64 << 20));
    assert!(server.log().contains(&figure), "{}", server.log());
    let (status, body) = ask(&server, "search", &bits(4_000_000));
    assert!(
        status == 500 && body.contains("cancelled"),
        "{status}: {body}"
    );
    assert_eq!(refused(&server, 20, "parsed", &list()), []);
}

/// Without room the whole evaluation ends, and a `not` doesn't make a permit of it.
#[test]
fn without_room_an_evaluation_ends_with_an_error() {
    let access = "package system.authz\n\nallow if input.path[3] != \"closed\"\n\n\
                  allow if not is_bad\n\nis_bad if yaml.unmarshal(input.body.input.text) == 0\n";
    let policies = folder_with(POLICY);
    std::fs::write(policies.join("access.rego"), access).expect("a file");
    let limits = [
        "--threads=4",
        "--decision-timeout=3",
        "--long-call-bytes=1000000",
        "--authorization=basic",
    ];
    let server = Server::start(&policies, &[&limits[..], &OPA_LOG].concat());
    let (status, body) = ask(&server, "guarded", &list());
    assert!(
        status == 200 && body.contains("\"result\":true"),
        "{status}: {body}"
    );
    assert_eq!(ask(&server, "closed", &list()).0, 200);
    assert_eq!(ask(&server, "search", &bits(4_000_000)).0, 500);

    let (status, body) = ask(&server, "guarded", &list());
    assert!(
        status == 503 && body.contains("engine_busy") && !body.contains("result\""),
        "{status}: {body}"
    );
    let (status, body) = ask(&server, "closed", &list());
    let why = "authorization policy failed: engine_busy";
    assert!(status == 503 && body.contains(why), "{status}: {body}");
    // What needs no such call has its answer.
    assert_eq!(ask(&server, "plain", "abc").0, 200);

    // One for each that access let in.
    let lines = server.decisions(5);
    let busy: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("engine_busy"))
        .collect();
    assert!(
        busy.len() == 1
            && busy[0].contains("app/guarded")
            && busy[0].contains("\"result\":\"indeterminate\""),
        "{busy:?}"
    );
}
