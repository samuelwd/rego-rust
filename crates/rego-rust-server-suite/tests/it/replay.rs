//! A server for one case. It expects exactly the requests of the case and plays
//! back the recorded answers, with a fault if one is planted.

use rego_rust_server_suite::case::{Answer, Case, Folder, Step};
use rego_rust_server_suite::run::{Judged, Options, Servers, run};
use rego_rust_server_suite::{case::Area, gzip, http};
use serde_json::{Map, Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Status,
    HeaderMissing,
    HeaderChanged,
    HeaderExtra,
    BodyChanged,
    BodyMissing,
    /// Fewer bytes than announced, and then the connection ends.
    BodyCut,
    /// Extra bytes after the answer.
    TooMuch,
    /// The connection ends without an answer.
    NoAnswer,
    /// No answer, on a connection that stays open.
    Silence,
    /// A compressed body with a wrong checksum.
    BadGzip,
    /// The answers to pipelined requests in the opposite order.
    WrongOrder,
    /// The server closes a connection that should stay open, or keeps one open
    /// that it should close.
    WrongEnd,
    /// Not a fault: other wording in the texts that a server may word
    /// differently.
    OtherWording,
}

/// Runs one case against a server that has the fault in the answer at `place`,
/// counted over the whole case. Returns `None` if the fault can't change that
/// answer.
pub fn play<T>(
    case: &Case,
    fault: Option<(usize, Fault)>,
    options: &Options,
    see: impl FnOnce(&Judged) -> T,
) -> Option<T> {
    let all: Vec<_> = case
        .steps
        .iter()
        .flat_map(|s| s.answers.iter().map(move |a| (s, a)))
        .collect();
    if let Some((place, fault)) = fault
        && !applies(all[place].0, all[place].1, fault)
    {
        return None;
    }
    Some(both(case, case, fault, options, see))
}

/// Serves the answers of one case to another case with the same requests.
pub fn play_other<T>(
    served: &Case,
    asked: &Case,
    options: &Options,
    see: impl FnOnce(&Judged) -> T,
) -> T {
    both(served, asked, None, options, see)
}

fn both<T>(
    served: &Case,
    asked: &Case,
    fault: Option<(usize, Fault)>,
    options: &Options,
    see: impl FnOnce(&Judged) -> T,
) -> T {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let mut servers = Servers::default();
    for folder in Folder::ALL {
        servers.folders.insert(folder, host.clone());
    }
    let areas = [Area {
        name: "one".into(),
        path: "one".into(),
        cases: vec![asked.clone()],
    }];
    thread::scope(|scope| {
        let server = scope.spawn(|| serve(&listener, served, &host, fault));
        let judged = run(&areas, &servers, options);
        // If the server still waits for connections, these connections let its
        // thread end.
        while !server.is_finished() {
            drop(TcpStream::connect(&host));
            thread::sleep(Duration::from_millis(1));
        }
        see(&judged[0])
    })
}

fn applies(step: &Step, answer: &Answer, fault: Fault) -> bool {
    let open = answer
        .json
        .as_ref()
        .is_some_and(|json| json.to_string().contains("$seen"));
    match fault {
        Fault::HeaderMissing | Fault::HeaderChanged => answer
            .headers
            .keys()
            .any(|name| name != "connection" && name != "content-encoding"),
        Fault::BodyChanged => {
            answer.json.is_some() || answer.text.is_some() || answer.hex.is_some()
        }
        Fault::BodyMissing | Fault::BodyCut => body(answer, fault).is_some(),
        Fault::BadGzip => answer.headers.contains_key("content-encoding"),
        Fault::WrongOrder => step.raw.is_some() && step.answers.first() != step.answers.last(),
        // The client doesn't read past the last answer on a connection that
        // closes. A body that has no length and isn't sent in chunks ends only
        // when the connection does.
        Fault::TooMuch => {
            step.raw
                .as_ref()
                .is_none_or(|raw| raw.closes == Some(false))
                && !closes(answer)
        }
        Fault::WrongEnd => step.raw.is_some(),
        Fault::OtherWording => open,
        _ => true,
    }
}

fn closes(answer: &Answer) -> bool {
    answer
        .headers
        .get("connection")
        .is_some_and(|value| value == "close")
}

fn serve(listener: &TcpListener, case: &Case, host: &str, fault: Option<(usize, Fault)>) {
    let mut place = 0;
    let mut open: Option<TcpStream> = None;
    for step in &case.steps {
        let own = |at: usize| {
            fault
                .filter(|(wanted, _)| *wanted == at)
                .map(|(_, fault)| fault)
        };
        if let Some(raw) = &step.raw {
            let mut stream = listener.accept().unwrap().0;
            // The client may close the connection before the server has read
            // everything.
            if !expect(&mut stream, &raw.bytes(host)) {
                return;
            }
            let faults: Vec<_> = (0..step.answers.len()).map(|n| own(place + n)).collect();
            let mut answers: Vec<_> = step
                .answers
                .iter()
                .zip(&faults)
                .zip(&raw.methods)
                .map(|((answer, fault), method)| bytes(answer, method, *fault))
                .collect();
            if faults.contains(&Some(Fault::WrongOrder)) {
                answers.reverse();
            }
            if let Some(cut) = faults.iter().position(|f| *f == Some(Fault::BodyCut)) {
                answers.truncate(cut + 1);
            }
            let _ = stream.write_all(&answers.concat());
            place += step.answers.len();
            let wrong = faults.contains(&Some(Fault::WrongEnd));
            if faults.contains(&Some(Fault::NoAnswer)) || faults.contains(&Some(Fault::BodyCut)) {
                return;
            }
            if (raw.closes == Some(true)) == wrong || faults.contains(&Some(Fault::Silence)) {
                // The connection stays open until the client closes it.
                let _ = stream.read(&mut [0]);
            }
            continue;
        }
        let request = step.request.as_ref().unwrap();
        let wanted = http::bytes(request, host).unwrap();
        let answer = &step.answers[0];
        let fault = own(place);
        let answered = bytes(answer, &request.method, fault);
        place += 1;
        if let Some(at) = step.at_once {
            thread::scope(|scope| {
                for number in 0..at.connections {
                    let mut stream = listener.accept().unwrap().0;
                    let (wanted, answered) = (&wanted, &answered);
                    let good = bytes(answer, &request.method, None);
                    scope.spawn(move || {
                        for time in 0..at.times {
                            if !expect(&mut stream, wanted) {
                                return;
                            }
                            // One wrong answer among all of them must be enough
                            // to fail the case.
                            let wrong = number == at.connections / 2 && time == at.times / 2;
                            let _ = stream.write_all(if wrong { answered } else { &good });
                            if wrong && matches!(fault, Some(Fault::NoAnswer | Fault::BodyCut)) {
                                return;
                            }
                        }
                    });
                }
            });
            continue;
        }
        let mut stream = open.take().unwrap_or_else(|| listener.accept().unwrap().0);
        if !expect(&mut stream, &wanted) {
            return;
        }
        let _ = stream.write_all(&answered);
        if fault == Some(Fault::Silence) {
            // The connection stays open until the client closes it.
            let _ = stream.read(&mut [0]);
        }
        if matches!(
            fault,
            Some(Fault::NoAnswer | Fault::BodyCut | Fault::Silence)
        ) {
            return;
        }
        if !closes(answer) {
            open = Some(stream);
        }
    }
}

/// Reads exactly the bytes that the case sends. Returns `false` if the client
/// closed the connection.
fn expect(stream: &mut TcpStream, wanted: &[u8]) -> bool {
    let mut got = vec![0; wanted.len()];
    if stream.read_exact(&mut got).is_err() {
        return false;
    }
    assert!(got == wanted, "the case sent something else");
    true
}

/// Returns the body to send, before compression, or `None` if the answer has no
/// body.
fn body(answer: &Answer, fault: Fault) -> Option<Vec<u8>> {
    if answer.any_body {
        return Some(b"anything".to_vec());
    }
    if let Some(json) = &answer.json {
        let mut json = filled(json, fault == Fault::OtherWording);
        if fault == Fault::BodyChanged {
            json = match json {
                Value::Object(mut members) => {
                    members.insert("unexpected".into(), Value::Null);
                    members.into()
                }
                other => json!([other]),
            };
        }
        return Some(json.to_string().into_bytes());
    }
    let mut body = match (&answer.text, &answer.hex) {
        (Some(text), _) => text.clone().into_bytes(),
        (_, Some(hex)) => {
            let pairs = (0..hex.len()).step_by(2);
            pairs
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        }
        _ => return None,
    };
    if fault == Fault::BodyChanged {
        *body.last_mut()? ^= 1;
    }
    Some(body)
}

/// Returns a value that matches the recorded one, with a value in each place
/// that may vary.
fn filled(value: &Value, other_wording: bool) -> Value {
    match value {
        Value::Object(open) if open.contains_key("$kind") => {
            if let Some(seen) = open.get("$seen") {
                return match seen {
                    seen if !other_wording => seen.clone(),
                    Value::Object(_) => json!({"other": "words"}),
                    _ => "other words".into(),
                };
            }
            match open["$kind"].as_str().unwrap() {
                "null" => Value::Null,
                "boolean" => true.into(),
                "number" => 7.into(),
                "string" => "text".into(),
                "array" => json!([1]),
                _ => {
                    let has = open.get("$has").and_then(Value::as_object);
                    let members = has.into_iter().flatten();
                    Map::from_iter(members.map(|(n, v)| (n.clone(), filled(v, other_wording))))
                        .into()
                }
            }
        }
        Value::Object(members) => {
            let members = members
                .iter()
                .map(|(n, v)| (n.clone(), filled(v, other_wording)));
            Map::from_iter(members).into()
        }
        Value::Array(items) => items.iter().map(|v| filled(v, other_wording)).collect(),
        other => other.clone(),
    }
}

fn bytes(answer: &Answer, method: &str, fault: Option<Fault>) -> Vec<u8> {
    let is = |other| fault == Some(other);
    if is(Fault::NoAnswer) || is(Fault::Silence) {
        return Vec::new();
    }
    let status = answer.status + u16::from(is(Fault::Status));
    let mut head = format!("HTTP/1.1 {status} Reason\r\nDate: today\r\n");
    let mut changed = false;
    for (name, value) in &answer.headers {
        let plain = name != "connection" && name != "content-encoding" && !changed;
        if plain && (is(Fault::HeaderMissing) || is(Fault::HeaderChanged)) {
            changed = true;
            if is(Fault::HeaderChanged) {
                head += &format!("{name}: {value}x\r\n");
            }
            continue;
        }
        head += &format!("{name}: {value}\r\n");
    }
    if is(Fault::HeaderExtra) {
        head += "Retry-After: 1\r\n";
    }
    let mut body = body(answer, fault.unwrap_or(Fault::Status)).unwrap_or_default();
    if is(Fault::BodyMissing) {
        body.clear();
    }
    if answer.headers.contains_key("content-encoding") && !body.is_empty() {
        body = gzip::wrap(&body);
        if is(Fault::BadGzip) {
            let place = body.len() - 6;
            body[place] ^= 1;
        }
    }
    if method != "HEAD" && status != 204 && status != 304 {
        head += &format!("Content-Length: {}\r\n", body.len());
    }
    let mut out = head.into_bytes();
    out.extend(b"\r\n");
    if is(Fault::BodyCut) {
        body.pop();
    }
    out.extend(body);
    if is(Fault::TooMuch) {
        out.extend(b"more");
    }
    out
}
