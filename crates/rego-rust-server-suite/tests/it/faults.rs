//! Every case detects every fault that its answers can have.

use crate::replay::{Fault, play};
use rego_rust_server_suite::case::{Case, read};
use rego_rust_server_suite::cases;
use rego_rust_server_suite::compare::differences;
use rego_rust_server_suite::http::Received;
use rego_rust_server_suite::run::{Judged, Options, Outcome};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

fn all() -> Vec<Case> {
    read(&cases())
        .unwrap()
        .into_iter()
        .flat_map(|area| area.cases)
        .collect()
}

fn strict() -> Options {
    Options {
        strict: true,
        ..Options::default()
    }
}

fn outcome(judged: &Judged) -> Outcome {
    judged.outcome.clone()
}

/// Checks several cases at once, because the cases that test whether a
/// connection stays open spend most of their time waiting.
fn each(check: impl Fn(&Case) + Sync) {
    let next = Mutex::new(all().into_iter());
    thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                loop {
                    let case = next.lock().unwrap().next();
                    let Some(case) = case else { break };
                    check(&case);
                }
            });
        }
    });
}

/// Without a fault, the recorded answers pass their own cases.
#[test]
fn recorded_answers_pass() {
    each(|case| {
        assert_eq!(
            play(case, None, &strict(), outcome),
            Some(Outcome::Same),
            "{}",
            case.name
        );
    });
}

/// Each fault, and the texts that can report it. The differences must contain
/// at least one of these texts.
const FAULTS: [(Fault, &[&str]); 12] = [
    (Fault::Status, &["status "]),
    (Fault::HeaderMissing, &["no header "]),
    (Fault::HeaderChanged, &["header "]),
    (
        Fault::HeaderExtra,
        &["header retry-after is \"1\", expected none"],
    ),
    (Fault::BodyChanged, &["the body"]),
    (
        Fault::BodyMissing,
        &["the body is empty", "no body, expected one"],
    ),
    (Fault::BodyCut, &["the connection was closed within a body"]),
    (
        Fault::TooMuch,
        &[
            "it sent more than its answer",
            "the status line is",
            "a header",
        ],
    ),
    (
        Fault::NoAnswer,
        &["the connection was closed without an answer"],
    ),
    (Fault::BadGzip, &["wrong gzip checksum"]),
    (Fault::WrongOrder, &["the body", "status ", "header ", "/"]),
    (
        Fault::WrongEnd,
        &["it closed the connection", "it left the connection open"],
    ),
];

#[test]
fn every_fault_in_every_answer_fails_its_case() {
    let planted: Mutex<BTreeMap<String, usize>> = Mutex::default();
    each(|case| {
        let answers = case.steps.iter().map(|step| step.answers.len()).sum();
        for place in 0..answers {
            for (fault, says) in FAULTS {
                let Some(outcome) = play(case, Some((place, fault)), &strict(), outcome) else {
                    continue;
                };
                let Outcome::Differs(found) = &outcome else {
                    panic!("{}, answer {place}: {fault:?} gives {outcome:?}", case.name);
                };
                let named = found
                    .iter()
                    .any(|f| says.iter().any(|text| f.contains(text)));
                assert!(
                    named,
                    "{}, answer {place}: {fault:?} gives {found:?}",
                    case.name
                );
                *planted
                    .lock()
                    .unwrap()
                    .entry(format!("{fault:?}"))
                    .or_default() += 1;
            }
        }
    });
    let planted = planted.into_inner().unwrap();
    println!("{planted:?}");
    assert_eq!(planted.len(), FAULTS.len());
}

#[test]
fn a_server_that_never_answers_fails() {
    let case = all().into_iter().find(|c| c.name == "post-allow").unwrap();
    let options = Options {
        patience: Duration::from_millis(200),
        ..strict()
    };
    let outcome = play(&case, Some((1, Fault::Silence)), &options, outcome).unwrap();
    assert_eq!(
        outcome,
        Outcome::Differs(vec!["step 2: no whole answer in time".into()])
    );
}

/// A change of any single value in any recorded JSON body causes a difference
/// that names the value's place. Parts that may vary are left out.
#[test]
fn every_value_of_every_body_is_compared() {
    let mut changed = 0;
    for case in all() {
        for expected in case.steps.iter().flat_map(|step| &step.answers) {
            let Some(body) = &expected.json else { continue };
            let mut places = Vec::new();
            leaves(body, "", &mut places);
            for place in places {
                let mut other = body.clone();
                let value = other.pointer_mut(&place).unwrap();
                *value = match value.take() {
                    Value::Bool(value) => (!value).into(),
                    Value::Null => json!({}),
                    Value::String(text) => format!("{text}x").into(),
                    // The numbers are equal, but written differently.
                    Value::Number(number) if number.to_string() == "1" => {
                        serde_json::from_str("1.0").unwrap()
                    }
                    Value::Number(_) => 77.into(),
                    // The value is an empty array or object.
                    _ => Value::Null,
                };
                let got = Received {
                    status: expected.status,
                    headers: expected.headers.clone(),
                    body: other.to_string().into_bytes(),
                    ends: false,
                };
                let found = differences(expected, &got, false);
                let path = if place.is_empty() { "the body" } else { &place };
                assert!(
                    found.iter().any(|f| f.starts_with(&unescaped(path))),
                    "{}: {place} gives {found:?}",
                    case.name
                );
                changed += 1;
            }
        }
    }
    assert!(changed > 1000, "{changed}");
}

/// Collects the pointers to all values that contain no other values, except
/// those in parts that may vary.
fn leaves(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(open) if open.contains_key("$kind") => {}
        Value::Object(members) if !members.is_empty() => {
            for (name, value) in members {
                let name = name.replace('~', "~0").replace('/', "~1");
                leaves(value, &format!("{path}/{name}"), found);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (place, value) in items.iter().enumerate() {
                leaves(value, &format!("{path}/{place}"), found);
            }
        }
        _ => found.push(path.into()),
    }
}

fn unescaped(pointer: &str) -> String {
    pointer.replace("~1", "/").replace("~0", "~")
}
