//! Compares an answer with the recorded one, and describes every difference.
//!
//! A part of a JSON body that the case declares as varying is recorded as its
//! type, such as `{"$kind": "number"}`, with `$has` for the members that it
//! must have. A text whose wording is OPA's own is recorded as `{"$kind":
//! "string", "$seen": "the text"}`.

use crate::case::{Answer, Case};
use crate::http::Received;
use serde_json::{Map, Value, json};

/// Returns the differences between the received answer and the expected one.
/// With `wording`, the texts recorded as `$seen` must be the same too.
#[must_use]
pub fn differences(expected: &Answer, got: &Received, wording: bool) -> Vec<String> {
    let mut found = Vec::new();
    if expected.status != got.status {
        found.push(format!(
            "status {} instead of {}",
            got.status, expected.status
        ));
    }
    for (name, value) in &expected.headers {
        match got.headers.get(name) {
            None => found.push(format!("no header {name}, expected {value:?}")),
            Some(other) if other != value => {
                found.push(format!("header {name} is {other:?} instead of {value:?}"));
            }
            Some(_) => {}
        }
    }
    for (name, value) in &got.headers {
        if !expected.headers.contains_key(name) {
            found.push(format!("header {name} is {value:?}, expected none"));
        }
    }
    if expected.any_body {
        if got.body.is_empty() {
            found.push("no body, expected one".into());
        }
        return found;
    }
    let answer = got.answer(expected.text.is_some());
    match (&expected.json, &answer.json) {
        (Some(expected), Some(got)) => value(expected, got, "", wording, &mut found),
        _ if expected.json != answer.json
            || expected.text != answer.text
            || expected.hex != answer.hex =>
        {
            found.push(format!(
                "the body is {} instead of {}",
                shown(&answer),
                shown(expected)
            ));
        }
        _ => {}
    }
    found
}

fn shown(answer: &Answer) -> String {
    let text = match answer {
        Answer {
            json: Some(json), ..
        } => format!("the JSON {json}"),
        Answer {
            text: Some(text), ..
        } => format!("{text:?}"),
        Answer { hex: Some(hex), .. } => format!("the bytes {hex}"),
        _ => "empty".into(),
    };
    short(&text)
}

fn short(text: &str) -> String {
    match text.char_indices().nth(400) {
        Some((end, _)) => format!("{}... ({} bytes)", &text[..end], text.len()),
        None => text.into(),
    }
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn value(expected: &Value, got: &Value, path: &str, wording: bool, found: &mut Vec<String>) {
    let at = if path.is_empty() { "the body" } else { path };
    match (expected, got) {
        (Value::Object(open), _) if open.contains_key("$kind") => {
            if open["$kind"] != kind(got) {
                found.push(format!("{at} is {got}, expected any {}", open["$kind"]));
            }
            if wording && open.get("$seen").is_some_and(|seen| seen != got) {
                found.push(format!("{at} reads {got} instead of {}", open["$seen"]));
            }
            for (name, wanted) in open
                .get("$has")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                match got.get(name) {
                    None => found.push(format!("{at} has no {name}")),
                    Some(got) => value(wanted, got, &format!("{path}/{name}"), wording, found),
                }
            }
        }
        (Value::Object(expected), Value::Object(got)) => {
            for (name, wanted) in expected {
                match got.get(name) {
                    None => found.push(format!("{at} has no {name:?}, expected {wanted}")),
                    Some(got) => value(wanted, got, &format!("{path}/{name}"), wording, found),
                }
            }
            for (name, got) in got {
                if !expected.contains_key(name) {
                    let got = short(&got.to_string());
                    found.push(format!("{at} has {name:?}, expected no such member: {got}"));
                }
            }
        }
        (Value::Array(expected), Value::Array(got)) => {
            if expected.len() != got.len() {
                found.push(format!(
                    "{at} has {} items instead of {}",
                    got.len(),
                    expected.len()
                ));
            }
            for (place, (wanted, got)) in expected.iter().zip(got).enumerate() {
                value(wanted, got, &format!("{path}/{place}"), wording, found);
            }
        }
        // Numbers are compared as written: 1.0 isn't 1.
        _ if expected != got => {
            let (got, expected) = (short(&got.to_string()), short(&expected.to_string()));
            found.push(format!("{at} is {got} instead of {expected}"));
        }
        _ => {}
    }
}

/// Returns the expected answer without the members in `may_lack` that the
/// received answer doesn't have.
#[must_use]
pub fn without_lacking(expected: &Answer, got: &Received, may_lack: &[String]) -> Answer {
    let mut expected = expected.clone();
    if let (Some(expected), Some(got)) = (&mut expected.json, got.answer(false).json) {
        for pointer in may_lack {
            let names: Vec<_> = pointer.split('/').skip(1).collect();
            remove_lacking(expected, &got, &names);
        }
    }
    expected
}

fn remove_lacking(expected: &mut Value, got: &Value, names: &[&str]) {
    match (names, expected) {
        ([name], Value::Object(expected)) if got.is_object() && got.get(name).is_none() => {
            expected.remove(*name);
        }
        ([_], _) | ([], _) => {}
        ([name, rest @ ..], expected) => {
            for (own, value) in members(expected) {
                let got = match got {
                    Value::Array(items) => own.parse().ok().and_then(|n: usize| items.get(n)),
                    _ => got.get(&own),
                };
                if let Some(got) = got.filter(|_| *name == "*" || own == *name) {
                    remove_lacking(value, got, rest);
                }
            }
        }
    }
}

/// Returns the answer to record. The parts that the case declares as varying
/// are recorded without their values.
///
/// # Errors
/// If a varying part has no member of a name that the case requires.
pub fn recorded(case: &Case, got: &Received, exact_bytes: bool) -> Result<Answer, String> {
    let mut answer = got.answer(exact_bytes);
    if case.varying.contains_key("") {
        let Answer {
            status, headers, ..
        } = answer;
        return Ok(Answer {
            status,
            headers,
            any_body: true,
            ..Answer::default()
        });
    }
    let Some(body) = &mut answer.json else {
        return Ok(answer);
    };
    for (pointer, members) in &case.varying {
        for part in parts(body, pointer) {
            let mut open = Map::from_iter([("$kind".into(), kind(part).into())]);
            let mut has = Map::new();
            for name in members {
                let member = part.get(name);
                let member = member.ok_or(format!("{pointer} has no {name}"))?;
                has.insert(name.clone(), json!({ "$kind": kind(member) }));
            }
            if !has.is_empty() {
                open.insert("$has".into(), has.into());
            }
            *part = open.into();
        }
    }
    for pointer in &case.wording {
        for part in parts(body, pointer) {
            *part = json!({ "$kind": kind(part), "$seen": part.take() });
        }
    }
    Ok(answer)
}

/// Returns the parts that a pointer names. `*` stands for any member or item.
fn parts<'a>(body: &'a mut Value, pointer: &str) -> Vec<&'a mut Value> {
    let mut parts = vec![body];
    for name in pointer.split('/').skip(1) {
        let within = parts.into_iter().flat_map(members);
        parts = within
            .filter(|(own, _)| name == "*" || own == name)
            .map(|(_, v)| v)
            .collect();
    }
    parts
}

/// Returns the items of an array or the members of an object, each with its
/// index or name.
fn members(value: &mut Value) -> Vec<(String, &mut Value)> {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .enumerate()
            .map(|(place, item)| (place.to_string(), item))
            .collect(),
        Value::Object(members) => members.iter_mut().map(|(n, v)| (n.clone(), v)).collect(),
        _ => Vec::new(),
    }
}
