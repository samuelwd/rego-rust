//! Our engine with its rule index held against the same engine without: the
//! index may change how long an answer takes, and nothing else. What `print`
//! writes belongs to the answer.

use crate::groups::Made;
use rego_rust::{Engine, EvalCode, EvalError, Host, Limits, LoadCode, Options, Value, json};
use std::fmt;
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
pub struct Counts {
    pub policies: usize,
    /// Policies our engine refuses.
    pub refused: usize,
    /// Policies whose many rules have an index.
    pub indexed: usize,
    pub evaluations: usize,
    /// Evaluations of `p` in which the index passed over some rule for certain:
    /// they end within fewer steps than there are rules, and without the index
    /// do not.
    pub shorter: usize,
    pub values: usize,
    pub errors: usize,
    pub differ: usize,
}

impl fmt::Display for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} policies ({} refused), {} of them indexed; {} evaluations: {} values, {} errors; the index shortened {}; {} differ",
            self.policies,
            self.refused,
            self.indexed,
            self.evaluations,
            self.values,
            self.errors,
            self.shorter,
            self.differ
        )
    }
}

/// An evaluation's answer: the value the rule has, if any.
pub type Answer = Result<Option<Value>, EvalError>;

/// # Panics
/// When the query is refused: both engines would refuse it, and agree on
/// nothing.
pub fn ask(engine: &Engine, rule: &str, input: Option<&Value>, options: &Options) -> Answer {
    let query = engine.query(&format!("x = data.made.{rule}"));
    let query = query.unwrap_or_else(|why| panic!("the query for {rule}: {why}"));
    let none = Value::object(Vec::new());
    let results = engine.eval(&query, &none, input, options)?;
    Ok(results.first().and_then(|r| r.get("x")).cloned())
}

/// The text with one word for each token: no two signatures are the same.
pub fn unsigned(text: &str) -> String {
    let mut parts = text.split("\"eyJ");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out += "\"token\"";
        out += part.split_once('"').map_or("", |(_, rest)| rest);
    }
    out
}

/// The answer to the letter, but for tokens: `1` is not `1.0` here.
pub fn shown(answer: &Answer) -> String {
    match answer {
        Ok(Some(value)) => unsigned(&value.to_string()),
        Ok(None) => "undefined".into(),
        Err(error) => error.to_string(),
    }
}

/// # Panics
/// When a made-up input is no JSON.
pub fn input(text: Option<&str>) -> Option<Value> {
    text.map(|text| json::parse(text).unwrap_or_else(|e| panic!("the input {text}: {e}")))
}

/// The document with some of its strings made no UTF-8, and a few of its keys.
/// Equal strings stay equal, and strings that differ stay so.
pub fn spoiled(value: &Value) -> Value {
    let part = |text: &str| text.bytes().map(usize::from).sum::<usize>();
    let spoil = |text: &str| {
        Value::from_bytes(match part(text) % 3 {
            0 => return text.into(),
            1 => [text.as_bytes(), b"\xff"].concat(),
            _ => [b"\xc3", text.as_bytes()].concat(),
        })
    };
    if let Some(text) = value.as_str() {
        return spoil(text);
    }
    if let Some(items) = value.items() {
        return Value::array(items.iter().map(spoiled).collect());
    }
    let Some(entries) = value.entries() else {
        return value.clone();
    };
    let key = |key: &Value| match key.as_str() {
        Some(text) if part(text) % 7 == 0 => spoil(text),
        _ => key.clone(),
    };
    Value::object(entries.map(|(k, v)| (key(k), spoiled(v))).collect())
}

/// The policy with `true` for each statement that is refused for its types, so
/// that one of those takes no other rule away.
fn well_typed(policy: &str) -> String {
    let mut lines: Vec<&str> = policy.lines().collect();
    for _ in 0..40 {
        let text = lines.join("\n");
        let row = match Engine::load_unindexed(&[("made.rego", &text)]) {
            Err(why) if why.code == LoadCode::Type => why.location.row as usize,
            _ => return text,
        };
        match lines.get_mut(row.wrapping_sub(1)) {
            Some(line) if line.starts_with('\t') && *line != "\ttrue" => *line = "\ttrue",
            _ => return text,
        }
    }
    lines.join("\n")
}

type Lines = Arc<Mutex<Vec<String>>>;

/// A host that keeps what `print` writes.
fn listening() -> (Host, Lines) {
    let lines = Lines::default();
    let own = lines.clone();
    let host = Host::default().with_print(move |at, text| {
        let line = format!("{}: {text}", at.row);
        own.lock().expect("no thread panicked").push(line);
    });
    (host, lines)
}

/// The answer, and the lines printed for it.
fn told(answer: &Answer, lines: &Lines) -> String {
    let lines = std::mem::take(&mut *lines.lock().expect("no thread panicked"));
    match lines.is_empty() {
        true => shown(answer),
        false => format!("{}, printed: {lines:?}", shown(answer)),
    }
}

/// Asks everything of both engines, strict and not, and prints what differs.
///
/// # Panics
/// When one engine loads the policy and the other does not.
pub fn check(made: &Made, counts: &mut Counts) {
    counts.policies += 1;
    let policy = well_typed(&made.policy);
    let modules = [("made.rego", policy.as_str())];
    let ((ours, printed), (theirs, expected)) = (listening(), listening());
    let engines = (
        Engine::load_with_host(&modules, ours),
        Engine::load_unindexed_with_host(&modules, theirs),
    );
    let (with, without) = match engines {
        (Ok(with), Ok(without)) => (with, without),
        (Err(why), Err(_)) => {
            counts.refused += 1;
            println!("refused: {why}");
            return;
        }
        _ => panic!("one engine alone refuses\n{policy}"),
    };
    let own = ["data.made.p", "data.made.f:"];
    let has = |line: &String| own.iter().any(|name| line.starts_with(name));
    counts.indexed += usize::from(with.indexes().iter().any(has));
    let texts = made.inputs.iter().map(Option::as_deref);
    let inputs = texts.flat_map(|text| {
        let input = input(text);
        let raw = input.as_ref().map(spoiled);
        [Some((text, input)), raw.map(|raw| (text, Some(raw)))]
    });
    for (text, input) in inputs.flatten() {
        for strict in [false, true] {
            let options = Options::default().with_strict(strict);
            for rule in &made.asked {
                counts.evaluations += 1;
                let theirs = ask(&without, rule, input.as_ref(), &options);
                let ours = ask(&with, rule, input.as_ref(), &options);
                match &theirs {
                    Ok(None) => {}
                    Ok(Some(_)) => counts.values += 1,
                    Err(_) => counts.errors += 1,
                }
                let (ours, theirs) = (told(&ours, &printed), told(&theirs, &expected));
                if ours != theirs {
                    counts.differ += 1;
                    println!(
                        "{}\nwith the index, `{rule}` differs; strict: {strict}, input: {}\n  without: {}\n  with:    {}\n  index:   {:?}\n",
                        policy,
                        input.as_ref().map_or("none".into(), |i| format!(
                            "{i:?}, from {}",
                            text.unwrap_or_default()
                        )),
                        theirs,
                        ours,
                        with.indexes()
                    );
                }
            }
            let few = options.with_limits(Limits::default().with_steps(made.rules as u64 - 1));
            let ends = |engine| {
                let answer = ask(engine, "p", input.as_ref(), &few);
                !matches!(answer, Err(e) if e.code == EvalCode::Budget)
            };
            counts.shorter += usize::from(ends(&with) && !ends(&without));
            // Messages of an evaluation without enough steps are no part of an answer.
            for lines in [&printed, &expected] {
                lines.lock().expect("no thread panicked").clear();
            }
        }
    }
}
