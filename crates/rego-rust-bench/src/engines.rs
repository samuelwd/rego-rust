//! Runs one case on each engine, and judges both answers by the same rules.

use crate::cases::{Case, Want, comparable};
use rego_rust::{Engine, Host, LoadCode, Network, Options, Value, json};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

/// An engine's answer to a case.
#[derive(Debug, Clone)]
pub enum Answer {
    Results(Value),
    /// The evaluation ended with an error. Holds the error's code, if there is
    /// one, and the message.
    Failed(Option<String>, String),
    /// The policy or the query was refused before the evaluation.
    Refused {
        unsupported: bool,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Passed,
    /// Results that differ from OPA's, or results where OPA gives an error.
    /// This is the most serious verdict, because the caller sees no error.
    Wrong,
    /// An error where OPA gives results, or an error that differs from OPA's.
    Error,
    /// Refused at load because the engine doesn't support something.
    Unsupported,
    /// Refused at load for any other reason.
    Refused,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Passed => "passed",
            Verdict::Wrong => "wrong",
            Verdict::Error => "error",
            Verdict::Unsupported => "unsupported",
            Verdict::Refused => "refused",
        }
    }
}

/// Judges an answer. If `codes` is true and the case names an error code, the
/// error must have that code. Only our engine has OPA's codes.
pub fn judge(case: &Case, answer: &Answer, codes: bool) -> Verdict {
    match (&case.want, answer) {
        (Want::Results(want), Answer::Results(got)) => {
            let sort = case.sort_bindings;
            if results(want, sort) == results(got, sort) {
                Verdict::Passed
            } else {
                Verdict::Wrong
            }
        }
        (Want::Error(_), Answer::Results(_)) => Verdict::Wrong,
        (Want::Error(want), Answer::Failed(got, _)) if !codes || want.is_none() || want == got => {
            Verdict::Passed
        }
        (_, Answer::Failed(..)) => Verdict::Error,
        (
            _,
            Answer::Refused {
                unsupported: true, ..
            },
        ) => Verdict::Unsupported,
        // Every case that expects an error expects one during evaluation, not
        // at load.
        (_, Answer::Refused { .. }) => Verdict::Refused,
    }
}

/// Returns a query's results as a set, because they have no order. For
/// `refheads/test-generic-refs.yaml:16`, OPA 1.22.2 itself gives another order
/// than the case lists.
fn results(value: &Value, sort: bool) -> Value {
    let results = comparable(value, sort);
    Value::set(results.items().unwrap_or_default().to_vec())
}

fn input(case: &Case) -> Result<Option<Value>, String> {
    let Some(term) = &case.input_term else {
        return Ok(case.input.clone());
    };
    let engine = Engine::load(&[]).map_err(|e| e.to_string())?;
    let query = engine
        .query(&format!("x = {term}"))
        .map_err(|e| e.to_string())?;
    let none = Value::object(Vec::new());
    let results = engine
        .eval(&query, &none, None, &Options::default())
        .map_err(|e| e.to_string())?;
    Ok(results.first().and_then(|r| r.get("x")).cloned())
}

/// Replaces `test.sleep`, which exists only in OPA's test runner. This function
/// counts for about as long as the sleep, on the assumption that each number
/// takes 10 ns.
const SLEEP: &str = "package runner
sleep(wait) if count(numbers.range(1, time.parse_duration_ns(wait) / 10)) > 0
";

/// Returns the host that our engine gets, with what OPA's test runner provides.
/// No case connects to another machine: all calls go to mocks on this machine
/// or fail before they connect.
pub fn host() -> Host {
    Host::default()
        .with_network(
            Network::to(["localhost"])
                .with_private(vec![
                    (Ipv4Addr::LOCALHOST.into(), 8),
                    (Ipv6Addr::LOCALHOST.into(), 128),
                ])
                .with_max_requests(10_000)
                .with_time(Duration::from_secs(60)),
        )
        .with_runtime(Value::object(Vec::new()))
}

pub fn ours(case: &Case) -> Answer {
    guarded(|| {
        let refused = |e: rego_rust::LoadError| Answer::Refused {
            unsupported: e.code == LoadCode::Unsupported,
            message: e.to_string(),
        };
        let mut names: Vec<String> = (0..case.modules.len())
            .map(|i| format!("test-{i}.rego"))
            .collect();
        let mut texts = case.modules.clone();
        if texts.iter().any(|text| text.contains("test.sleep(")) {
            for text in &mut texts {
                *text = text.replace("test.sleep(", "data.runner.sleep(");
            }
            names.push("runner.rego".into());
            texts.push(SLEEP.into());
        }
        let modules = names
            .iter()
            .map(String::as_str)
            .zip(texts.iter().map(String::as_str));
        let modules: Vec<_> = modules.collect();
        let engine = Engine::load_with_host(&modules, host()).map_err(refused)?;
        let query = engine.query(&case.query).map_err(refused)?;
        let input = input(case).map_err(|e| Answer::Failed(None, format!("the input: {e}")))?;
        // OPA's test runner lets the data win over a rule, and one of its cases
        // depends on that.
        let options = Options::default()
            .with_strict(case.strict)
            .with_data_over_rules(true);
        let results = engine
            .eval(&query, &case.data, input.as_ref(), &options)
            .map_err(|e| Answer::Failed(Some(e.code.as_str().into()), e.to_string()))?;
        let results = results.into_iter().map(|bindings| {
            let entries = bindings
                .into_iter()
                .map(|(name, value)| (name.into(), value));
            Value::object(entries.collect())
        });
        Ok(Answer::Results(Value::array(results.collect())))
    })
}

/// Returns whether regorus reports an unknown built-in function. regorus has no
/// error codes, so this looks for the text of its message.
fn unknown_function(message: &str) -> bool {
    message.contains("could not find function")
}

pub fn regorus(case: &Case) -> Answer {
    guarded(|| {
        let refused = |e: &dyn std::fmt::Display| {
            let message = e.to_string();
            let unsupported = unknown_function(&message);
            Answer::Refused {
                unsupported,
                message,
            }
        };
        let failed = |e: &dyn std::fmt::Display| Answer::Failed(None, e.to_string());
        let mut engine = regorus::Engine::new();
        engine.set_strict_builtin_errors(case.strict);
        for (i, module) in case.modules.iter().enumerate() {
            engine
                .add_policy(format!("test-{i}.rego"), module.clone())
                .map_err(|e| refused(&e))?;
        }
        engine
            .add_data_json(&json::to_json(&case.data))
            .map_err(|e| failed(&e))?;
        let input = match (&case.input_term, &case.input) {
            // regorus evaluates the term itself, so that values such as sets
            // are kept.
            (Some(term), _) => {
                let results = regorus::Engine::new()
                    .eval_query(format!("x = {term}"), false)
                    .map_err(|e| failed(&e))?;
                results.result.first().map(|r| r.bindings["x"].clone())
            }
            (None, Some(input)) => {
                let text = json::to_json(input);
                Some(regorus::Value::from_json_str(&text).map_err(|e| failed(&e))?)
            }
            (None, None) => None,
        };
        if let Some(input) = input {
            engine.set_input(input);
        }
        // regorus checks rules at the first evaluation. Only the message shows
        // whether regorus refused the policy or the evaluation failed.
        let results = engine.eval_query(case.query.clone(), false).map_err(|e| {
            let message = e.to_string();
            if unknown_function(&message) {
                refused(&message)
            } else {
                failed(&message)
            }
        })?;
        let mut out = Vec::new();
        for result in &results.result {
            // regorus also returns a result for a statement that is false or
            // undefined.
            let no = |v: &regorus::Value| {
                matches!(v, regorus::Value::Undefined | regorus::Value::Bool(false))
            };
            if result.expressions.iter().any(|e| no(&e.value)) {
                continue;
            }
            let text = result.bindings.to_json_str().map_err(|e| failed(&e))?;
            out.push(json::parse(&text).map_err(|e| failed(&e))?);
        }
        Ok(Answer::Results(Value::array(out)))
    })
}

/// Runs an engine, and turns a panic into an answer with the code `panic`.
fn guarded(run: impl FnOnce() -> Result<Answer, Answer>) -> Answer {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(answer) | Err(answer)) => answer,
        Err(_) => Answer::Failed(Some("panic".into()), "panic".into()),
    }
}
