//! The crate's integration tests: one binary, a module for each subject.
//!
//! OPA's own cases say most about the language and are run by the
//! conformance runner (`docs/conformance.md`). These tests cover what those
//! cases do not: the limits, the refusals and the public API. A few examples
//! of the language stand here too, for a run without OPA's cases.

mod allowed;
mod api;
mod builtins;
mod cancel;
#[cfg(any(feature = "crypto", feature = "fips"))]
mod certificates;
mod changes;
mod costs;
#[cfg(any(feature = "crypto", feature = "fips"))]
mod crypto;
mod data;
mod deep;
mod documents;
mod early;
mod functions;
mod given;
mod hostile;
mod index;
mod input_paths;
mod language;
mod limits;
mod locations;
mod lookups;
mod mocks;
#[cfg(feature = "network")]
mod network;
mod order;
mod planted;
#[cfg(any(feature = "crypto", feature = "fips"))]
mod primitives;
mod print;
mod raw;
mod reading;
mod recorded;
mod refusals;
mod repeated;
#[cfg(any(feature = "crypto", feature = "fips"))]
mod signatures;
mod syntax;
mod types;

use rego_rust::{Engine, EvalError, Options, Value, json};
use std::time::{Duration, Instant};

/// Whether a call is of a function that this build lacks: a feature brings it, and
/// none brings MD5 with `fips`.
fn is_missing(call: &str) -> bool {
    let digests = cfg!(any(feature = "digests", feature = "fips"));
    !cfg!(feature = "digests") && call.contains("md5")
        || !digests && (call.contains("crypto.sha") || call.contains("crypto.hmac."))
        || !cfg!(feature = "graphql") && call.contains("graphql.")
}

/// Every answer to `data.t.p = x`, each as Rego writes it.
fn answers(policy: &str, input: &str, options: &Options) -> Result<Vec<String>, EvalError> {
    let policy = format!("package t\n{policy}");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let input = json::parse(input).expect("the input is JSON");
    let data = json::parse(
        r#"{"n": {"2": "two"}, "xs": [1, 2, 3], "users": {"ann": "admin", "bob": "dev"}}"#,
    )
    .expect("the data is JSON");
    let results = engine.eval(&query, &data, Some(&input), options)?;
    Ok(results.iter().map(|r| r["x"].to_string()).collect())
}

/// The one value of `p`, or `undefined`.
#[track_caller]
fn p(policy: &str) -> String {
    p_with(policy, "{}")
}

#[track_caller]
fn p_with(policy: &str, input: &str) -> String {
    let mut all = answers(policy, input, &Options::default()).expect("the policy evaluates");
    assert!(all.len() < 2, "{all:?}");
    all.pop().unwrap_or_else(|| "undefined".into())
}

/// A rule's value as Rego writes it, `undefined`, or `error`.
fn evaluated(
    engine: &Engine,
    rule: &str,
    data: &Value,
    input: Option<&Value>,
    options: &Options,
) -> String {
    let query = engine
        .query(&format!("data.t.{rule} = x"))
        .expect("the query loads");
    match engine.eval(&query, data, input, options) {
        Err(_) => "error".into(),
        Ok(all) => {
            assert!(all.len() < 2, "{all:?}");
            all.first()
                .map_or_else(|| "undefined".into(), |r| r["x"].to_string())
        }
    }
}

/// Checks what `p` comes to under each of these rules, beside some that all
/// share, with the rule index and lookups and without them.
#[track_caller]
fn agree(shared: &str, data: &str, input: &str, cases: &[(&str, &str)]) {
    let data = json::parse(data).expect("the data is JSON");
    let input = json::parse(input).expect("the input is JSON");
    let mut wrong = Vec::new();
    for (rules, want) in cases {
        let policy = format!("package t\n{shared}\n{rules}\n");
        let modules = [("t.rego", policy.as_str())];
        for (engine, plain) in [
            (Engine::load(&modules), false),
            (Engine::load_unindexed(&modules), true),
        ] {
            let engine = engine.unwrap_or_else(|e| panic!("{e}\n{rules}"));
            let options = Options::default().with_plain(plain);
            let got = evaluated(&engine, "p", &data, Some(&input), &options);
            if got != *want {
                wrong.push(format!(
                    "{rules}\n  want {want}\n  got  {got}, plain: {plain}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The code and the message `Engine::load` refuses a policy with.
#[track_caller]
fn refusal(policy: &str) -> String {
    match Engine::load(&[("t.rego", &format!("package t\n{policy}"))]) {
        Ok(_) => panic!("the policy loads"),
        Err(error) => error.to_string(),
    }
}

fn empty() -> Value {
    Value::object(Vec::new())
}

/// The time that a thread has used, as an ordinary machine would count it.
/// Other work on the machine doesn't count, where the system tells: elsewhere
/// it is the time that has passed. A slow machine gets more, by what a fixed
/// piece of work takes it before and after.
struct Clock {
    used: Option<Duration>,
    passed: Instant,
    pace: f64,
}

impl Clock {
    fn start() -> Clock {
        let pace = Clock::pace();
        Clock {
            used: Clock::used(),
            passed: Instant::now(),
            pace,
        }
    }

    fn elapsed(&self) -> Duration {
        let taken = self.taken();
        taken.div_f64(self.pace.max(Clock::pace()))
    }

    fn taken(&self) -> Duration {
        match (self.used, Clock::used()) {
            (Some(before), Some(now)) => now.saturating_sub(before),
            _ => self.passed.elapsed(),
        }
    }

    /// How many times as long as usual the work takes, from 1 to 10.
    fn pace() -> f64 {
        let usual = if cfg!(debug_assertions) {
            USUAL_DEBUG
        } else {
            USUAL_RELEASE
        };
        let begun = Clock {
            used: Clock::used(),
            passed: Instant::now(),
            pace: 1.0,
        };
        let mut texts = std::collections::BTreeMap::new();
        for i in 0..40_000_u64 {
            texts.insert(i.wrapping_mul(0x9e37_79b9_7f4a_7c15), i.to_string());
        }
        let length: usize = texts.values().map(String::len).sum();
        assert_eq!(length, 188_890);
        (begun.taken().as_secs_f64() / usual).clamp(1.0, 10.0)
    }

    fn used() -> Option<Duration> {
        let nanos = Clock::counted(0)?;
        (nanos > 0).then(|| Duration::from_nanos(nanos))
    }

    /// How long this thread has waited for a processor. This is exact at once,
    /// while the time it has used is counted every few milliseconds.
    fn waited() -> Duration {
        Duration::from_nanos(Clock::counted(1).unwrap_or_default())
    }

    fn counted(at: usize) -> Option<u64> {
        let line = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
        line.split_whitespace().nth(at)?.parse().ok()
    }
}

/// The seconds that the work of `Clock::pace` takes on an idle server.
const USUAL_DEBUG: f64 = 0.012;
const USUAL_RELEASE: f64 = 0.004;
