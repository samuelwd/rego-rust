//! Compares which made-up policies and queries OPA's type checker and ours
//! refuse. `types.sh` starts OPA and runs this program.
//!
//! ```sh
//! types <folder with OPA's socket> <policies> <seed>
//! types <folder with OPA's socket> <file>
//! ```
//!
//! A file holds policies of one module each, with a line `---` between them.
//!
//! If one engine refuses what the other loads, that is a difference, whatever
//! the reason. If both refuse, they agree if OPA has an error with our engine's
//! code, and for a type error also with its line and kind. Otherwise the case
//! is only counted and doesn't fail the run. Known differences are counted
//! separately. A few in 100,000 policies differ because of the order in which
//! OPA checks the rules (`docs/differences.md`). Only a look at the policy can
//! show that, so `src/known.txt` lists these policies.
//!
//! Each policy is loaded a second time, with functions of the host in place of
//! some built-in functions. They are declared with the same types, so the
//! result must be the same.

use rego_rust::{Engine, Function, Host, LoadError, Type, Value, json};
use rego_rust_bench::calls::Draw;
use rego_rust_bench::known;
use rego_rust_bench::server::Server;
use rego_rust_bench::typed;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

type Failure = Box<dyn std::error::Error>;

/// The kinds of type errors, as OPA's messages name them.
const KINDS: [&str; 6] = [
    "match error",
    "invalid argument(s)",
    "undefined ref",
    "arity mismatch",
    "undefined function",
    "too many arguments",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match &args[..] {
        [dir, count, seed] => made(Path::new(dir), count, seed),
        [dir, file] => written(Path::new(dir), file),
        _ => {
            eprintln!("usage: types <folder with OPA's socket> <policies> <seed> | <file>");
            return ExitCode::FAILURE;
        }
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Returns some built-in functions with the types of their arguments and
/// result.
fn twins() -> [(&'static str, Vec<Type>, Type); 5] {
    let text = || vec![Type::String, Type::String];
    [
        ("abs", vec![Type::Number], Type::Number),
        ("indexof", text(), Type::Number),
        ("lower", vec![Type::String], Type::String),
        ("startswith", text(), Type::Boolean),
        ("time.now_ns", vec![], Type::Number),
    ]
}

/// Returns the text with these built-in functions replaced by functions of the
/// host.
fn twin(text: &str) -> String {
    let put = |text: String, (name, ..): (&str, _, _)| text.replace(name, &format!("twin.{name}"));
    twins().into_iter().fold(text.to_owned(), put)
}

/// Returns whether both load, or both fail with the same kind of error at the
/// same line.
fn alike<A, B>(one: &Result<A, LoadError>, other: &Result<B, LoadError>) -> bool {
    let what = |error: &LoadError| {
        let kind = kind(&error.message).to_owned();
        (error.code, error.location.row, kind)
    };
    one.as_ref().err().map(what) == other.as_ref().err().map(what)
}

/// OPA's errors. Each has its code, its message, and its line.
type Errors = Vec<(String, String, u32)>;

fn errors(answer: &Value) -> Option<Errors> {
    let text = |of: &Value, key: &str| {
        of.get_str(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let list = answer.get_str("errors").and_then(Value::items);
    let Some(list) = list else {
        let code = answer.get_str("code")?;
        return Some(vec![(code.to_string(), text(answer, "message"), 0)]);
    };
    let one = |error: &Value| {
        let row = error
            .get_str("location")
            .and_then(|at| at.get_str("row")?.as_number()?.to_i64());
        let row = u32::try_from(row.unwrap_or(0)).unwrap_or(0);
        (text(error, "code"), text(error, "message"), row)
    };
    Some(list.iter().map(one).collect())
}

fn kind(message: &str) -> &str {
    let found = KINDS.iter().find(|kind| message.contains(**kind));
    found.unwrap_or(&"another")
}

fn made(dir: &Path, count: &str, seed: &str) -> Result<bool, Failure> {
    let (count, mut draw): (usize, _) = (count.parse()?, Draw::new(seed.parse()?));
    println!("seed {seed}:");
    run(dir, (0..count).map(|_| typed::made(&mut draw)))
}

fn written(dir: &Path, file: &str) -> Result<bool, Failure> {
    let text = std::fs::read_to_string(file)?;
    let all = text
        .split("---\n")
        .filter(|policy| !policy.trim().is_empty());
    run(dir, all.map(|policy| (policy.to_owned(), Vec::new())))
}

fn run(dir: &Path, all: impl Iterator<Item = (String, Vec<String>)>) -> Result<bool, Failure> {
    let server = Server::new(dir)?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut differ, mut failed, mut twinned) = (0, 0, 0);
    let host = twins().into_iter().fold(Host::default(), |host, one| {
        let name = format!("twin.{}", one.0);
        host.with_function(Function::new(name, one.1, one.2, |_| Ok(None)))
    });
    for (policy, queries) in all {
        let answer = server.send("PUT", "/v1/policies/made", &policy);
        let answer = answer.map_err(|error| format!("{policy}\n{error}"))?;
        let theirs = json::parse(&answer)?;
        let ours = Engine::load(&[("made.rego", &policy)]);
        let other = Engine::load_with_host(&[("made.rego", &twin(&policy))], host.clone());
        if !alike(&ours, &other) {
            twinned += 1;
            println!("{policy}\n  DIFFER with functions of the host's\n");
        }
        let mut hold = |what: [&'static str; 4],
                        theirs: Option<Errors>,
                        ours: Option<&LoadError>,
                        text: &str| {
            let (name, why) = match (&theirs, ours) {
                (None, None) => (what[0], None),
                (Some(errors), Some(ours)) => {
                    let typed = |e: &&(String, String, u32)| e.0 == "rego_type_error";
                    let same = |e: &(String, String, u32)| {
                        e.0 == ours.code.as_str()
                            && (e.0 != "rego_type_error"
                                || e.2 == ours.location.row && kind(&e.1) == kind(&ours.message))
                    };
                    let name = if errors.iter().any(same) {
                        if errors.iter().any(|e| typed(&e)) {
                            what[1]
                        } else {
                            what[2]
                        }
                    } else {
                        what[3]
                    };
                    let shown = std::env::var("SHOW").is_ok_and(|kind| name.contains(&kind));
                    (name, shown.then_some("both refuse it"))
                }
                // OPA depends on the order of statements here, as
                // `docs/differences.md` describes.
                (Some(errors), None) if errors.iter().all(|e| e.0 == "rego_unsafe_var_error") => (
                    "that only OPA refuses, for a variable without a value",
                    None,
                ),
                (Some(errors), None) if errors.iter().all(|e| e.1.ends_with("is undeclared")) => (
                    "that only OPA refuses, for a variable in a template string",
                    None,
                ),
                // A difference in `with`, which `docs/differences.md`
                // describes.
                (None, Some(ours)) if ours.message.contains("and what replaces it takes") => (
                    "that only we refuse, for a function with other arguments",
                    None,
                ),
                (None, Some(ours)) if known::declared_after(ours, text) => (
                    "that only we refuse, for a variable that a later `some` declares",
                    None,
                ),
                _ if known::listed(text) => ("that differ, and are in `known.txt`", None),
                (Some(_), None) => ("DIFFER: OPA alone refuses", Some("OPA alone refuses it")),
                (None, Some(_)) => ("DIFFER: we alone refuse", Some("we alone refuse it")),
            };
            *counts.entry(name).or_default() += 1;
            if let Some(why) = why {
                differ += usize::from(name.starts_with("DIFFER"));
                println!("{text}\n  {why}");
                for (code, message, row) in theirs.iter().flatten() {
                    println!("  opa: {row}: {code}: {message}");
                }
                if let Some(error) = ours {
                    println!("  ours: {error}");
                }
                println!();
            }
        };
        let theirs = errors(&theirs);
        let refused = theirs.is_some();
        hold(
            [
                "policies that both load",
                "policies that both refuse for the same type error",
                "policies that both refuse for something else",
                "policies that both refuse, for another error",
            ],
            theirs,
            ours.as_ref().err(),
            &policy,
        );
        let Some(engine) = ours.ok().filter(|_| !refused) else {
            continue;
        };
        for query in queries {
            // Only the type check matters, so `false` ends the evaluation of
            // the query at once.
            let query = format!("false; {query}");
            let body = format!("{{\"query\": {}}}", json::to_json(&Value::from(&*query)));
            let Ok(answer) = server.send("POST", "/v1/query", &body) else {
                // OPA gave no answer to this query. If OPA still runs, the
                // query is skipped. Otherwise the run fails.
                let health = server.send("GET", "/health", "");
                health.map_err(|error| format!("{policy}query: {query}\n{error}"))?;
                failed += 1;
                continue;
            };
            let answer = json::parse(&answer)?;
            // An error during OPA's evaluation doesn't count as a refusal.
            let theirs = errors(&answer).filter(|e| e.iter().all(|e| e.0.starts_with("rego_")));
            let ours = engine.query(&query);
            if let Ok(other) = &other
                && !alike(&ours, &other.query(&twin(&query)))
            {
                twinned += 1;
                println!("{policy}query: {query}\n  DIFFER with functions of the host's\n");
            }
            hold(
                [
                    "queries that both take",
                    "queries that both refuse for the same type error",
                    "queries that both refuse for something else",
                    "queries that both refuse, for another error",
                ],
                theirs,
                ours.as_ref().err(),
                &format!("{policy}query: {query}"),
            );
        }
    }
    for (what, count) in &counts {
        println!("{count:8} {what}");
    }
    println!("{failed:8} queries that OPA fails at, not compared");
    println!("{twinned:8} that differ with functions of the host's");
    let some = |what: &str| counts.iter().any(|(name, n)| name.contains(what) && *n > 0);
    Ok(differ == 0 && twinned == 0 && some("both load") && some("same type error"))
}
