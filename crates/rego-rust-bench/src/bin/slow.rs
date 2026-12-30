//! Times inputs that once took far longer than their size explains.
//!
//! ```sh
//! cargo run --release -p rego-rust-bench --bin slow
//! ```
//!
//! Each line gives the median of three runs. `docs/speed-improvements.md` has
//! the results of this version and of the versions before each fix.

use rego_rust::{Engine, Options, Value, json};
use std::process::ExitCode;
use std::time::Instant;

type Failure = Box<dyn std::error::Error>;
type Run = Box<dyn Fn() -> Result<(), Failure>>;

fn main() -> ExitCode {
    match time_all() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn time_all() -> Result<(), Failure> {
    let only = std::env::args().nth(1);
    for (name, run) in cases()? {
        if only.as_deref().is_some_and(|only| only != name) {
            continue;
        }
        let mut times = Vec::new();
        for _ in 0..3 {
            let start = Instant::now();
            run()?;
            times.push(start.elapsed());
        }
        times.sort_unstable();
        println!("{name} median_ms={:.2}", times[1].as_secs_f64() * 1000.0);
    }
    Ok(())
}

fn cases() -> Result<Vec<(&'static str, Run)>, Failure> {
    let rules: String = (0..12_000)
        .map(|i| format!("q[{i}] if input.a == {i}\nr{i} if data.p.q[input.b]\n"))
        .collect();
    let rules = format!("package p\n{rules}");
    let line = format!(r#"{{"t": "[{}1]"}}"#, "1,".repeat(200_000));
    let texts = format!(
        r#"{{"a": "{}", "b": "{}a"}}"#,
        "a".repeat(400_000),
        "é".repeat(200_000),
    );
    let exponents = format!("[{}1]", "1e19000,".repeat(20_000));
    let digits: Vec<String> = (100..400)
        .map(|i| format!("{}{i}", "7".repeat(10_000)))
        .collect();
    let digits = format!(r#"{{"n": [{}]}}"#, digits.join(","));
    Ok(vec![
        (
            "rules",
            Box::new(move || Ok(Engine::load(&[("p.rego", &rules)]).map(drop)?)),
        ),
        ("yaml", evaluate("yaml.is_valid(input.t)", &line)?),
        ("trim", evaluate("count(trim(input.a, input.b))", &texts)?),
        (
            "exponents",
            Box::new(move || Ok(json::parse(&exponents).map(drop)?)),
        ),
        ("digits", evaluate("count(sort(input.n))", &digits)?),
    ])
}

fn evaluate(call: &str, input: &str) -> Result<Run, Failure> {
    let policy = format!("package p\n\nr := {call}\n");
    let engine = Engine::load(&[("p.rego", &policy)])?;
    let query = engine.query("data.p.r = x")?;
    let (data, input) = (json::parse("{}")?, json::parse(input)?);
    Ok(Box::new(move || {
        let results = engine.eval(&query, &data, Some(&input), &Options::default())?;
        let found: Option<&Value> = results.first().and_then(|r| r.get("x"));
        found.map(drop).ok_or_else(|| "no answer".into())
    }))
}
