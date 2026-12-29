//! Compares our engine with OPA on made-up loops over long lists, which it
//! looks up in tables. `joins.sh` does all of it.
//!
//! ```sh
//! joins write <folder> <rules> <seed>
//! joins compare <folder>
//! joins raw <rules> <seed>
//! ```
//!
//! `raw` leaves OPA out, whose input is JSON and holds no such string: it makes some
//! strings of the documents no UTF-8, and holds lookups against plain loops.

use rego_rust::{Engine, Options, Value, json};
use rego_rust_bench::calls::Draw;
use rego_rust_bench::cases::comparable;
use rego_rust_bench::indexed::spoiled;
use rego_rust_bench::joins::{BASE, documents, rule};
use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["write", dir, count, seed] => write(Path::new(dir), count, seed),
        ["compare", dir] => compare(Path::new(dir)),
        ["raw", count, seed] => raw(count, seed),
        _ => Err(
            "usage: joins write <folder> <rules> <seed> | compare <folder> | raw <rules> <seed>"
                .into(),
        ),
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

/// Writes each rule as a file of its own, so that one that is refused or ends
/// with an error hides no other.
fn write(dir: &Path, count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let rules = dir.join("rules");
    if rules.exists() {
        fs::remove_dir_all(&rules)?;
    }
    fs::create_dir_all(&rules)?;
    let (data, input) = documents(&mut draw);
    fs::write(dir.join("data.json"), data)?;
    fs::write(dir.join("input.json"), input)?;
    fs::write(dir.join("base.rego"), BASE)?;
    for at in 0..count.parse()? {
        let policy = format!("package calls\n\n{}", rule(&format!("r{at}"), &mut draw));
        fs::write(rules.join(format!("r{at}.rego")), policy)?;
    }
    Ok(true)
}

/// Holds our engine with its lookups against the same without them.
fn raw(count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let (data, input) = documents(&mut draw);
    let (data, input) = (
        spoiled(&json::parse(&data)?),
        spoiled(&json::parse(&input)?),
    );
    let (mut total, mut some, mut errors, mut differ) = (0, 0, 0, 0);
    for at in 0..count.parse()? {
        let policy = format!("package calls\n\n{}", rule(&format!("r{at}"), &mut draw));
        let modules = [("base.rego", BASE), ("rule.rego", &*policy)];
        let Ok(engine) = Engine::load(&modules) else {
            continue;
        };
        let query = engine.query(&format!("x = data.calls.r{at}"))?;
        let ask = |plain| match engine.eval(
            &query,
            &data,
            Some(&input),
            &Options::default().with_plain(plain),
        ) {
            Ok(results) => Ok(results.first().map(|r| r["x"].clone())),
            Err(error) => Err(error.code),
        };
        let want = ask(true);
        total += 1;
        let filled = |x: &Value| x.items().is_some_and(|i| !i.is_empty());
        some += usize::from(matches!(&want, Ok(Some(x)) if filled(x)));
        errors += usize::from(want.is_err());
        // Until the lists have their tables.
        if let Some(wrong) = (0..12).map(|_| ask(false)).find(|ours| *ours != want) {
            differ += 1;
            println!("{policy}  plain:  {want:?}\n  lookup: {wrong:?}\n");
        }
    }
    println!(
        "strings that are not UTF-8, seed {seed}: {total} loops, {some} with answers and {errors} with an error; {differ} differ; {} bytes of tables",
        data.lookup_bytes()
    );
    Ok(differ == 0 && some > 0)
}

/// Holds each answer against OPA's: one JSON text a line, after the rule's
/// name. The order of an array counts, and so does a number's text.
fn compare(dir: &Path) -> Result<bool, Failure> {
    let data = json::parse(&fs::read_to_string(dir.join("data.json"))?)?;
    let input = json::parse(&fs::read_to_string(dir.join("input.json"))?)?;
    let (mut total, mut some, mut errors, mut differ) = (0, 0, 0, 0);
    for line in fs::read_to_string(dir.join("opa.txt"))?.lines() {
        let (name, answer) = line.split_once(' ').ok_or("a line without an answer")?;
        let theirs = json::parse(answer)?;
        let policy = fs::read_to_string(dir.join("rules").join(format!("{name}.rego")))?;
        let want = match theirs.get_str("errors").and_then(Value::items) {
            Some(errors) => errors.first().and_then(|e| e.get_str("code")).cloned(),
            None => theirs
                .get_str("result")
                .and_then(|r| r.items()?.first()?.get_str("bindings")?.get_str("x"))
                .cloned(),
        };
        let want = want.unwrap_or(Value::null());
        total += 1;
        some += usize::from(want.items().is_some_and(|i| !i.is_empty()));
        errors += usize::from(want.as_str().is_some());
        let modules = [("base.rego", BASE), ("rule.rego", &*policy)];
        let ours = match Engine::load(&modules) {
            Err(error) => vec![Value::from(error.code.as_str())],
            Ok(engine) => {
                let query = engine.query(&format!("x = data.calls.{name}"))?;
                // Until the lists have their tables, which all rules share.
                let once = |_| {
                    let ends = engine.eval(&query, &data, Some(&input), &Options::default());
                    match ends {
                        Ok(results) => results
                            .first()
                            .map_or(Value::null(), |r| comparable(&r["x"], false)),
                        Err(error) => Value::from(error.code.as_str()),
                    }
                };
                (0..12).map(once).collect()
            }
        };
        // `opa eval` prints `1e21` as `1e+21`, whatever it holds.
        let text = |value: &Value| json::to_json(value).replace("e+", "e");
        // Two refusals agree, whichever fault each names first.
        let refused = |v: &Value| v.as_str().is_some_and(|code| code.starts_with("rego_"));
        let same = |ours: &Value| text(ours) == text(&want) || refused(ours) && refused(&want);
        if let Some(wrong) = ours.iter().find(|ours| !same(ours)) {
            differ += 1;
            println!("{policy}  opa:  {want}\n  ours: {wrong}\n");
        }
    }
    println!(
        "{total} loops: OPA has answers for {some} and an error for {errors}; {differ} differ; {} bytes of tables",
        data.lookup_bytes()
    );
    Ok(differ == 0 && total > 0)
}
