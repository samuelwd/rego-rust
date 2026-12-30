//! Compares our engine with OPA on made-up policies: which policies load, which
//! rules have a value, and the values. `policies.sh` runs the whole comparison.
//!
//! ```sh
//! policies write <folder> <policies of each kind> <seed>
//! policies compare <folder> [all]
//! ```
//!
//! It is a difference if OPA refuses a policy that loads here, or if our engine
//! gives a value where OPA has none, has another one, or ends with an error.
//! Where only our engine refuses or ends with an error, the case is counted by
//! its error, which must be one of `CLOSED`. Documented refusals by OPA, sets
//! that OPA prints with duplicate members, and the policies in `known.txt` are
//! counted separately. With `all`, the `CLOSED` cases and the differences in
//! listed policies are printed too.

use rego_rust::{Engine, Options, Value, ValueRef, json};
use rego_rust_bench::calls::Draw;
use rego_rust_bench::cases::comparable;
use rego_rust_bench::known;
use rego_rust_bench::policies::{Case, KINDS};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

type Failure = Box<dyn std::error::Error>;

/// The errors with which our engine may refuse a policy or end an evaluation
/// where OPA has an answer. `docs/differences.md` also describes them.
const CLOSED: [&str; 4] = [
    // In a reference below a document that `with` replaces.
    UNCALLED,
    "rego_unsafe_var_error",
    "rego_recursion_error",
    "eval_conflict_error",
];

/// Part of the message for a function that is named without being called.
const UNCALLED: &str = "used as reference, not called";

/// Part of the message of an OPA internal error. After that error, OPA has no
/// answer to compare.
const UNBOUND: &str = "that requires evaluation";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["write", dir, count, seed] => write(Path::new(dir), count, seed),
        ["compare", dir] => compare(Path::new(dir), false),
        ["compare", dir, "all"] => compare(Path::new(dir), true),
        _ => Err("usage: policies write <folder> <count> <seed> | compare <folder> [all]".into()),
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

/// Writes each case into a folder of its own.
fn write(dir: &Path, count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let cases = dir.join("cases");
    if cases.exists() {
        fs::remove_dir_all(&cases)?;
    }
    for at in 0..count.parse()? {
        for (kind, make) in KINDS {
            write_case(&cases.join(format!("{kind}{at}")), &make(&mut draw))?;
        }
    }
    Ok(true)
}

fn write_case(dir: &Path, case: &Case) -> Result<(), Failure> {
    let load = dir.join("load");
    fs::create_dir_all(&load)?;
    for (at, module) in case.modules.iter().enumerate() {
        fs::write(load.join(format!("{at}.rego")), module)?;
    }
    fs::write(load.join("data.json"), case.data)?;
    fs::write(dir.join("input.json"), case.input)?;
    // One query for all rules at once, and the rules one by one, for when an
    // error in one rule hides the others.
    let each = |path: &String| format!("[y | y := {path}]");
    let whole: Vec<String> = case.asked.iter().map(each).collect();
    fs::write(dir.join("whole"), format!("x := [{}]", whole.join(", ")))?;
    fs::write(dir.join("asked"), case.asked.join("\n") + "\n")?;
    Ok(())
}

/// The result of a question: the value of a document, if any, or an error's
/// code.
type Answer = Result<Option<Value>, String>;

fn shown(answer: &Answer) -> String {
    match answer {
        // `opa eval` prints `1e21` as `1e+21`, whichever form the number has.
        Ok(Some(value)) => json::to_json(value).replace("e+", "e"),
        Ok(None) => "undefined".into(),
        Err(code) => code.clone(),
    }
}

/// Returns the same text for an answer of our engine, with sets written as
/// lists.
fn shown_here(answer: &Answer) -> String {
    match answer {
        Ok(Some(value)) => shown(&Ok(Some(comparable(value, false)))),
        other => shown(other),
    }
}

/// Returns a value read from JSON with the duplicate members of each set
/// removed. JSON writes sets as lists, so our own value shows which lists are
/// sets. Sets inside objects or other sets are left as they are.
fn once(want: &Value, ours: &Value) -> Value {
    if let (Some(all), Some(own)) = (want.items(), ours.items()) {
        if matches!(ours.view(), ValueRef::Set(_)) {
            let mut left: Vec<Value> = Vec::new();
            for one in all {
                if !left.contains(one) {
                    left.push(one.clone());
                }
            }
            return Value::array(left);
        }
        if all.len() == own.len() {
            return Value::array(all.iter().zip(own).map(|(a, b)| once(a, b)).collect());
        }
    }
    want.clone()
}

/// Reads an answer of `opa eval`: the value of `x`, if any, or the errors.
fn read(line: &str) -> Result<Result<Option<Value>, Vec<Value>>, Failure> {
    let answer = json::parse(line)?;
    if let Some(errors) = answer.get_str("errors").and_then(Value::items) {
        return Ok(Err(errors.to_vec()));
    }
    let first = answer.get_str("result").and_then(|r| r.items()?.first());
    let x = first.and_then(|r| r.get_str("bindings")?.get_str("x"));
    Ok(Ok(x.cloned()))
}

fn field<'v>(error: &'v Value, name: &str) -> &'v str {
    error.get_str(name).and_then(Value::as_str).unwrap_or("")
}

/// Returns OPA's answers, or the errors with which OPA refuses the policy.
fn theirs(dir: &Path) -> Result<Result<Vec<Answer>, Vec<Value>>, Failure> {
    let text = fs::read_to_string(dir.join("opa.txt"))?;
    let mut lines = text.lines();
    let whole = match read(lines.next().unwrap_or_default())? {
        Ok(whole) => whole.ok_or("OPA has no answer")?,
        Err(errors) if field(&errors[0], "code").starts_with("rego_") => return Ok(Err(errors)),
        Err(_) => {
            let one = |line| {
                Ok(match read(line)? {
                    Ok(value) => Ok(value),
                    Err(errors) if field(&errors[0], "message").contains(UNBOUND) => {
                        Err(UNBOUND.into())
                    }
                    Err(errors) => Err(field(&errors[0], "code").to_owned()),
                })
            };
            return Ok(Ok(lines.map(one).collect::<Result<_, Failure>>()?));
        }
    };
    let each = whole.items().ok_or("no list")?.iter();
    let each = each.map(|one| Ok(one.items().and_then(|i| i.first()).cloned()));
    Ok(Ok(each.collect()))
}

/// Runs the policy in the three ways that our engine has: with its indexes,
/// without lookups (plain loops), and without the rule index.
fn ours(dir: &Path, asked: &[&str]) -> Result<[Result<Vec<Answer>, String>; 3], Failure> {
    let load = dir.join("load");
    let mut modules = Vec::new();
    while let Ok(text) = fs::read_to_string(load.join(format!("{}.rego", modules.len()))) {
        modules.push((format!("{}.rego", modules.len()), text));
    }
    let modules: Vec<(&str, &str)> = modules.iter().map(|(n, t)| (&**n, &**t)).collect();
    let data = json::parse(&fs::read_to_string(load.join("data.json"))?)?;
    let input = json::parse(&fs::read_to_string(dir.join("input.json"))?)?;
    let run = |indexed, plain| {
        let engine = if indexed {
            Engine::load(&modules)
        } else {
            Engine::load_unindexed(&modules)
        };
        let engine = engine.map_err(|error| match error.message.contains(UNCALLED) {
            true => UNCALLED.to_owned(),
            false => error.code.as_str().to_owned(),
        })?;
        let ask = |path: &&str| {
            let query = engine.query(&format!("x = {path}"));
            let query = query.map_err(|error| error.code.as_str().to_owned())?;
            let options = Options::default().with_plain(plain);
            match engine.eval(&query, &data, Some(&input), &options) {
                Ok(results) => Ok(results.first().map(|r| r["x"].clone())),
                Err(error) => Err(error.code.as_str().to_owned()),
            }
        };
        Ok(asked.iter().map(ask).collect())
    };
    Ok([run(true, false), run(true, true), run(false, false)])
}

#[derive(Default)]
struct Counts {
    policies: usize,
    /// Policies for which OPA gave no answer at all.
    died: usize,
    /// Questions for which OPA's evaluation ended with `UNBOUND`, so there is
    /// no answer to compare.
    unbound: usize,
    /// Answers that are equal once the duplicate members of each set are
    /// removed.
    twice: usize,
    refused: usize,
    values: usize,
    undefined: usize,
    errors: usize,
    /// Refusals and errors that only our engine has, by error code.
    closed: BTreeMap<String, usize>,
    /// Policies that only OPA refuses, as `docs/differences.md` describes.
    open: usize,
    /// Differences in policies that `known.txt` lists.
    listed: usize,
    differ: usize,
    /// Whether the differences that are listed or documented are printed too.
    all: bool,
    shows: Vec<String>,
}

impl Counts {
    fn differs(&mut self, what: String) {
        self.differ += 1;
        self.shows.push(what);
    }

    /// Records that our engine refuses the policy or ends with this error where
    /// OPA doesn't.
    fn closes(&mut self, code: &str, what: String) {
        *self.closed.entry(code.to_owned()).or_default() += 1;
        if !CLOSED.contains(&code) {
            self.differs(what);
        } else if self.all {
            self.shows.push(what);
        }
    }
}

fn compare(dir: &Path, all: bool) -> Result<bool, Failure> {
    let mut counts = Counts {
        all,
        ..Counts::default()
    };
    let mut cases: Vec<_> = fs::read_dir(dir.join("cases"))?.collect::<Result<_, _>>()?;
    cases.sort_by_key(fs::DirEntry::file_name);
    for case in cases {
        let differed = counts.differ;
        compare_case(&case.path(), &mut counts)?;
        if counts.differ > differed && known::listed(&modules_of(&case.path())) {
            counts.listed += counts.differ - differed;
            counts.differ = differed;
            if !all {
                counts.shows.clear();
            }
        }
        for what in std::mem::take(&mut counts.shows) {
            println!("{}", case.path().display());
            println!("{}  {what}\n", modules_of(&case.path()));
        }
    }
    let Counts {
        policies,
        died,
        unbound,
        twice,
        refused,
        values,
        undefined,
        errors,
        closed,
        open,
        listed,
        differ,
        ..
    } = counts;
    let closed: Vec<String> = closed.iter().map(|(k, n)| format!("{n} {k}")).collect();
    println!(
        "{policies} policies: both refuse {refused}; {values} values, {undefined} undefined, {errors} errors; closed here alone: {}; refused by OPA alone, as documented: {open}; not comparable: {died} without an answer, {unbound} that ended early, {twice} that differ in a set's size alone; {listed} differ and are in known.txt; {differ} differ",
        if closed.is_empty() {
            "none".into()
        } else {
            closed.join(", ")
        }
    );
    Ok(differ == 0 && values > 0 && undefined > 0 && refused > 0)
}

/// Returns the text of all modules of a case.
fn modules_of(dir: &Path) -> String {
    let read = |module| fs::read_to_string(dir.join(format!("load/{module}.rego")));
    (0..3).filter_map(|module| read(module).ok()).collect()
}

/// Returns whether rules of one name have a head such as `u.b[k]` and also at
/// least two heads such as `u[k][x]`. OPA gives some of these rules the types
/// of others, so it can refuse such a policy.
fn has_mixed_heads(dir: &Path) -> Result<bool, Failure> {
    let mut names: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for file in fs::read_dir(dir.join("load"))? {
        for line in fs::read_to_string(file?.path())?.lines() {
            let end = line.find(['.', '[', ' ']).unwrap_or(line.len());
            let (name, keys) = line.split_at(end);
            let known = names.entry(name.to_owned()).or_default();
            let after = |keys: &str| keys.starts_with(['.', '[']);
            if keys.starts_with('.') {
                known.0 += 1;
            } else if keys.starts_with('[') && !keys.starts_with("[\"") {
                let rest = keys.split_once(']').map_or("", |(_, rest)| rest);
                known.1 += usize::from(after(rest));
            }
        }
    }
    let mixed = |(fixed, open): &(usize, usize)| *fixed > 0 && *open > 1;
    Ok(names.values().any(mixed))
}

/// Compares one case, counts the results, and keeps the text to print.
fn compare_case(dir: &Path, counts: &mut Counts) -> Result<(), Failure> {
    let asked = fs::read_to_string(dir.join("asked"))?;
    let asked: Vec<&str> = asked.lines().collect();
    counts.policies += 1;
    if fs::read_to_string(dir.join("opa.txt"))?.trim().is_empty() {
        counts.died += 1;
        return Ok(());
    }
    let theirs = theirs(dir).map_err(|why| format!("{}: {why}", dir.display()))?;
    let ours = ours(dir, &asked)?;
    let theirs = match (theirs, &ours[0]) {
        (Err(_), Err(_)) => {
            counts.refused += 1;
            return Ok(());
        }
        (Err(errors), Ok(_)) => {
            let messages: Vec<&str> = errors.iter().map(|e| field(e, "message")).collect();
            let typed = errors.iter().all(|e| field(e, "code") == "rego_type_error");
            if messages.iter().all(|m| m.ends_with("declared above"))
                || typed && has_mixed_heads(dir)?
            {
                counts.open += 1;
                return Ok(());
            }
            counts.differs(format!("OPA refuses it: {}", messages.join("; ")));
            return Ok(());
        }
        (Ok(_), Err(code)) => {
            counts.closes(code, format!("only refused here: {code}"));
            return Ok(());
        }
        (Ok(theirs), Ok(_)) => theirs,
    };
    if theirs.len() != asked.len() {
        return Err(format!("{}: OPA answers {} questions", dir.display(), theirs.len()).into());
    }
    for (at, (path, want)) in asked.iter().zip(&theirs).enumerate() {
        match want {
            Ok(Some(_)) => counts.values += 1,
            Ok(None) => counts.undefined += 1,
            Err(code) if code == UNBOUND => {
                counts.unbound += 1;
                continue;
            }
            Err(_) => counts.errors += 1,
        }
        let mut answers = ours.iter().map(|way| match way {
            Ok(answers) => answers[at].clone(),
            Err(code) => Err(code.clone()),
        });
        let Some(wrong) = answers.find(|answer| shown_here(answer) != shown(want)) else {
            continue;
        };
        if let (Ok(Some(own)), Ok(Some(value))) = (&wrong, want)
            && shown(&Ok(Some(once(value, own)))) == shown_here(&wrong)
        {
            counts.twice += 1;
            continue;
        }
        let what = format!("{path}: OPA {}, ours {}", shown(want), shown_here(&wrong));
        match (&wrong, want) {
            (Err(code), Ok(_)) => counts.closes(code, what),
            _ => {
                counts.differs(what);
            }
        }
    }
    Ok(())
}
