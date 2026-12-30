//! Runs OPA's cases on our engine and optionally on regorus.
//!
//! `REGO_CASES` names the folder of cases (`v1/test/cases/testdata/v1` in OPA's
//! repository at v1.22.2). If it is unset, only our own cases (`cases/ours`)
//! run, and the program says that it skipped OPA's.
//!
//! `docs/known-mismatches.txt` lists the cases that our engine is known to
//! fail, each with its verdict. The run fails if a mismatch is not in the list,
//! if a listed case now passes or has another verdict, or if a listed case no
//! longer exists. `--show` and `--list` don't check this.
//!
//! Options: `--regorus` also compares regorus; `--show <text>` prints the
//! answers of both engines to the cases whose id or note contains the text;
//! `--list` prints every mismatch in the format of the list.

use rego_rust_bench::cases::{self, Case, Want};
use rego_rust_bench::engines::{self, Answer, Verdict, judge};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The number of cases in OPA v1.22.2. A folder with another number holds other
/// cases.
const CASES: usize = 2400;

type Tally = BTreeMap<Verdict, usize>;

fn main() -> ExitCode {
    if !own_cases() {
        return ExitCode::FAILURE;
    }
    let Some(dir) = std::env::var_os("REGO_CASES") else {
        println!("skipped: REGO_CASES is not set, so none of OPA's cases was run");
        return ExitCode::SUCCESS;
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let show = args
        .iter()
        .position(|a| a == "--show")
        .and_then(|at| args.get(at + 1));
    let cases = match cases::load(Path::new(&dir)) {
        Ok(cases) => cases,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    std::panic::set_hook(Box::new(|_| {}));
    if let Some(text) = show {
        for case in cases
            .iter()
            .filter(|c| c.id.contains(text) || c.note.contains(text))
        {
            show_case(case);
        }
        return ExitCode::SUCCESS;
    }
    let results: Vec<(&Case, Verdict, Answer)> = cases
        .iter()
        .map(|case| {
            let answer = engines::ours(case);
            (case, judge(case, &answer, true), answer)
        })
        .collect();
    if has("--list") {
        for (case, verdict, answer) in results.iter().filter(|r| r.1 != Verdict::Passed) {
            println!("{} {} # {}", verdict.name(), case.id, why(answer));
        }
        return ExitCode::SUCCESS;
    }
    println!("{} cases; OPA v1.22.2 has {CASES}", cases.len());
    table(
        "rego-rust",
        results.iter().map(|(case, verdict, _)| (*case, *verdict)),
    );
    if has("--regorus") {
        let loose = results
            .iter()
            .map(|(case, _, answer)| (*case, judge(case, answer, false)));
        table("rego-rust, any error where OPA gives one", loose);
        let theirs = cases
            .iter()
            .map(|case| (case, judge(case, &engines::regorus(case), false)));
        table("regorus, any error where OPA gives one", theirs);
    }
    let differences = check(&results);
    if cases.len() != CASES {
        println!("FAILED: {} cases were found, not {CASES}", cases.len());
        return ExitCode::FAILURE;
    }
    if differences > 0 {
        println!("FAILED: {differences} differences from docs/known-mismatches.txt");
        return ExitCode::FAILURE;
    }
    println!("every mismatch is a known one");
    ExitCode::SUCCESS
}

/// Runs our own cases (`cases/ours`), which are counted apart from OPA's.
/// Returns whether all of them passed.
fn own_cases() -> bool {
    let cases = match cases::load(&cases::ours_dir()) {
        Ok(cases) => cases,
        Err(error) => {
            eprintln!("{error}");
            return false;
        }
    };
    let failed: Vec<&Case> = cases
        .iter()
        .filter(|case| judge(case, &engines::ours(case), true) != Verdict::Passed)
        .collect();
    for case in &failed {
        println!("FAILED: {} {}", case.id, case.note);
    }
    let passed = cases.len() - failed.len();
    println!("our own cases, not OPA's: {passed} of {} pass", cases.len());
    failed.is_empty()
}

fn why(answer: &Answer) -> String {
    let text = match answer {
        Answer::Results(value) => value.to_string(),
        Answer::Failed(_, message) | Answer::Refused { message, .. } => message.clone(),
    };
    text.replace('\n', " ").chars().take(160).collect()
}

fn show_case(case: &Case) {
    println!("== {} {}", case.id, case.note);
    for module in &case.modules {
        println!("{module}");
    }
    println!("query: {}", case.query);
    println!("data: {}", case.data);
    if let Some(input) = case
        .input_term
        .clone()
        .or(case.input.as_ref().map(ToString::to_string))
    {
        println!("input: {input}");
    }
    match &case.want {
        Want::Results(value) => println!("want: {value}"),
        Want::Error(code) => println!("want: an error, {code:?}, strict {}", case.strict),
    }
    let ours = engines::ours(case);
    println!("ours: {} {}", judge(case, &ours, true).name(), why(&ours));
    let theirs = engines::regorus(case);
    println!(
        "regorus: {} {}\n",
        judge(case, &theirs, false).name(),
        why(&theirs)
    );
}

fn table<'c>(name: &str, results: impl Iterator<Item = (&'c Case, Verdict)>) {
    let mut all = Tally::new();
    let mut folders: BTreeMap<&str, Tally> = BTreeMap::new();
    for (case, verdict) in results {
        *all.entry(verdict).or_default() += 1;
        *folders
            .entry(&case.folder)
            .or_default()
            .entry(verdict)
            .or_default() += 1;
    }
    let kinds = [
        Verdict::Passed,
        Verdict::Wrong,
        Verdict::Error,
        Verdict::Unsupported,
        Verdict::Refused,
    ];
    let line = |tally: &Tally| {
        let counts = kinds.map(|k| format!("{:>11}", tally.get(&k).copied().unwrap_or(0)));
        counts.join(" ")
    };
    let names = kinds.map(|k| format!("{:>11}", k.name())).join(" ");
    println!("\n{name}\n{:34} {names}", "folder");
    for (folder, tally) in &folders {
        // A folder is listed only if at least one of its cases doesn't pass.
        if tally.len() > 1 || !tally.contains_key(&Verdict::Passed) {
            println!("{folder:34} {}", line(tally));
        }
    }
    println!("{:34} {}", "all", line(&all));
}

fn known_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/known-mismatches.txt")
}

/// Compares the mismatches with the list, and returns the number of
/// differences.
fn check(results: &[(&Case, Verdict, Answer)]) -> usize {
    let text = std::fs::read_to_string(known_path()).unwrap_or_default();
    let mut known: BTreeMap<&str, &str> = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        // `--list` writes the reason after ` # `.
        let entry = line.split_once(" # ").map_or(line, |(entry, _)| entry);
        if let Some((verdict, id)) = entry.split_once(' ') {
            known.insert(id.trim(), verdict);
        }
    }
    let mut differences = 0;
    for (case, verdict, answer) in results {
        let listed = known.remove(case.id.as_str()).unwrap_or("passed");
        if listed != verdict.name() {
            differences += 1;
            let (id, now) = (&case.id, verdict.name());
            println!("{id}: listed as {listed}, now {now}: {}", why(answer));
        }
    }
    for id in known.keys() {
        differences += 1;
        println!("{id}: listed, and no case");
    }
    differences
}
