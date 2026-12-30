//! Runs the cases against a server, or against OPA to check or record them.

use rego_rust_server_suite::case::{self, Area, Folder, Kind};
use rego_rust_server_suite::run::{Judged, Options, Outcome, Servers, order, record, run};
use rego_rust_server_suite::{cases, folders, http, opa};
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: rego-rust-server-suite <command> [options]

commands:
  run --main <url>    send the cases to a server that is running
      --bare <url>, --configured <url>
                      the servers with the other two folders. Without one, its
                      cases are skipped.
      --admin <url>   where PUT, PATCH and DELETE of the main folder go, if not
                      to --main
      --strict        every case needs OPA's answer, whatever its kind
  opa <path to opa>   start OPA with each folder and check every case strictly
  record <path to opa>
                      start OPA with each folder and record its answers
  list                count the cases by area and kind

options:
  --only <text>       only the cases whose name or area contains the text
  --seed <number>     shuffle the cases that don't depend on others
  --rounds <number>   run them this many times on the same servers (1)";

fn main() -> ExitCode {
    match start() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn start() -> Result<bool, String> {
    let mut words = env::args().skip(1);
    let command = words.next().ok_or(USAGE)?;
    let mut options = Options::default();
    let mut servers = Servers::default();
    let mut rounds = 1;
    let mut opa = None;
    while let Some(word) = words.next() {
        let mut next = || {
            words
                .next()
                .ok_or(format!("{word} needs a value\n\n{USAGE}"))
        };
        let number = |text: String| text.parse().map_err(|_| format!("{text} isn't a number"));
        match word.as_str() {
            "--only" => options.only = Some(next()?),
            "--seed" => options.seed = Some(number(next()?)?),
            "--rounds" => rounds = number(next()?)?,
            "--strict" => options.strict = true,
            "--admin" => {
                servers.admin.insert(Folder::Main, http::host(&next()?)?);
            }
            "--main" | "--bare" | "--configured" => {
                let folder = Folder::ALL.into_iter().find(|f| word[2..] == *f.name());
                servers
                    .folders
                    .insert(folder.unwrap_or_default(), http::host(&next()?)?);
            }
            _ if opa.is_none() && !word.starts_with("--") => opa = Some(PathBuf::from(word)),
            _ => return Err(format!("unknown option {word}\n\n{USAGE}")),
        }
    }
    let mut areas = case::read(&cases())?;
    match (command.as_str(), opa) {
        ("list", None) => {
            list(&areas);
            Ok(true)
        }
        ("run", None) if !servers.folders.is_empty() => {
            rounds_of(&areas, &servers, &options, rounds)
        }
        ("opa", Some(opa)) => {
            options.strict = true;
            let started = opa::start(&opa, &folders())?;
            rounds_of(&areas, &started.servers, &options, rounds)
        }
        ("record", Some(opa)) => {
            let started = opa::start(&opa, &folders())?;
            record_all(&mut areas, &started.servers, &options)
        }
        _ => Err(USAGE.into()),
    }
}

fn record_all(areas: &mut [Area], servers: &Servers, options: &Options) -> Result<bool, String> {
    let before = areas.to_vec();
    let mut failed = 0;
    let chosen = order(&before, options);
    if chosen.is_empty() {
        return Err(NOTHING.into());
    }
    for (area, case) in chosen {
        let mut case = case.clone();
        if let Err(error) = record(&mut case, servers, options) {
            println!("{} / {}: {error}", area.name, case.name);
            failed += 1;
            continue;
        }
        let places = areas.iter_mut().filter(|a| a.name == area.name);
        for place in places
            .flat_map(|a| &mut a.cases)
            .filter(|c| c.name == case.name)
        {
            *place = case.clone();
        }
    }
    for area in areas.iter() {
        case::write(area)?;
    }
    println!("{failed} cases have no recorded answer");
    Ok(failed == 0)
}

/// The error for a run without any case. A script with a misspelled name must
/// not continue as if the cases had passed.
const NOTHING: &str = "no case was run: check --only, --rounds, and the servers";

fn rounds_of(
    areas: &[Area],
    servers: &Servers,
    options: &Options,
    rounds: u64,
) -> Result<bool, String> {
    let (mut good, mut ran) = (true, false);
    for round in 1..=rounds {
        let mut options = options.clone();
        options.seed = options.seed.map(|seed| seed.wrapping_add(round - 1));
        let judged = run(areas, servers, &options);
        println!("round {round}, seed {:?}", options.seed);
        good &= report(&judged, options.strict);
        ran |= judged.iter().any(|one| one.outcome != Outcome::Skipped);
    }
    if ran { Ok(good) } else { Err(NOTHING.into()) }
}

fn report(judged: &[Judged], strict: bool) -> bool {
    let mut counts: BTreeMap<(&str, Kind), [usize; 5]> = BTreeMap::new();
    let mut failed = 0;
    for one in judged {
        let place = match &one.outcome {
            Outcome::Same => 0,
            Outcome::Allowed => 1,
            Outcome::Refused => 2,
            Outcome::Differs(_) => 3,
            Outcome::Skipped => 4,
        };
        counts.entry((one.area, one.case.kind)).or_default()[place] += 1;
        let fails = one.fails(strict);
        failed += usize::from(fails);
        if let Outcome::Differs(found) = &one.outcome {
            println!(
                "{} {} / {}",
                if fails { "FAILED" } else { "differs" },
                one.area,
                one.case.name
            );
            println!("  {} ({})", one.case.about, one.case.source);
            for difference in found.iter().take(8) {
                println!("  {difference}");
            }
            if found.len() > 8 {
                println!("  and {} more", found.len() - 8);
            }
        }
    }
    println!(
        "{:<14} {:<10} {:>6} {:>8} {:>8} {:>8} {:>8}",
        "area", "kind", "same", "allowed", "refused", "differs", "skipped"
    );
    for ((area, kind), [same, allowed, refused, differs, skipped]) in &counts {
        println!(
            "{area:<14} {:<10} {same:>6} {allowed:>8} {refused:>8} {differs:>8} {skipped:>8}",
            shown(*kind)
        );
    }
    println!("{} cases, {failed} failed", judged.len());
    failed == 0
}

fn shown(kind: Kind) -> &'static str {
    match kind {
        Kind::Exact => "exact",
        Kind::ByDesign => "by-design",
        Kind::Documents => "documents",
    }
}

fn list(areas: &[Area]) {
    println!(
        "{:<14} {:>6} {:>10} {:>10}",
        "area", "exact", "by-design", "documents"
    );
    let mut all = [0; 3];
    for area in areas {
        let count = |kind| area.cases.iter().filter(|c| c.kind == kind).count();
        let counts = [
            count(Kind::Exact),
            count(Kind::ByDesign),
            count(Kind::Documents),
        ];
        println!(
            "{:<14} {:>6} {:>10} {:>10}",
            area.name, counts[0], counts[1], counts[2]
        );
        for (sum, one) in all.iter_mut().zip(counts) {
            *sum += one;
        }
    }
    println!("{:<14} {:>6} {:>10} {:>10}", "all", all[0], all[1], all[2]);
}
