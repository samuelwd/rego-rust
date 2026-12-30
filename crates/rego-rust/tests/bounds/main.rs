//! Tests how much memory and time one call of each built-in function may take.
//!
//! Each function gets expensive arguments (`shapes.rs`): first one expensive
//! argument at a time, with small ones beside it, and then combinations of all
//! of them. For each call, the test checks two bounds:
//!
//! - the peak resident memory above the initial baseline, against `most_memory`;
//! - the elapsed time, against an estimate of the fewest steps that produce the
//!   same outcome.
//!
//! Each function runs in a process of its own, because the peak belongs to the
//! whole process. `BOUNDS_REPORT=1` prints the most that each function took,
//! `BOUNDS_ONLY=json.` runs the functions whose names start with this text,
//! `BOUNDS_CALLS=9000` makes more calls, `BOUNDS_LENGTH=300000` makes the
//! arguments longer, and `BOUNDS_STEPS=20000000` and `BOUNDS_SIZE=67108864`
//! raise the limits of each call. The test allows four times the bound on time,
//! because a machine can be slow or busy, and calls that are slow by design
//! exceed even that. `BOUNDS_SLOWER=1` checks the bound itself.
//!
//! The kernel reports the peak (`VmHWM`). An allocator that counts would need
//! `unsafe`, which this repository doesn't use. The peak doesn't include memory
//! that is allocated but never touched. For that, a limit on the process's
//! address space ends a process that allocates too much.
//!
//! The test needs every built-in function, so it only runs with all their
//! features. In a FIPS build, which has no MD5, it runs all other functions.
#![cfg(all(
    target_os = "linux",
    any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"),
    feature = "graphql",
    feature = "json-schema"
))]

mod shapes;
mod stops;

use rego_rust::{Engine, EvalCode, Limits, Options, Value};
use shapes::{Shapes, shapes};
use std::fmt::Write as _;
use std::fs;
use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Each function with the kinds of its arguments.
const FUNCTIONS: &str = include_str!("functions.txt");

/// The functions of this build. In a FIPS build, the functions that use MD5 are missing.
fn functions() -> impl DoubleEndedIterator<Item = &'static str> {
    let is_here = |line: &&str| {
        !cfg!(any(feature = "fips", feature = "fips-aws-lc")) || !line.contains("md5")
    };
    FUNCTIONS.lines().filter(is_here)
}

/// Code without optimization is slower, so the test makes fewer and smaller
/// calls.
const DEBUG: bool = cfg!(debug_assertions);

/// The limits of each evaluation, unless the environment sets others.
const SIZE: u64 = 4 << 20;
const STEPS: u64 = if DEBUG { 100_000 } else { 1_000_000 };

/// How long the arguments are, in bytes.
const LENGTH: u64 = if DEBUG { 20_000 } else { 100_000 };

/// About how many combinations of arguments each function gets, in addition to
/// the calls that vary one argument at a time.
const CALLS: u64 = if DEBUG { 60 } else { 1000 };

/// The memory for stacks and compiled patterns. A schema that refers to itself
/// goes 5,000 levels deep, which takes 2 MB, and up to 26 MB in a build that
/// isn't optimized. Such a call uses little other memory, so `most_memory` has
/// room for it.
const STACKS: u64 = if DEBUG { 24 << 20 } else { 8 << 20 };

/// Returns the most memory that a call may take, in bytes. This is twice the
/// limit on size (the limit is an estimate, and a list doubles its space when
/// it is full), two copies of an argument, and `STACKS`. The memory plan of the
/// server relies on this bound (`docs/server.md`, "Memory").
fn most_memory() -> u64 {
    let most = 2 * most_size() + 2 * asked_for("BOUNDS_LENGTH", LENGTH) + STACKS;
    asked_for("BOUNDS_MOST", most)
}

/// The most time for each step, and for the call itself, in nanoseconds.
const STEP: u64 = if DEBUG { 30_000 } else { 1_000 };
const CALL: u64 = if DEBUG { 3_000_000 } else { 100_000 };

/// The most time in nanoseconds for each byte of the limit on size, if that
/// limit ends the evaluation. The evaluation may have written that many bytes
/// before it ended.
const BYTE: u64 = if DEBUG { 500 } else { 10 };

/// Returns the number in an environment variable, or `own` if there is none.
fn asked_for(name: &str, own: u64) -> u64 {
    let asked = std::env::var(name).ok();
    asked.and_then(|asked| asked.parse().ok()).unwrap_or(own)
}

/// Returns the limit on size of each evaluation.
fn most_size() -> u64 {
    asked_for("BOUNDS_SIZE", SIZE)
}

fn most_steps() -> u64 {
    asked_for("BOUNDS_STEPS", STEPS)
}

/// The limits that `rego-rust-server` has by default, with texts as long as a
/// request may be. `BOUNDS_LONG` gives the evaluation a deadline, so that long
/// calls run on their own threads. The test then only checks the memory.
const SERVER: [(&str, &str); 4] = [
    ("BOUNDS_LONG", "1"),
    ("BOUNDS_SIZE", "67108864"),
    ("BOUNDS_STEPS", "100000000"),
    ("BOUNDS_LENGTH", "4000000"),
];

fn is_stoppable() -> bool {
    std::env::var("BOUNDS_LONG").is_ok()
}

#[test]
fn every_function_has_its_arguments_here() {
    let mut listed: Vec<(&str, usize)> = functions()
        .map(|line| {
            let mut words = line.split(' ');
            (words.next().unwrap_or_default(), words.count())
        })
        .collect();
    // The evaluator implements this function itself.
    listed.retain(|(name, _)| *name != "internal.template_string");
    listed.sort_unstable();
    let mut all = rego_rust::builtins();
    all.retain(|(name, _)| !NOT_HERE.contains(name));
    all.sort_unstable();
    assert_eq!(
        listed, all,
        "tests/bounds/functions.txt lists other functions"
    );
}

/// Functions that a policy can only use if its host allows them.
const NOT_HERE: &[&str] = &["http.send", "net.lookup_ip_addr", "opa.runtime"];

#[test]
fn a_call_keeps_to_its_memory_and_to_its_time() {
    look_at_all(&[]);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "it takes minutes without optimisation")]
fn a_call_keeps_to_its_memory_in_a_server() {
    let calls = std::env::var("BOUNDS_CALLS").unwrap_or("100".into());
    let mut limits = SERVER.to_vec();
    limits.push(("BOUNDS_CALLS", &calls));
    let _much = MUCH.lock().unwrap_or_else(|broken| broken.into_inner());
    look_at_all(&limits);
    // What a parser holds in addition to the values is counted before it runs.
    // The longest texts are therefore refused, and shorter ones take the most
    // memory.
    for name in ["yaml.unmarshal ", "yaml.is_valid ", "rego.parse_module "] {
        for length in ["600000", "1500000"] {
            let mut limits = SERVER.to_vec();
            limits.retain(|(name, _)| *name != "BOUNDS_LENGTH");
            limits.extend([
                ("BOUNDS_LENGTH", length),
                ("BOUNDS_CALLS", "1"),
                ("BOUNDS_ONLY", name),
            ]);
            look_at_all(&limits);
        }
    }
}

/// Checks the memory that a parser takes for a text without a limit on size. A
/// long call counts a fixed number of bytes for each byte of the text (`JSON`
/// and `YAML` in `builtins/jsons.rs`). For YAML, it also counts the tokens that
/// the parser holds for a list in brackets, here one token of 104 bytes for
/// each byte.
#[test]
#[cfg_attr(debug_assertions, ignore = "it takes minutes without optimisation")]
fn a_parser_makes_no_more_than_is_counted_for_its_text() {
    let limits = [
        ("BOUNDS_LONG", "1"),
        ("BOUNDS_SIZE", "1099511627776"),
        ("BOUNDS_STEPS", "1000000000"),
        ("BOUNDS_LENGTH", "2000000"),
        ("BOUNDS_CALLS", "1"),
    ];
    for (name, most) in [
        ("json.unmarshal ", "98000000"),
        ("json.is_valid ", "98000000"),
        ("yaml.unmarshal ", "434000000"),
        ("yaml.is_valid ", "434000000"),
    ] {
        let one = [&limits[..], &[("BOUNDS_ONLY", name), ("BOUNDS_MOST", most)]].concat();
        look_at_all(&one);
    }
}

/// Locked by each test that takes gigabytes, so that these tests don't run at
/// the same time.
static MUCH: Mutex<()> = Mutex::new(());

/// Calls each function in its own process, with these environment variables.
fn look_at_all(variables: &[(&str, &str)]) {
    let left = Mutex::new(functions().rev().collect::<Vec<_>>());
    let bad = Mutex::new(String::new());
    let given = variables.iter().find(|(name, _)| *name == "BOUNDS_ONLY");
    let only = given.map_or_else(
        || std::env::var("BOUNDS_ONLY").unwrap_or_default(),
        |(_, only)| (*only).to_owned(),
    );
    // With a server's limits, the arguments of one function take up to 2 GB.
    let most = if variables.is_empty() { 4 } else { 2 };
    let workers = thread::available_parallelism().map_or(1, |n| n.get().min(most));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let Some(line) = left.lock().expect("no panic").pop() else {
                        break;
                    };
                    if line.starts_with(&only) {
                        let told = asked(line, variables);
                        bad.lock().expect("no panic").push_str(&told);
                    }
                }
            });
        }
    });
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "\n{bad}");
}

/// The arguments with which the test starts itself for one function.
const ALONE: [&str; 4] = ["--exact", "one_function", "--ignored", "--nocapture"];

/// Runs a function in its own process, and returns a description of the bounds
/// it exceeded.
fn asked(line: &str, variables: &[(&str, &str)]) -> String {
    let own = std::env::current_exe().expect("the test knows its file");
    let out = Command::new("sh")
        .args(["-c", "ulimit -v 6000000; exec \"$0\" \"$@\""])
        .arg(own)
        .args(ALONE)
        .envs(variables.iter().copied())
        .env("BOUNDS_LINE", line)
        // With these settings, the allocator returns more freed memory to the
        // kernel at once, so that less of it counts for the next call.
        .env("MALLOC_ARENA_MAX", "1")
        .env("MALLOC_MMAP_THRESHOLD_", "65536")
        .env("MALLOC_TRIM_THRESHOLD_", "65536")
        .output()
        .expect("the test runs itself");
    let (told, last) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    if std::env::var("BOUNDS_REPORT").is_ok() {
        told.lines()
            .filter(|line| line.starts_with("most") || line.starts_with("each"))
            .for_each(|line| println!("{line}"));
    }
    let mut bad = String::new();
    for line in told.lines().filter(|line| line.starts_with("over")) {
        let _ = writeln!(bad, "{line}");
    }
    if !out.status.success() {
        let begun = last.lines().rfind(|line| line.starts_with("begun"));
        let why = last.lines().skip_while(|line| !line.contains("panicked"));
        let why: Vec<&str> = why.take(2).collect();
        let _ = writeln!(bad, "{line}: ended with {}: {begun:?} {why:?}", out.status);
    }
    bad
}

/// Returns a call of the function in Rego.
fn written(name: &str, count: usize) -> String {
    let between = |sign: &str| format!("input.a0 {sign} input.a1");
    match name {
        "equal" => between("=="),
        "neq" => between("!="),
        "lt" => between("<"),
        "lte" => between("<="),
        "gt" => between(">"),
        "gte" => between(">="),
        "internal.member_2" => between("in"),
        "internal.member_3" => "input.a0, input.a1 in input.a2".into(),
        "internal.template_string" => "$\"{input.a0}\"".into(),
        // The pattern matches nothing, so the call has no result, but it goes
        // through its whole argument.
        "walk" => "[1 | walk(input.a0, [[\"none\"], _])]".into(),
        _ => {
            let args: Vec<String> = (0..count).map(|at| format!("input.a{at}")).collect();
            format!("{name}({})", args.join(", "))
        }
    }
}

/// Returns, for each call, the index of the argument of each kind.
fn chosen(kinds: &[Shapes], calls: u64) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    // One argument at a time takes each of its values. For the other arguments,
    // there are three choices, most of them small values, because some values
    // make a function return early.
    for (at, kind) in kinds.iter().enumerate() {
        for one in 0..kind.len() {
            for beside in 0..3 {
                let small = |other: &Shapes| (beside * 2).min(other.len() - 1);
                let mut call: Vec<usize> = kinds.iter().map(small).collect();
                call[at] = one;
                out.push(call);
            }
        }
    }
    // Combinations of all arguments, at even steps through all possible ones.
    // The step is odd. An even step would skip half the values of the first
    // argument if it has an even number of them.
    let all: usize = kinds.iter().map(Vec::len).product();
    // With `BOUNDS_CALLS=0`, there are none of these combinations.
    let calls = usize::try_from(calls).expect("a small number");
    let (end, step) = all
        .checked_div(calls)
        .map_or((0, 1), |step| (all, step.max(1) | 1));
    for at in (0..end).step_by(step) {
        let mut rest = at;
        let call = kinds.iter().map(|kind| {
            let one = rest % kind.len();
            rest /= kind.len();
            one
        });
        out.push(call.collect());
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Returns the value of a line in `/proc/self/status`, in bytes.
fn told(line: &str) -> u64 {
    let all = fs::read_to_string("/proc/self/status").expect("Linux tells it");
    let found = all.lines().find_map(|own| own.strip_prefix(line));
    let number = found.and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok());
    number.expect("the kernel tells kilobytes") * 1024
}

struct Asked<'t> {
    policy: &'t str,
    input: &'t Value,
}

/// How an evaluation ends: whether it has a result, or the code of the limit
/// that ended it.
type End = Result<bool, EvalCode>;

impl Asked<'_> {
    /// Returns how the evaluation ends with this many steps, and the time it
    /// takes. Each run has a new engine, without anything cached.
    fn run(&self, steps: u64) -> (End, u64) {
        let engine = Engine::load(&[("t.rego", self.policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let limits = Limits::default().with_steps(steps).with_size(most_size());
        let mut options = Options::default().with_now_ns(1).with_limits(limits);
        if is_stoppable() {
            options = options.with_deadline(Instant::now() + Duration::from_secs(600));
        }
        let begun = Instant::now();
        let ended = engine.eval(&query, &Value::null(), Some(self.input), &options);
        let took = u64::try_from(begun.elapsed().as_nanos()).unwrap_or(u64::MAX);
        (
            ended.map(|all| !all.is_empty()).map_err(|error| error.code),
            took,
        )
    }

    /// Returns about the fewest steps with which the evaluation ends in the
    /// same way.
    fn fewest(&self, end: End) -> u64 {
        if end == Err(EvalCode::Budget) {
            return most_steps();
        }
        let (mut few, mut enough) = (0, most_steps());
        while enough - few > 1 + enough / 4 {
            // Most calls count far fewer steps than the limit, so the search
            // starts low.
            let least = few.max(enough / 8);
            let middle = (least + (enough - least) / 4).max(few + 1);
            if self.run(middle).0 == end {
                enough = middle;
            } else {
                few = middle;
            }
        }
        enough
    }
}

/// The part of the test that runs in its own process.
#[test]
#[ignore = "the test above starts it for each function"]
fn one_function() {
    let Ok(line) = std::env::var("BOUNDS_LINE") else {
        return;
    };
    let mut words = line.split(' ');
    let name = words.next().unwrap_or_default();
    let length = usize::try_from(asked_for("BOUNDS_LENGTH", LENGTH)).expect("a small number");
    let kinds: Vec<Shapes> = words.map(|kind| shapes(kind, length)).collect();
    let policy = format!("package t\np := x if x := {}", written(name, kinds.len()));
    let warm = Asked {
        policy: &policy,
        input: &Value::null(),
    };
    let _ = warm.run(most_steps());
    let exact = std::env::var("BOUNDS_REPORT").is_ok();
    let before = told("VmRSS:");
    let (mut memory, mut time) = ((0, String::new()), (0, String::new()));
    let alone: Option<usize> = std::env::var("BOUNDS_CALL")
        .ok()
        .and_then(|at| at.parse().ok());
    for (at, call) in chosen(&kinds, asked_for("BOUNDS_CALLS", CALLS))
        .into_iter()
        .enumerate()
    {
        if alone.is_some_and(|alone| alone != at) {
            continue;
        }
        let args = call.iter().zip(&kinds).map(|(one, kind)| &kind[*one]);
        let names: Vec<&str> = args.clone().map(|(name, _)| &**name).collect();
        let shown = format!("{name}({})", names.join("; "));
        eprintln!("begun {shown}");
        let entries = args
            .enumerate()
            .map(|(at, (_, value))| (format!("a{at}").into(), value.clone()));
        let input = Value::object(entries.collect());
        let asked = Asked {
            policy: &policy,
            input: &input,
        };
        // Resets the peak, so that it only covers this call.
        fs::write("/proc/self/clear_refs", "5").expect("Linux takes it");
        let (end, mut took) = asked.run(most_steps());
        let most = told("VmHWM:").saturating_sub(before);
        if most > most_memory() && alone.is_some() {
            println!("over {} MB: {shown}: {end:?}", most >> 20);
        } else if most > most_memory() {
            // The allocator can hold memory that earlier calls freed. A process
            // that only makes this call doesn't have such memory.
            let own = std::env::current_exe().expect("the test knows its file");
            let again = Command::new(own)
                .args(ALONE)
                .env("BOUNDS_CALL", at.to_string())
                .status();
            assert!(
                again.is_ok_and(|again| again.success()),
                "{shown}, by itself"
            );
        }
        if alone.is_some() {
            return;
        }
        if most > memory.0 {
            memory = (most, format!("{shown}: {end:?}"));
        }
        if is_stoppable() {
            if exact {
                println!(
                    "each {} MB\t{} ms\t{shown}: {end:?}",
                    most >> 20,
                    took / 1_000_000
                );
            }
            continue;
        }
        // If the evaluation also exceeds the limit with `least` steps, which
        // this much time stands for, then the call counts enough steps for its
        // time.
        let slower = asked_for("BOUNDS_SLOWER", 4);
        let (call, step) = (CALL * slower, STEP * slower);
        let call = call
            + if end == Err(EvalCode::Size) {
                most_size() * BYTE * slower
            } else {
                0
            };
        let least = took.saturating_sub(call) / step;
        if took < call || !exact && asked.run(least).0 == Err(EvalCode::Budget) {
            continue;
        }
        let steps = asked.fewest(end);
        // Another program can slow down one run, but rarely all of them.
        for _ in 0..5 {
            if took > call + steps * step / 2 {
                took = took.min(asked.run(most_steps()).1);
            }
        }
        let each = took.saturating_sub(call) / steps.max(1);
        if each > step {
            println!(
                "over {each} ns a step: {shown}: {end:?}, {steps} steps, {} us",
                took / 1000
            );
        }
        if each > time.0 {
            time = (
                each,
                format!("{shown}: {end:?}, {steps} steps, {} us", took / 1000),
            );
        }
    }
    println!(
        "most {name}\t{} MB\t{}\t{} ns\t{}",
        memory.0 >> 20,
        memory.1,
        time.0,
        time.1
    );
}
