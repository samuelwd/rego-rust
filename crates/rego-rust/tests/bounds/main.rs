//! What one call of a built-in function may take, for every function there is.
//!
//! Each function gets arguments made to cost much (`shapes.rs`): first one of
//! them by itself, with small ones beside it, then all of them together. For
//! each call the test holds two bounds:
//!
//! - the memory that the process takes at most while the call runs, against the
//!   limit on size;
//! - the time, against the fewest steps that are enough for the same end.
//!
//! A function runs in a process of its own, as its peak is the whole process's.
//! `BOUNDS_REPORT=1` prints the most that each function took, `BOUNDS_ONLY=json.`
//! runs those whose names begin so, `BOUNDS_CALLS=9000` makes more calls,
//! `BOUNDS_LENGTH=300000` longer arguments, `BOUNDS_STEPS=20000000` and
//! `BOUNDS_SIZE=67108864` let each call go on for longer. The test allows four
//! times the bound on time, as a machine can be slow or busy: a call that is
//! slow by its nature is slower than that. `BOUNDS_SLOWER=1` holds the bound.
//!
//! The kernel tells the peak (`VmHWM`). An allocator that counts would need
//! `unsafe`, which this repository has none of. Memory that is asked for and never
//! touched is not in it, but a limit on the process ends one that asks for much.
//!
//! It needs every function there is, so it runs with all their features alone.
//! In the FIPS build it runs those that this build has.
#![cfg(all(
    target_os = "linux",
    feature = "json-schema",
    any(all(feature = "crypto", feature = "graphql"), feature = "fips")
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

/// Those that this build has: with `fips` there is no `graphql` and no MD5.
fn functions() -> impl DoubleEndedIterator<Item = &'static str> {
    let is_here = |line: &&str| {
        !cfg!(feature = "fips") || !(line.starts_with("graphql.") || line.contains("md5"))
    };
    FUNCTIONS.lines().filter(is_here)
}

/// Without optimisation everything is slower, so the test asks less of it.
const DEBUG: bool = cfg!(debug_assertions);

/// The limits of each evaluation, unless somebody asks for others.
const SIZE: u64 = 4 << 20;
const STEPS: u64 = if DEBUG { 100_000 } else { 1_000_000 };

/// How long the arguments are, in bytes.
const LENGTH: u64 = if DEBUG { 20_000 } else { 100_000 };

/// How many calls each function gets, beside those with one large argument.
const CALLS: u64 = if DEBUG { 60 } else { 1000 };

/// For stacks and patterns. A schema that calls itself goes 5,000 levels deep, which takes
/// 2 MB, and up to 26 MB in a build that isn't optimized. Such a call uses little else, so
/// `most_memory` has room for it.
const STACKS: u64 = if DEBUG { 24 << 20 } else { 8 << 20 };

/// The most memory that a call may take, in bytes: twice the limit on size, as the
/// limit is an estimate and a list doubles when it's full, two copies of an argument, and
/// for stacks and patterns so much. A server counts on it (`docs/server.md`, "Memory").
fn most_memory() -> u64 {
    let most = 2 * most_size() + 2 * asked_for("BOUNDS_LENGTH", LENGTH) + STACKS;
    asked_for("BOUNDS_MOST", most)
}

/// The most time for a step, in nanoseconds, and for the call itself.
const STEP: u64 = if DEBUG { 30_000 } else { 1_000 };
const CALL: u64 = if DEBUG { 3_000_000 } else { 100_000 };

/// The most time for each byte of the limit on size, in an evaluation that this
/// limit ends: it may have written so much before.
const BYTE: u64 = if DEBUG { 500 } else { 10 };

/// The number that somebody who runs the test asks for, or this one.
fn asked_for(name: &str, own: u64) -> u64 {
    let asked = std::env::var(name).ok();
    asked.and_then(|asked| asked.parse().ok()).unwrap_or(own)
}

/// The limits of each evaluation.
fn most_size() -> u64 {
    asked_for("BOUNDS_SIZE", SIZE)
}

fn most_steps() -> u64 {
    asked_for("BOUNDS_STEPS", STEPS)
}

/// What `rego-rust-server` allows by default, with texts as long as a request's.
/// `BOUNDS_LONG` lets something stop the evaluation, so that long calls run on threads of
/// their own. Then only the memory is looked at.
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
    // The evaluator does this one itself.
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

/// Functions that a policy reaches in no other way than through its host.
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
    // What a parser holds beside the values counts before it runs, so the longest texts are
    // refused, and shorter ones take the most.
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

/// What a parser takes for a text without a limit on size. A long call is counted with so
/// much for each byte of the text (`JSON` and `YAML` in `builtins/jsons.rs`), and in YAML
/// with what the reader holds of a list in brackets, here a token of 104 bytes for each byte.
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

/// Held by a test that takes gigabytes, so that they run one after the other.
static MUCH: Mutex<()> = Mutex::new(());

/// Calls each function in a process of its own, with these variables.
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

/// How the test starts its own file for one function.
const ALONE: [&str; 4] = ["--exact", "one_function", "--ignored", "--nocapture"];

/// Runs a function in a process of its own, and gives what it did not keep to.
fn asked(line: &str, variables: &[(&str, &str)]) -> String {
    let own = std::env::current_exe().expect("the test knows its file");
    let out = Command::new("sh")
        .args(["-c", "ulimit -v 6000000; exec \"$0\" \"$@\""])
        .arg(own)
        .args(ALONE)
        .envs(variables.iter().copied())
        .env("BOUNDS_LINE", line)
        // Memory that is freed goes back at once, so that the next call takes
        // it anew.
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

/// How Rego writes a call of the function.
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
        // It has no answer, but goes through its argument.
        "walk" => "[1 | walk(input.a0, [[\"none\"], _])]".into(),
        _ => {
            let args: Vec<String> = (0..count).map(|at| format!("input.a{at}")).collect();
            format!("{name}({})", args.join(", "))
        }
    }
}

/// Which argument of each kind a call gets.
fn chosen(kinds: &[Shapes], calls: u64) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    // One by itself. The others are the small ones, which are not all of a kind
    // that lets the function go on.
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
    // All of them together, at steps through all there are that miss none.
    let all: usize = kinds.iter().map(Vec::len).product();
    let calls = usize::try_from(calls).expect("a small number");
    let step = (all / calls).max(1) | 1;
    for at in (0..all).step_by(step) {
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

/// What a line of a file of the kernel's says, in bytes.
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

/// How an evaluation ends: with an answer or none, or with the code of a limit.
type End = Result<bool, EvalCode>;

impl Asked<'_> {
    /// The end with so many steps, and the time. Each has an engine of its own,
    /// which has kept nothing.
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

    /// The fewest steps with the same end.
    fn fewest(&self, end: End) -> u64 {
        if end == Err(EvalCode::Budget) {
            return most_steps();
        }
        let (mut few, mut enough) = (0, most_steps());
        while enough - few > 1 + enough / 4 {
            // Most calls count far fewer than there are.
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

/// The part of the test that runs in a process of its own.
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
        // So that the peak is this call's.
        fs::write("/proc/self/clear_refs", "5").expect("Linux takes it");
        let (end, mut took) = asked.run(most_steps());
        let most = told("VmHWM:").saturating_sub(before);
        if most > most_memory() && alone.is_some() {
            println!("over {} MB: {shown}: {end:?}", most >> 20);
        } else if most > most_memory() {
            // Calls before it can leave memory that the allocator keeps. In a
            // process with this call alone there is none.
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
        // Where a limit of the steps that so much time stands for ends the call,
        // it counts no fewer.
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
        // Another program can make one run slow, and not each of several.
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
