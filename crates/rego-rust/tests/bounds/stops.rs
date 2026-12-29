//! How long an evaluation goes on after it is told to stop.
//!
//! Each function gets the same arguments as in the test of its bounds, with the
//! limits that an evaluation has by default, so that a call can go on for long.
//! It is told to stop at several times. What comes after that is measured until
//! `Engine::eval` returns: the rest of the work between two looks at the time, and
//! the giving back of what was made.
//!
//! `BOUNDS_REPORT=1` prints the longest of each function, `BOUNDS_ONLY`,
//! `BOUNDS_CALLS` and `BOUNDS_LENGTH` are those of the other test.

use super::shapes::{Shapes, shapes};
use super::{DEBUG, FUNCTIONS, LENGTH, MUCH, asked_for, chosen, written};
use rego_rust::{Engine, Limits, LongCalls, Options, Value};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// The most that an evaluation may go on for: twice the longest that was seen,
/// which gives back the 100 MB that a call has made.
const LONGEST: Duration = Duration::from_secs(if DEBUG { 4 } else { 1 });

/// From here on a call is measured again, for the least of its times.
const AGAIN: Duration = Duration::from_millis(25);

/// How many calls each function gets.
const CALLS: u64 = if DEBUG { 20 } else { 200 };

/// When a call is told to stop, in milliseconds.
const TIMES: [u64; 4] = [10, 60, 250, 1000];

/// How many calls may still run that this test has left behind, for each function. An
/// engine limits them too, but each evaluation here has an engine of its own.
const LEFT: usize = 2;

/// How long the evaluation went on after it was told, if it had not ended.
fn over(policy: &str, input: &Value, after: Duration, calls: &LongCalls) -> Option<Duration> {
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let limits = Limits::default().with_size(asked_for("BOUNDS_SIZE", 128 << 20));
    while calls.running() > LEFT {
        thread::sleep(Duration::from_millis(1));
    }
    let end = Instant::now() + after;
    let options = Options::default()
        .with_limits(limits)
        .with_long_calls(calls.clone())
        .with_deadline(end);
    // It may be over just before, or come to a limit first. What counts is when.
    let _ = engine.eval(&query, &Value::null(), Some(input), &options);
    Instant::now().checked_duration_since(end)
}

/// What a function takes too long for, and the longest it took.
fn of(line: &str) -> (Duration, String) {
    let mut words = line.split(' ');
    let name = words.next().unwrap_or_default();
    let length = usize::try_from(asked_for("BOUNDS_LENGTH", LENGTH)).expect("a small number");
    let kinds: Vec<Shapes> = words.map(|kind| shapes(kind, length)).collect();
    let policy = format!("package t\np := x if x := {}", written(name, kinds.len()));
    let mut most = (Duration::ZERO, String::new());
    let calls = LongCalls::new(1000);
    for call in chosen(&kinds, asked_for("BOUNDS_CALLS", CALLS)) {
        let args = call.iter().zip(&kinds).map(|(one, kind)| &kind[*one]);
        let names: Vec<&str> = args.clone().map(|(name, _)| &**name).collect();
        let entries = args
            .enumerate()
            .map(|(at, (_, value))| (format!("a{at}").into(), value.clone()));
        let input = Value::object(entries.collect());
        for after in TIMES.map(Duration::from_millis) {
            let Some(mut over_by) = over(&policy, &input, after, &calls) else {
                break;
            };
            // Other work on the machine can hold up one run, and not each.
            for _ in 0..3 {
                if over_by > AGAIN && over_by > most.0 {
                    let again = over(&policy, &input, after, &calls).unwrap_or_default();
                    over_by = over_by.min(again);
                }
            }
            if over_by > most.0 {
                most = (
                    over_by,
                    format!("{name}({}) at {after:?}", names.join("; ")),
                );
            }
        }
    }
    most
}

#[test]
fn a_call_ends_soon_after_it_is_told_to() {
    let left = Mutex::new(FUNCTIONS.lines().rev().collect::<Vec<_>>());
    let bad = Mutex::new(String::new());
    let only = std::env::var("BOUNDS_ONLY").unwrap_or_default();
    let _much = MUCH.lock().unwrap_or_else(|broken| broken.into_inner());
    let shows = std::env::var("BOUNDS_REPORT").is_ok();
    let workers = thread::available_parallelism().map_or(1, |n| n.get().min(3));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let Some(line) = left.lock().expect("no panic").pop() else {
                        break;
                    };
                    if !line.starts_with(&only) {
                        continue;
                    }
                    let (most, call) = of(line);
                    if shows {
                        println!("{:>8.1} ms  {call}", most.as_secs_f64() * 1000.0);
                    }
                    if most > LONGEST {
                        let mut bad = bad.lock().expect("no panic");
                        writeln!(bad, "{most:?}: {call}").expect("a string takes text");
                    }
                }
            });
        }
    });
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "\n{bad}");
}
