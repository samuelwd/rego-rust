//! Times one engine on one workload, in this process and on one thread.
//!
//! ```sh
//! speed <workload> <ours|ours-plain|regorus|regorus-engine|regorus-rvm> [seconds]
//! speed --write <folder>    # every workload's files, for `opa bench`
//! speed --names
//! ```
//!
//! `--names` leaves out the token checks, which regorus can't do.
//!
//! One run is one engine and one workload, so that nothing else runs beside
//! it and the peak memory is its own. What is timed is one evaluation of a
//! policy already loaded, on data and input already read: no parsing, and
//! for no engine the setting up of the engine. Loading is reported apart.
//!
//! For our engine there are more figures, since it keeps lookups in the data
//! and the input it is given again and again. `first_us` is the very first
//! evaluation, and `building_us` the slowest of the first 50, in which it made
//! its lookups. For `new_input_us` the input is read from its JSON text for
//! each evaluation, as a service would, and nothing is kept for it: the time
//! of the evaluation alone, and `read_and_eval_us` with the reading in it.
//! `read_us` is the reading alone, and `read_data_us` that of the data.
//! `ours-plain` is our engine with no lookups at all.

use rego_rust as core;
use rego_rust_bench::workload::{self, RULE, Workload};
use regorus::rvm::vm::RegoVM;
use std::hint::black_box;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

type Failure = Box<dyn std::error::Error>;

/// An engine ready to evaluate: gives whether the policy allows.
type Evaluate = Box<dyn FnMut() -> Result<bool, Failure>>;

struct Ready {
    policy: Duration,
    data: Duration,
    evaluate: Evaluate,
    /// Reads the input anew and evaluates: the time of each.
    anew: Option<Anew>,
    /// The bytes that lookups take in the data and the input.
    lookups: Box<dyn Fn() -> usize>,
}

type Anew = Box<dyn FnMut() -> Result<[Duration; 2], Failure>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["--write", dir] => workload::write(std::path::Path::new(dir)).map_err(Into::into),
        ["--names"] => {
            workload::all().iter().for_each(|w| println!("{}", w.name));
            Ok(())
        }
        [name, engine] => run(name, engine, "2"),
        [name, engine, seconds] => run(name, engine, seconds),
        _ => Err("usage: speed <workload> <engine> [seconds]".into()),
    };
    if let Err(error) = done {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run(name: &str, engine: &str, seconds: &str) -> Result<(), Failure> {
    let workload = workload::all()
        .into_iter()
        .chain(workload::tokens())
        .find(|w| w.name == name)
        .ok_or("no such workload; see --names")?;
    let budget = Duration::try_from_secs_f64(seconds.parse()?)?;
    let mut ready = match engine {
        "ours" => ours(&workload, false)?,
        "ours-plain" => ours(&workload, true)?,
        "regorus" => interpreter(&workload)?,
        "regorus-engine" => engine_kept(&workload)?,
        "regorus-rvm" => rvm(&workload)?,
        _ => {
            return Err(
                "the engine is ours, ours-plain, regorus, regorus-engine or regorus-rvm".into(),
            );
        }
    };
    let mut first = Vec::new();
    for _ in 0..50 {
        let (allow, time) = timed(|| (ready.evaluate)())?;
        if allow != workload.allow {
            return Err(format!("{engine} gives the wrong answer for {name}").into());
        }
        first.push(time);
    }
    // A tenth of the time to warm up, then every evaluation timed alone.
    let warm = Instant::now();
    while warm.elapsed() < budget / 10 {
        black_box((ready.evaluate)()?);
    }
    // Taken here: the list of times below is not the engine's.
    let peak = peak_mb();
    let mut times: Vec<Duration> = Vec::new();
    let start = Instant::now();
    while start.elapsed() < budget || times.len() < 5 {
        let one = Instant::now();
        black_box((ready.evaluate)()?);
        times.push(one.elapsed());
    }
    times.sort_unstable();
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut own = String::new();
    if let Some(anew) = &mut ready.anew {
        let (mut alone, mut both, mut reads) = (Vec::new(), Vec::new(), Vec::new());
        let start = Instant::now();
        while start.elapsed() < budget || alone.len() < 5 {
            let [read, evaluated] = anew()?;
            alone.push(evaluated);
            both.push(read + evaluated);
            reads.push(read);
        }
        let mut data = Vec::new();
        let start = Instant::now();
        while start.elapsed() < budget / 4 || data.len() < 5 {
            let (value, read) = timed(|| Ok(core::json::parse(&workload.data)?))?;
            data.push(read);
            drop(value);
        }
        reads.sort_unstable();
        data.sort_unstable();
        alone.sort_unstable();
        both.sort_unstable();
        own = format!(
            " lookup_kb={} first_us={} building_us={} new_input_us={} read_and_eval_us={} read_us={} read_data_us={}",
            (ready.lookups)() / 1024,
            micros(first[0]),
            micros(first.iter().copied().max().unwrap_or_default()),
            at(&alone, 0.5),
            at(&both, 0.5),
            at(&reads, 0.5),
            at(&data, 0.5),
        );
    }
    println!(
        "{name} {engine} median_us={} p99_us={} min_us={} evaluations={} policy_ms={:.2} data_ms={:.2} peak_mb={:.1} load={}{own}",
        at(&times, 0.5),
        at(&times, 0.99),
        micros(times[0]),
        times.len(),
        ready.policy.as_secs_f64() * 1000.0,
        ready.data.as_secs_f64() * 1000.0,
        peak,
        load.split(' ').next().unwrap_or("?"),
    );
    Ok(())
}

/// The time that this share of the sorted times is below.
fn at(times: &[Duration], share: f64) -> String {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let index = (times.len() as f64 * share) as usize;
    micros(times[index.min(times.len() - 1)])
}

fn micros(time: Duration) -> String {
    format!("{:.2}", time.as_secs_f64() * 1_000_000.0)
}

/// The most memory this process ever held, by Linux's count.
fn peak_mb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kb = line.and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok());
    kb.unwrap_or(0.0) / 1024.0
}

fn timed<T>(work: impl FnOnce() -> Result<T, Failure>) -> Result<(T, Duration), Failure> {
    let start = Instant::now();
    let out = work()?;
    Ok((out, start.elapsed()))
}

/// Our engine, with its limits on, as they always are.
fn ours(workload: &Workload, plain: bool) -> Result<Ready, Failure> {
    let ((engine, query), policy) = timed(|| {
        let engine = core::Engine::load(&[("policy.rego", &workload.policy)])?;
        let query = engine.query(&format!("{RULE} = x"))?;
        Ok((engine, query))
    })?;
    let ((data, input), read) = timed(|| {
        Ok((
            core::json::parse(&workload.data)?,
            core::json::parse(&workload.input)?,
        ))
    })?;
    let options = core::Options::default().with_plain(plain);
    let own = Rc::new((engine, query, data, options));
    let (shared, held) = (own.clone(), own.clone());
    let (text, given) = (workload.input.clone(), input.clone());
    let lookups = move || held.2.lookup_bytes() + given.lookup_bytes();
    let anew = move || {
        let (engine, query, data, options) = &*shared;
        let (input, read) = timed(|| Ok(core::json::parse(&text)?))?;
        let (_, evaluated) = timed(|| Ok(engine.eval(query, data, Some(&input), options)?))?;
        Ok([read, evaluated])
    };
    let evaluate = move || {
        let (engine, query, data, options) = &*own;
        let results = engine.eval(query, data, Some(&input), options)?;
        let allow = results.first().and_then(|r| r.get("x"));
        Ok(allow.and_then(core::Value::as_bool) == Some(true))
    };
    Ok(Ready {
        policy,
        data: read,
        evaluate: Box::new(evaluate),
        anew: Some(Box::new(anew)),
        lookups: Box::new(lookups),
    })
}

/// A regorus engine with the policy and data in it, and the input beside it.
fn loaded(
    workload: &Workload,
) -> Result<
    (
        regorus::CompiledPolicy,
        regorus::Value,
        regorus::Value,
        [Duration; 2],
    ),
    Failure,
> {
    let ((data, input), read) = timed(|| {
        let data = regorus::Value::from_json_str(&workload.data)?;
        let input = regorus::Value::from_json_str(&workload.input)?;
        Ok((data, input))
    })?;
    let mut engine = regorus::Engine::new();
    let (compiled, policy) = timed(|| {
        engine.add_policy("policy.rego".into(), workload.policy.clone())?;
        engine.add_data(data.clone())?;
        Ok(engine.compile_with_entrypoint(&RULE.into())?)
    })?;
    Ok((compiled, data, input, [policy, read]))
}

/// regorus's interpreter by its compiled policy, its way to evaluate one
/// policy many times. It has no limit set, as is its default.
fn interpreter(workload: &Workload) -> Result<Ready, Failure> {
    let (compiled, _, input, [policy, data]) = loaded(workload)?;
    let evaluate = move || {
        let allow = compiled.eval_with_input(input.clone())?;
        Ok(allow == regorus::Value::Bool(true))
    };
    Ok(Ready {
        policy,
        data,
        evaluate: Box::new(evaluate),
        anew: None,
        lookups: Box::new(|| 0),
    })
}

/// regorus's interpreter as its README uses it: one engine, given each input
/// in turn.
fn engine_kept(workload: &Workload) -> Result<Ready, Failure> {
    let ((data, input), read) = timed(|| {
        let data = regorus::Value::from_json_str(&workload.data)?;
        let input = regorus::Value::from_json_str(&workload.input)?;
        Ok((data, input))
    })?;
    let mut engine = regorus::Engine::new();
    let ((), policy) = timed(|| {
        engine.add_policy("policy.rego".into(), workload.policy.clone())?;
        engine.add_data(data)?;
        engine.set_input(input.clone());
        // The first evaluation compiles.
        engine.eval_rule(RULE.into())?;
        Ok(())
    })?;
    let evaluate = move || {
        engine.set_input(input.clone());
        let allow = engine.eval_rule(RULE.into())?;
        Ok(allow == regorus::Value::Bool(true))
    };
    Ok(Ready {
        policy,
        data: read,
        evaluate: Box::new(evaluate),
        anew: None,
        lookups: Box::new(|| 0),
    })
}

/// regorus's virtual machine, kept between evaluations as in regorus's own
/// `hot` benchmark.
fn rvm(workload: &Workload) -> Result<Ready, Failure> {
    let (compiled, data, input, [policy, read]) = loaded(workload)?;
    let (mut vm, program) = timed(|| {
        let program =
            regorus::languages::rego::compiler::Compiler::compile_from_policy(&compiled, &[RULE])?;
        let mut vm = RegoVM::new();
        // Its own default, 25,000 instructions, ends two of the workloads.
        vm.set_max_instructions(100_000_000);
        vm.load_program(program);
        vm.set_data(data)?;
        Ok(vm)
    })?;
    let evaluate = move || {
        vm.set_input(input.clone());
        let allow = vm.execute()?;
        Ok(allow == regorus::Value::Bool(true))
    };
    Ok(Ready {
        policy: policy + program,
        data: read,
        evaluate: Box::new(evaluate),
        anew: None,
        lookups: Box::new(|| 0),
    })
}
