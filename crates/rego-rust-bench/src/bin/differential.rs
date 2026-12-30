//! Compares our built-in functions with OPA's own, on made-up calls.
//!
//! ```sh
//! differential write <folder> [calls of each built-in] [seed] [raw]
//! differential compare <folder>
//! ```
//!
//! `write` reads `capabilities.json` in the folder (`opa capabilities
//! --current`) and writes `calls.rego`, with one rule for each call. OPA
//! evaluates that file into `opa.json`, and `compare` compares our answers with
//! those. A call that fails has no value in either engine. An error that ends
//! our evaluation is a difference, unless it is a known one. With `raw`, about
//! half of the strings have changed bytes, and most of these are not UTF-8.
//!
//! `rules` and `compare-rules` do the same with made-up rules of the language.
//!
//! `groups` makes policies with many rules of one name, which test the rule
//! index. It compares our engine with its index to our engine without it, and
//! also to the OPA server that listens on the socket `opa.sock` in the folder.
//!
//! `indexed <policies> <seed>` makes the same comparison without OPA.
//!
//! `differential.sh` runs the whole comparison.

use rego_rust::{Engine, LoadCode, LoadError, Options, Value, json};
use rego_rust_bench::bodies;
use rego_rust_bench::calls::{Draw, all};
use rego_rust_bench::cases::comparable;
use rego_rust_bench::engines::host;
use rego_rust_bench::groups;
use rego_rust_bench::indexed::{Counts, check};
use rego_rust_bench::known;
use rego_rust_bench::server::Server;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["write", dir] => write(Path::new(dir), "40", "1", false),
        ["write", dir, each] => write(Path::new(dir), each, "1", false),
        ["write", dir, each, seed] => write(Path::new(dir), each, seed, false),
        ["write", dir, each, seed, "raw"] => write(Path::new(dir), each, seed, true),
        ["rules", dir, count, seed] => rules(Path::new(dir), count, seed),
        ["indexed", count, seed] => indexed(count, seed),
        ["groups", dir, count, seed] => groups(Path::new(dir), count, seed),
        ["compare-rules", dir] => compare_rules(Path::new(dir)),
        ["compare", dir] => compare(Path::new(dir)),
        _ => Err("usage: differential write|compare|rules|compare-rules|groups <folder> ...; see differential.sh".into()),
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

fn write(dir: &Path, each: &str, seed: &str, raw: bool) -> Result<bool, Failure> {
    let capabilities = json::parse(&fs::read_to_string(dir.join("capabilities.json"))?)?;
    let (calls, left) = all(
        &capabilities,
        each.parse()?,
        &mut Draw::new(seed.parse()?),
        raw,
    );
    let mut policy = String::from("package calls\n\n");
    for (at, call) in calls.iter().enumerate() {
        writeln!(policy, "c{at} := {}", call.text)?;
    }
    fs::write(dir.join("calls.rego"), policy)?;
    println!("{} calls written, seed {seed}", calls.len());
    println!(
        "left out, as unsupported or not the same twice: {}",
        left.join(" ")
    );
    Ok(true)
}

/// Returns whether every answer equals OPA's, apart from known differences and
/// operations that our engine doesn't support for strings that are not UTF-8.
fn compare(dir: &Path) -> Result<bool, Failure> {
    let policy = fs::read_to_string(dir.join("calls.rego"))?;
    let output = json::parse(&fs::read_to_string(dir.join("opa.json"))?)?;
    let theirs = opa_value(&output).ok_or("opa.json holds no result")?;
    let engine = Engine::load_with_host(&[("calls.rego", &policy)], host())?;
    let none = Value::object(Vec::new());
    let mut total = 0;
    let mut answered = 0;
    let mut differ: BTreeMap<&str, usize> = BTreeMap::new();
    let mut expected: BTreeMap<&str, usize> = BTreeMap::new();
    let mut refused: BTreeMap<String, usize> = BTreeMap::new();
    for line in policy.lines().filter(|l| l.starts_with('c')) {
        let (rule, call) = line
            .split_once(" := ")
            .ok_or("a line of calls.rego is no rule")?;
        let query = engine.query(&format!("data.calls.{rule} = x"))?;
        let ours = match engine.eval(&query, &none, None, &Options::default()) {
            // Our answer goes through JSON, as OPA's did. JSON has U+FFFD in
            // place of bytes that are not UTF-8.
            Ok(results) => match results.first() {
                Some(result) => Some(json::parse(&json::to_json(&comparable(
                    &result["x"],
                    false,
                )))?),
                None => None,
            },
            Err(error) => Some(Value::from(format!("ends with {error}"))),
        };
        let want = theirs.get_str(rule);
        total += 1;
        answered += usize::from(want.is_some());
        // The text must be the same too: 1.0 and 1 are equal, but are written
        // differently.
        let same = ours.as_ref() == want && ours.as_ref().map(written) == want.map(written);
        if let Some(why) = known_call(call, want, ours.as_ref()).filter(|_| !same) {
            *expected.entry(why).or_default() += 1;
        } else if !same {
            if let Some(what) = not_for_bytes(ours.as_ref()) {
                *refused.entry(what).or_default() += 1;
                continue;
            }
            let name = called(call);
            *differ.entry(name).or_default() += 1;
            let shown = |v: Option<&Value>| v.map_or("undefined".into(), Value::to_string);
            println!(
                "{call}\n  opa:  {}\n  ours: {}",
                shown(want),
                shown(ours.as_ref())
            );
        }
    }
    for (why, count) in &expected {
        println!("{count:6} known: {why}");
    }
    for (what, count) in &refused {
        println!("{count:6} known: {what} is not supported for a string that is not UTF-8");
    }
    let count: usize = differ.values().sum();
    println!("{total} calls, of which OPA has a value for {answered}; {count} differ");
    for (name, count) in &differ {
        println!("{count:6} {name}");
    }
    Ok(count == 0)
}

/// Compares our engine with its rule index to our engine without it.
fn indexed(count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let mut counts = Counts::default();
    for _ in 0..count.parse()? {
        check(&groups::made(&mut draw), &mut counts);
    }
    println!("with the index and without, seed {seed}: {counts}");
    Ok(counts.differ == 0)
}

/// Compares policies with many rules of one name.
fn groups(dir: &Path, count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let server = Server::new(dir)?;
    let mut counts = Counts::default();
    let mut theirs = BTreeMap::new();
    for _ in 0..count.parse()? {
        let made = groups::made(&mut draw);
        check(&made, &mut counts);
        server.check(&made, &mut theirs)?;
    }
    println!("with the index and without, seed {seed}: {counts}");
    for (what, count) in &theirs {
        println!("{count:7} {what}");
    }
    Ok(counts.differ == 0 && !theirs.contains_key("DIFFER"))
}

/// Writes each made-up rule to a file of its own, so that a rule that is
/// refused or ends with an error doesn't hide the others.
fn rules(dir: &Path, count: &str, seed: &str) -> Result<bool, Failure> {
    let mut draw = Draw::new(seed.parse()?);
    let folder = dir.join("rules");
    if folder.exists() {
        fs::remove_dir_all(&folder)?;
    }
    fs::create_dir_all(&folder)?;
    fs::write(folder.join("base.rego"), bodies::BASE)?;
    fs::write(dir.join("input.json"), bodies::INPUT)?;
    fs::write(dir.join("data.json"), bodies::DATA)?;
    Engine::load(&[("base.rego", bodies::BASE)])?;
    let count: usize = count.parse()?;
    for at in 0..count {
        let rule = bodies::rule(&format!("r{at}"), &mut draw);
        fs::write(
            folder.join(format!("r{at}.rego")),
            format!("package calls\n\n{rule}"),
        )?;
    }
    println!("{count} rules made with seed {seed}");
    Ok(true)
}

/// Evaluates a rule with the index, without it, and in plain loops. Returns the
/// rule's value, `null` if it has none, or the code of its error. The second
/// value is the reason if our engine refuses the policy. Returns `None` if the
/// three ways give different results.
fn ours(rule: &str, policy: &str) -> Result<Option<(Value, Option<LoadError>)>, Failure> {
    let (input, data) = (json::parse(bodies::INPUT)?, json::parse(bodies::DATA)?);
    let modules = [("base.rego", bodies::BASE), ("rule.rego", policy)];
    let (mut all, mut refusal) = (Vec::new(), None);
    for (engine, plain) in [
        (Engine::load(&modules), false),
        (Engine::load_unindexed(&modules), false),
        (Engine::load_unindexed(&modules), true),
    ] {
        let options = Options::default()
            .with_plain(plain)
            .with_strict(policy.contains(bodies::STRICT));
        all.push(match engine {
            Err(error) => {
                let code = Value::from(error.code.as_str());
                refusal = Some(error);
                code
            }
            Ok(engine) => {
                let query = engine.query(&format!("x = data.calls.{rule}"))?;
                match engine.eval(&query, &data, Some(&input), &options) {
                    Ok(results) => results
                        .first()
                        .map_or(Value::null(), |r| comparable(&r["x"], true)),
                    Err(error) => Value::from(error.code.as_str()),
                }
            }
        });
    }
    let first = all.swap_remove(0);
    let same = all.iter().all(|other| *other == first);
    Ok(same.then_some((first, refusal)))
}

/// Returns the reason if a difference from OPA is known. `docs/differences.md`
/// describes the known differences. `errors` are OPA's, and `refusal` is ours.
fn known_rule(
    policy: &str,
    errors: &[(String, String)],
    refusal: Option<&LoadError>,
) -> Option<&'static str> {
    let declares = |name: &str| bodies::BASE.contains(&format!("\n{name}("));
    match refusal {
        None if known::call_before_in(errors, declares) => {
            Some("a call of a function in the policy before `in`, which OPA refuses")
        }
        // OPA loads the policy, though its evaluation may still fail.
        Some(error) if errors.iter().all(|(code, _)| code.starts_with("eval_")) => {
            if known::root_before_in(&error.message, policy) {
                Some("`input` or `data` in a key before `in`, which only we refuse")
            } else {
                (error.code == LoadCode::Unsupported).then_some("syntax that only we refuse")
            }
        }
        _ => known::listed(policy).then_some("a policy of `known.txt`"),
    }
}

/// Compares every rule separately. Each line of `opa.txt` has the rule's name
/// and OPA's answer as one JSON text.
fn compare_rules(dir: &Path) -> Result<bool, Failure> {
    let mut faults = 0;
    let (mut total, mut some, mut failures, mut differ) = (0, 0, 0, 0);
    let mut skipped = 0;
    let mut expected: BTreeMap<&str, usize> = BTreeMap::new();
    for line in fs::read_to_string(dir.join("opa.txt"))?.lines() {
        let (rule, answer) = line
            .split_once(' ')
            .ok_or("a line of opa.txt has no answer")?;
        let theirs = json::parse(answer)?;
        let policy = fs::read_to_string(dir.join("rules").join(format!("{rule}.rego")))?;
        let Some((ours, refusal)) = ours(rule, &policy)? else {
            differ += 1;
            println!("the index or a lookup changes the answer:\n{policy}");
            continue;
        };
        // OPA gives a value, an error, or neither, which counts as `null`.
        let answered = opa_value(&theirs);
        let errors = theirs.get_str("errors").and_then(Value::items);
        let failed = answered.is_none();
        let want = match answered {
            Some(_) => {
                let bindings = theirs.get_str("result").and_then(Value::items);
                let x = bindings.and_then(|r| r[0].get_str("bindings")?.get_str("x"));
                x.map_or(Value::null(), |x| comparable(x, true))
            }
            None => {
                let code = errors.and_then(|e| e.first()?.get_str("code"));
                code.cloned().unwrap_or(Value::null())
            }
        };
        total += 1;
        // OPA's evaluation failed with an internal error, so there is no answer
        // to compare.
        if want.as_str() == Some("eval_internal_error") && ours != want {
            println!("not comparable, ours gives {ours}:\n{policy}");
            faults += 1;
            continue;
        }
        some += usize::from(want.items().is_some_and(|i| !i.is_empty()));
        failures += usize::from(failed);
        // Two refusals count as equal, even if the engines name different
        // faults. So do two evaluation errors in strict mode.
        let refused = |v: &Value| v.as_str().is_some_and(|code| code.starts_with("rego_"));
        let ended = |v: &Value| v.as_str().is_some_and(|code| code.starts_with("eval_"));
        let strict = policy.contains(bodies::STRICT);
        // A comprehension that ends in an error can be compared with a value of
        // another type, where the engines can't be compared. This only looks
        // for such a comparison in the text of one line.
        let beside = |line: &str| line.contains("== [") && line.contains(" | ");
        if !failed && ended(&ours) && policy.lines().any(beside) {
            println!(
                "an error in a comprehension, not comparable: ours {ours}, opa: {want}:\n{policy}"
            );
            skipped += 1;
            continue;
        }
        if ours != want
            && !((refused(&ours) || ours.as_str() == Some("unsupported")) && refused(&want))
            && !(strict && ended(&ours) && ended(&want))
        {
            let field = |error: &Value, name| error.get_str(name)?.as_str().map(str::to_owned);
            let both = |error| Some((field(error, "code")?, field(error, "message")?));
            let errors: Vec<_> = errors.into_iter().flatten().filter_map(both).collect();
            if let Some(why) = known_rule(&policy, &errors, refusal.as_ref()) {
                *expected.entry(why).or_default() += 1;
                continue;
            }
            differ += 1;
            println!("{policy}  opa:  {want}\n  ours: {ours}");
            for (code, message) in &errors {
                println!("  opa:  {code}: {message}");
            }
            if let Some(error) = &refusal {
                println!("  ours: {error}");
            }
            println!();
        }
    }
    for (why, count) in &expected {
        println!("{count:6} known: {why}");
    }
    println!(
        "{total} rules: OPA has answers for {some} and an error for {failures}; {faults} not comparable, {skipped} in an error of a comprehension, not comparable; {differ} differ"
    );
    Ok(differ == 0)
}

/// Returns the name of the built-in function that a call uses.
fn called(call: &str) -> &str {
    let call = call
        .trim_start_matches("sprintf(\"%v\", [")
        .trim_start_matches("[x | ");
    let call = call.trim_start_matches('[').trim_start_matches("x | ");
    call.split('(').next().unwrap_or(call)
}

/// Returns the operation that ended our evaluation because it doesn't support
/// strings that are not UTF-8, if that is the reason.
fn not_for_bytes(ours: Option<&Value>) -> Option<String> {
    let text = ours?.as_str()?.strip_prefix("ends with ")?;
    let (what, _) = text.split_once(" is not supported for a string that is not UTF-8")?;
    Some(what.rsplit(": ").next()?.to_string())
}

/// Returns the reason if a difference is known. `docs/differences.md` describes
/// the known differences.
fn known_call(call: &str, theirs: Option<&Value>, ours: Option<&Value>) -> Option<&'static str> {
    let ends = |with: &str| {
        let text = ours.and_then(Value::as_str);
        text.is_some_and(|t| t.starts_with("ends with") && t.contains(with))
    };
    if ends("this engine cannot do what OPA would") {
        return Some("a key that aws-lc-rs does not use so, and the evaluation ends with an error");
    }
    if call.starts_with("[io.jwt.verify_es") && ours.is_some_and(|v| v.to_string() == "[]") {
        let signed = theirs.is_some_and(|v| v.to_string() == "[false]");
        return signed
            .then_some("an EC key whose halves are of two keys, which signs nothing here");
    }
    let name = call
        .trim_start_matches("sprintf(\"%v\", [")
        .trim_start_matches('[');
    let long = |part: &str| part.bytes().rev().take_while(u8::is_ascii_digit).count() > 800;
    if known::extreme_exponent(call, ours) {
        return Some("a number whose exponent is past what this engine holds");
    }
    let mut parts = call.split(['e', 'E']);
    if parts.next_back().is_some() && parts.any(long) {
        return Some("a number of more than 800 digits with an exponent");
    }
    match called(call) {
        "sprintf" if ends("of a long number") => Some("`%p` of a long number"),
        "net.cidr_merge" if ends("written as IPv6") => {
            Some("an IPv4 network written as IPv6, which can't be merged here")
        }
        "to_number" if name.contains("1_000") => {
            Some("`1_000` is 1000, and not a number JSON cannot hold")
        }
        _ => None,
    }
}

/// Returns the value's text in one form for both engines: `opa eval` prints
/// `1e21` and `1E21` as `1e+21`.
fn written(value: &Value) -> String {
    json::to_json(value).to_ascii_lowercase().replace("e+", "e")
}

fn opa_value(output: &Value) -> Option<&Value> {
    let first = |v: &'_ Value| -> Option<usize> { v.items().map(<[Value]>::len) };
    let result = output.get_str("result")?;
    first(result).filter(|n| *n > 0)?;
    let expressions = result.items()?[0].get_str("expressions")?;
    expressions.items()?.first()?.get_str("value")
}
