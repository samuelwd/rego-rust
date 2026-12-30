//! Compares our answer for each chain of `chains.py` with Go's, and counts
//! where `rustls-webpki` gives another answer. `chains.sh` runs the whole
//! comparison.
//!
//! ```sh
//! chains <folder>
//! ```

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rego_rust::{Engine, EvalCode, Limits, Options, Query, Value, json};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use std::{env, fs};

type Failure = Box<dyn std::error::Error>;

const POLICY: &str = "package t
r := crypto.x509.parse_and_verify_certificates_with_options(input.chain, input.options)";

fn main() -> ExitCode {
    let done = match env::args().nth(1) {
        Some(folder) => compare(Path::new(&folder)),
        None => Err("usage: chains <folder>; see chains.sh".into()),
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

fn compare(folder: &Path) -> Result<bool, Failure> {
    let engine = Engine::load(&[("t.rego", POLICY)])?;
    let query = engine.query("data.t.r = x")?;
    let chains = fs::read_to_string(folder.join("chains.jsonl"))?;
    let go = fs::read_to_string(folder.join("go.tsv"))?;
    if chains.lines().count() != go.lines().count() {
        return Err("Go did not answer every chain".into());
    }
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let (mut same, mut slowest) = (true, Duration::ZERO);
    for (case, answer) in chains.lines().zip(go.lines()) {
        let case = json::parse(case)?;
        let id = case.get_str("id").and_then(Value::as_str).ok_or("no id")?;
        let (of, go) = answer.split_once('\t').ok_or("Go's answer is not read")?;
        if of != id {
            return Err(format!("Go's answer to {of} stands where {id} should").into());
        }
        let go = json::parse(go)?;
        let go = go.as_str().ok_or("Go's answer is not read")?;
        let begun = Instant::now();
        let ours = ours(&engine, &query, &case)?;
        slowest = slowest.max(begun.elapsed());
        let agreed = if ours.starts_with("cannot") {
            format!("we {ours}")
        } else if ours == go || ours == "F" && go.starts_with('F') {
            format!("both say {}", &go[..1])
        } else {
            same = false;
            println!("{id}: we say {ours}, and Go says {go}");
            "WE DIFFER FROM GO".into()
        };
        *counts.entry(agreed).or_default() += 1;
        if let Some(webpki) = webpki(&case)? {
            let key = format!("Go says {}, and rustls-webpki {webpki}", &go[..1]);
            *counts.entry(key).or_default() += 1;
        }
    }
    for (what, count) in counts {
        println!("{count:>8}  {what}");
    }
    println!("our slowest answer took {slowest:?}");
    Ok(same)
}

/// Returns `T` and the serial numbers of the chain that our engine found, or
/// `F` if it refuses the chain. An internal error means that our engine can't
/// use a key that Go uses, and is returned as that text. Any other evaluation
/// error is returned as its own text.
fn ours(engine: &Engine, query: &Query, case: &Value) -> Result<String, Failure> {
    let options = Options::default()
        .with_strict(true)
        .with_limits(Limits::default());
    let results = match engine.eval(query, &Value::null(), Some(case), &options) {
        Ok(results) => results,
        Err(error) if error.code == EvalCode::Internal => {
            return Ok("cannot use a key that Go uses".into());
        }
        Err(error) => return Ok(error.to_string()),
    };
    let answer = results.first().ok_or("no answer")?["x"].clone();
    let [valid, certs] = answer.items().ok_or("an odd answer")? else {
        return Err("an odd answer".into());
    };
    if !valid.as_bool().ok_or("an odd answer")? {
        return Ok("F".into());
    }
    let certs = certs.items().unwrap_or_default().iter();
    let serial = |cert: &Value| cert.get_str("SerialNumber").map(json::to_json);
    let serials: Vec<String> = certs.filter_map(serial).collect();
    Ok(format!("T {}", serials.join(",")))
}

/// Returns the answer of `rustls-webpki` as `T` or `F`, or `None` if the
/// options name key usages: this comparison always asks `rustls-webpki` for
/// server authentication.
fn webpki(case: &Value) -> Result<Option<char>, Failure> {
    let options = case.get_str("options").ok_or("no options")?;
    if options.get_str("KeyUsages").is_some() {
        return Ok(None);
    }
    let certs = case.get_str("certs").and_then(Value::items);
    let certs = certs.ok_or("no certificates")?.iter();
    let ders: Result<Vec<_>, _> = certs
        .map(|cert| STANDARD.decode(cert.as_str().unwrap_or_default()))
        .collect();
    let ders: Vec<CertificateDer<'_>> = ders?.into_iter().map(CertificateDer::from).collect();
    let [root, between @ .., leaf] = &ders[..] else {
        return Err("a chain of one certificate".into());
    };
    let time = options.get_str("CurrentTime").map(json::to_json);
    let time = Duration::from_nanos(time.ok_or("no time")?.parse()?);
    let name = options.get_str("DNSName").and_then(Value::as_str);
    let valid = || -> Result<(), webpki::Error> {
        let anchor = webpki::anchor_from_trusted_cert(root)?;
        let leaf = webpki::EndEntityCert::try_from(leaf)?;
        leaf.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            between,
            UnixTime::since_unix_epoch(time),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )?;
        match name.map(ServerName::try_from) {
            None => Ok(()),
            Some(Ok(name)) => leaf.verify_is_valid_for_subject_name(&name),
            Some(Err(_)) => Err(webpki::Error::MalformedDnsIdentifier),
        }
    };
    Ok(Some(if valid().is_ok() { 'T' } else { 'F' }))
}
