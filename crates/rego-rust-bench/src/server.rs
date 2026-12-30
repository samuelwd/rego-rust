//! OPA as a server on a Unix socket of this machine. The server can answer for
//! thousands of made-up policies without a new process for each.
//! <https://www.openpolicyagent.org/docs/rest-api>

use crate::cases::comparable;
use crate::groups::Made;
use crate::indexed::{Answer, ask, input, shown, unsigned};
use rego_rust::{Engine, Options, Value, json};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

type Failure = Box<dyn Error>;

pub struct Server {
    dir: PathBuf,
}

impl Server {
    /// Connects to the server whose socket is `opa.sock` in the folder.
    ///
    /// # Errors
    /// If no server answers on the socket.
    pub fn new(dir: &Path) -> Result<Server, Failure> {
        let server = Server { dir: dir.into() };
        server.send("GET", "/health", "")?;
        Ok(server)
    }

    /// Sends one request, and returns the body of the response.
    ///
    /// # Errors
    /// If the connection to OPA fails or OPA sends no valid response.
    pub fn send(&self, method: &str, path: &str, body: &str) -> Result<String, Failure> {
        let mut stream = UnixStream::connect(self.dir.join("opa.sock"))?;
        // With HTTP/1.0, the response ends when the connection closes.
        write!(
            stream,
            "{method} {path} HTTP/1.0\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        let (_, body) = answer.split_once("\r\n\r\n").ok_or("no answer")?;
        Ok(body.into())
    }

    /// Asks OPA and our engine the same questions, and counts the results of
    /// the comparisons.
    ///
    /// # Errors
    /// If OPA can't be asked.
    pub fn check(&self, made: &Made, counts: &mut BTreeMap<String, usize>) -> Result<(), Failure> {
        let mut count = |what: &str| *counts.entry(what.into()).or_default() += 1;
        let refused = json::parse(&self.send("PUT", "/v1/policies/made", &made.policy)?)?;
        let modules = [("made.rego", made.policy.as_str())];
        let engine = match (refused.get_str("code"), Engine::load(&modules)) {
            (None, Ok(engine)) => engine,
            (Some(_), Err(_)) => {
                count("policies both refuse");
                return Ok(());
            }
            (Some(_), Ok(_)) => {
                count("DIFFER");
                let text = json::to_json(&refused);
                println!("{}\nOPA alone refuses: {text}\n", made.policy);
                return Ok(());
            }
            (None, Err(error)) => {
                count("DIFFER");
                println!("{}\nwe alone refuse: {error}\n", made.policy);
                return Ok(());
            }
        };
        for text in &made.inputs {
            let given = input(text.as_deref());
            let body = match text {
                Some(text) => format!("{{\"input\": {text}}}"),
                None => "{}".into(),
            };
            for strict in [false, true] {
                let options = Options::default().with_strict(strict);
                for rule in &made.asked {
                    let path = format!("/v1/data/made/{rule}?strict-builtin-errors={strict}");
                    let theirs = told(&json::parse(&self.send("POST", &path, &body)?)?);
                    let ours = plain(&ask(&engine, rule, given.as_ref(), &options));
                    if ours == theirs {
                        count(if ours.contains("_error") {
                            "answers are the same error"
                        } else if ours == "undefined" {
                            "answers are the same: undefined"
                        } else {
                            "answers are the same value"
                        });
                        continue;
                    }
                    let without = self.unindexed(made, rule, text.as_deref(), strict)?;
                    if ours == "eval_internal_error" && made.policy.contains("replace(") {
                        count("we end with an error where `replace` cuts a character");
                        continue;
                    }
                    let ends = |answer: &str| answer.ends_with("_error");
                    if strict && ends(&ours) && ends(&without) {
                        count("both end with an error, of two codes");
                        continue;
                    }
                    if ours == without {
                        count("the same answer as OPA without its index");
                        continue;
                    }
                    count("DIFFER");
                    println!(
                        "{}\n`{rule}` differs from OPA; strict: {strict}, input: {}\n  opa:  {theirs}\n  opa, no index: {without}\n  ours: {ours}\n",
                        made.policy,
                        text.as_deref().unwrap_or("none")
                    );
                }
            }
        }
        Ok(())
    }

    /// Returns OPA's answer without OPA's rule index. Only the `opa eval`
    /// command can turn that index off.
    fn unindexed(
        &self,
        made: &Made,
        rule: &str,
        input: Option<&str>,
        strict: bool,
    ) -> Result<String, Failure> {
        let (policy, given) = (self.dir.join("made.rego"), self.dir.join("made.json"));
        fs::write(&policy, &made.policy)?;
        let mut opa = Command::new(env::var("OPA")?);
        opa.args(["eval", "--format", "json", "--disable-indexing", "-d"]);
        opa.arg(&policy);
        if let Some(input) = input {
            fs::write(&given, input)?;
            opa.arg("-i").arg(&given);
        }
        if strict {
            opa.arg("--strict-builtin-errors");
        }
        let output = opa.arg(format!("x := data.made.{rule}")).output()?;
        let answer = json::parse(&String::from_utf8(output.stdout)?)?;
        if answer.get_str("errors").is_some() {
            return Ok(told(&answer));
        }
        let results = answer.get_str("result").and_then(Value::items);
        let x = results.and_then(|r| r.first()?.get_str("bindings")?.get_str("x"));
        Ok(x.map_or("undefined".into(), written))
    }
}

/// Returns OPA's answer in the format that `plain` gives to ours.
fn told(answer: &Value) -> String {
    if let Some(value) = answer.get_str("result") {
        return written(value);
    }
    let errors = answer.get_str("errors").and_then(Value::items);
    let code = errors.and_then(|e| e.first()?.get_str("code")?.as_str());
    match (code, answer.get_str("code")) {
        (Some(code), _) => code.into(),
        (None, Some(_)) => json::to_json(answer),
        (None, None) => "undefined".into(),
    }
}

fn plain(answer: &Answer) -> String {
    match answer {
        Ok(Some(value)) => written(value),
        Err(error) => error.code.as_str().into(),
        Ok(None) => shown(answer),
    }
}

fn written(value: &Value) -> String {
    unsigned(&json::to_json(&comparable(value, false))).replace("e+", "e")
}
