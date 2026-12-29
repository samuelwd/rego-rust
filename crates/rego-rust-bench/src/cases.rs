//! OPA's conformance cases: YAML files, each a list of cases.
//! <https://github.com/open-policy-agent/opa/tree/v1.22.2/v1/test/cases>

use rego_rust::{Value, json, parse_yaml};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// One case. The names are OPA's (`v1/test/cases/cases.go`).
#[derive(Debug)]
pub struct Case {
    /// `folder/file.yaml:2`, the case's place in its file from 1: a note is
    /// not always one case's alone.
    pub id: String,
    pub folder: String,
    pub note: String,
    pub query: String,
    pub modules: Vec<String>,
    pub data: Value,
    pub input: Option<Value>,
    /// The input as a Rego term, for what JSON cannot say.
    pub input_term: Option<String>,
    pub want: Want,
    pub sort_bindings: bool,
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Want {
    Results(Value),
    /// An error, with its code where the case gives one.
    Error(Option<String>),
}

/// The folder of our own cases, written in OPA's format.
pub fn ours_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cases/ours")
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "yaml" || e == "yml") {
            out.push(path);
        }
    }
    Ok(())
}

/// Reads every case below a folder. A file that cannot be read is an error,
/// never a case less.
///
/// # Errors
/// When a file is not what OPA's cases are.
pub fn load(dir: &Path) -> Result<Vec<Case>, String> {
    let mut paths = Vec::new();
    files(dir, &mut paths).map_err(|e| format!("{}: {e}", dir.display()))?;
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let name = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        let text = fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
        let file = parse_yaml(&text).map_err(|e| format!("{name}: {e}"))?;
        let cases = file.get_str("cases").and_then(Value::items);
        for (at, case) in cases.ok_or(format!("{name}: no cases"))?.iter().enumerate() {
            let id = format!("{name}:{}", at + 1);
            out.push(read(&id, case).map_err(|e| format!("{id}: {e}"))?);
        }
    }
    Ok(out)
}

const KNOWN: &[&str] = &[
    "note",
    "query",
    "modules",
    "data",
    "input",
    "input_term",
    "want_result",
    "want_error_code",
    "want_error",
    "strict_error",
    "sort_bindings",
    "ignore_generated_vars",
];

fn read(id: &str, case: &Value) -> Result<Case, String> {
    // A field this does not know could change what the case asks.
    for (key, _) in case.entries().ok_or("a case is no map")? {
        if !key.as_str().is_some_and(|k| KNOWN.contains(&k)) {
            return Err(format!("unknown field {key}"));
        }
    }
    let text = |name: &str| {
        case.get_str(name)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let flag = |name: &str| case.get_str(name).and_then(Value::as_bool) == Some(true);
    let code = text("want_error_code").or_else(|| code_in(&text("want_error")?));
    // A field that is `null` says no more than one that is missing.
    let given = |name: &str| case.get_str(name).filter(|value| !value.is_null());
    let want = match given("want_result") {
        // One case gives both: a result, and the error strict mode has in its
        // place. OPA 1.22.2 itself gives that error then.
        Some(_) if code.is_some() && flag("strict_error") => Want::Error(code),
        None if text("want_error").is_some() || code.is_some() => Want::Error(code),
        None => Want::Results(Value::array(Vec::new())),
        Some(result) => Want::Results(result.clone()),
    };
    let modules = case
        .get_str("modules")
        .and_then(Value::items)
        .unwrap_or_default();
    Ok(Case {
        id: id.into(),
        folder: id.split('/').next().unwrap_or(id).into(),
        note: text("note").unwrap_or_default(),
        query: text("query").ok_or("no query")?,
        modules: modules
            .iter()
            .map(|m| Ok(m.as_str().ok_or("a module is no text")?.to_string()))
            .collect::<Result<_, String>>()?,
        data: given("data").map_or_else(|| Value::object(Vec::new()), Value::clone),
        input: case.get_str("input").cloned(),
        input_term: text("input_term"),
        want,
        sort_bindings: flag("sort_bindings"),
        strict: flag("strict_error"),
    })
}

/// `…: eval_type_error: …`: some cases give the code only in the message.
fn code_in(message: &str) -> Option<String> {
    let start = message.find("eval_")?;
    let rest = &message[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
        .unwrap_or(rest.len());
    rest[..end].ends_with("_error").then(|| rest[..end].into())
}

/// A result as JSON holds it, which is how OPA's runner compares: a set is a
/// list, and a key is text. With `sort`, lists are compared as if sorted.
pub fn comparable(value: &Value, sort: bool) -> Value {
    if let Some(items) = value.items() {
        let mut items: Vec<Value> = items.iter().map(|v| comparable(v, sort)).collect();
        if sort {
            items.sort();
        }
        return Value::array(items);
    }
    if let Some(entries) = value.entries() {
        let entries = entries.map(|(k, v)| {
            // A string stays as it is, whether it is UTF-8 or not.
            let key = match k.as_bytes() {
                Some(_) => k.clone(),
                None => json::to_json(k).into(),
            };
            (key, comparable(v, sort))
        });
        return Value::object(entries.collect());
    }
    value.clone()
}
