//! OPA's conformance cases: YAML files, each a list of cases.
//! <https://github.com/open-policy-agent/opa/tree/v1.22.2/v1/test/cases>

use rego_rust::{Value, json, parse_yaml};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// One case. The fields have the names that OPA uses
/// (`v1/test/cases/cases.go`).
#[derive(Debug)]
pub struct Case {
    /// The case's position, such as `folder/file.yaml:2`, counted from 1.
    /// Several cases can have the same note, so the note doesn't identify a
    /// case.
    pub id: String,
    pub folder: String,
    pub note: String,
    pub query: String,
    pub modules: Vec<String>,
    pub data: Value,
    pub input: Option<Value>,
    /// The input as a Rego term, for values that JSON can't express.
    pub input_term: Option<String>,
    pub want: Want,
    pub sort_bindings: bool,
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Want {
    Results(Value),
    /// An error, with its code if the case names one.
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

/// Reads every case below a folder. If a file can't be read, `load` returns an
/// error instead of skipping its cases.
///
/// # Errors
/// If a file can't be read or doesn't have the format of OPA's cases.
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
    // An unknown field could change the meaning of a case, so it is refused.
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
    // In `data` and `want_result`, `null` counts as missing. In `input`, it is
    // a value.
    let given = |name: &str| case.get_str(name).filter(|value| !value.is_null());
    let want = match given("want_result") {
        // One of OPA's cases has both a result and the error that strict mode
        // gives instead. OPA 1.22.2 gives the error in that case.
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

/// Returns the error code in a message such as `…: eval_type_error: …`. Some
/// cases give the code only in the message.
fn code_in(message: &str) -> Option<String> {
    let start = message.find("eval_")?;
    let rest = &message[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
        .unwrap_or(rest.len());
    rest[..end].ends_with("_error").then(|| rest[..end].into())
}

/// Returns a result as JSON would hold it, because OPA's test runner compares
/// results as JSON: a set becomes a list, and a key becomes a string. With
/// `sort`, lists are sorted, so that their order doesn't matter.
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
            // A string key stays unchanged, whether it is UTF-8 or not.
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
