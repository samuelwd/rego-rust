//! The cases, as they are in the files of `cases/`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// One file: the cases of one area.
#[derive(Clone, Debug)]
pub struct Area {
    pub name: String,
    pub path: PathBuf,
    pub cases: Vec<Case>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub about: String,
    /// The page of OPA's documentation, or `seen` for behaviour that the
    /// documentation doesn't mention and OPA 1.22.2 showed.
    pub source: String,
    pub kind: Kind,
    /// Why another answer is allowed. Only `by-design` has it, and must.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// What a `by-design` case allows instead of OPA's answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Allow>,
    /// The members of a JSON answer that a server may leave out, for `allow:
    /// lacking`: JSON pointers, `*` standing for any member or item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_lack: Vec<String>,
    #[serde(default, skip_serializing_if = "Folder::is_main")]
    pub server: Folder,
    /// It changes what other cases read, so it runs after all of them, in the
    /// order of the file.
    #[serde(default, skip_serializing_if = "is_false")]
    pub alone: bool,
    /// Parts of the JSON answers that differ from run to run, as JSON pointers
    /// (`*` stands for any member), with the members each must have. Only the
    /// type of such a part is compared.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub varying: BTreeMap<String, Vec<String>>,
    /// Texts whose wording is OPA's own. They're recorded, but another server
    /// only needs some text there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wording: Vec<String>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// The answer has to be OPA's.
    Exact,
    /// The answer may be another, within what `allow` says.
    ByDesign,
    /// Recorded to show what OPA does. No answer fails it.
    Documents,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Allow {
    /// An error (400 to 499, or 501) with a `code` and a `message`. The case
    /// ends with it.
    Refusal,
    /// OPA's answer without the members in `may_lack`.
    Lacking,
    /// OPA's status, with any body and headers.
    Status,
}

/// The policies, data and settings that a case expects.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Folder {
    /// `folders/main`, with default settings.
    #[default]
    Main,
    /// `folders/bare`: neither policies nor data.
    Bare,
    /// `folders/configured`, with the settings of `folders/configured.yaml`.
    Configured,
}

impl Folder {
    pub const ALL: [Folder; 3] = [Folder::Main, Folder::Bare, Folder::Configured];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Folder::Main => "main",
            Folder::Bare => "bare",
            Folder::Configured => "configured",
        }
    }

    fn is_main(&self) -> bool {
        *self == Folder::Main
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One request, or one piece of text on a connection of its own (`raw`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Request>,
    /// Sends the request on several connections at once, and several times on
    /// each. Every answer has to be the recorded one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_once: Option<AtOnce>,
    /// Bytes to send as they are, for pipelining and for requests that aren't
    /// valid HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<Raw>,
    /// Compares the body byte by byte instead of as a JSON value.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exact_bytes: bool,
    /// What the server answered: one answer, except for `raw`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<Answer>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtOnce {
    pub connections: usize,
    pub times: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Raw {
    /// `{host}` stands for the address of the server, and `{fill}` for `fill`
    /// letters.
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<usize>,
    /// The methods of the requests in `text`, one for each answer to read.
    pub methods: Vec<String>,
    /// Whether the server closes the connection after its last answer.
    /// Recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closes: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub method: String,
    /// The path and the query, sent as they're written here.
    pub target: String,
    /// `Name: value`. `Host` and the length of the body are added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Sends the body in chunks, without a `Content-Length`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub chunked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Body {
    Json(Value),
    Text(String),
    /// Bytes as hexadecimal digits.
    Hex(String),
    /// The text, compressed.
    Gzip(String),
    /// `before`, then `unit` `times` times, then `after`.
    Filled {
        before: String,
        unit: String,
        times: usize,
        after: String,
        #[serde(default, skip_serializing_if = "is_false")]
        gzip: bool,
    },
}

/// An answer: its body is one of `json`, `text`, `hex` and `any_body`, or
/// empty without them. A compressed body is decompressed first.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub status: u16,
    /// Those of [`HEADERS`] that the answer has. The others must be absent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "present")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub any_body: bool,
}

/// `null` is a JSON body too, not the absence of one.
fn present<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(from).map(Some)
}

impl Raw {
    /// What is sent to a server at `host`.
    #[must_use]
    pub fn bytes(&self, host: &str) -> Vec<u8> {
        let fill = "a".repeat(self.fill.unwrap_or(0));
        self.text
            .replace("{host}", host)
            .replace("{fill}", &fill)
            .into_bytes()
    }
}

/// The headers that a client can act on. All of them are compared, and no
/// others.
pub const HEADERS: [&str; 12] = [
    "allow",
    "connection",
    "content-encoding",
    "content-type",
    "etag",
    "last-modified",
    "location",
    "retry-after",
    "vary",
    "warning",
    "www-authenticate",
    "x-content-type-options",
];

/// Reads every file of a folder, in the order of their names.
///
/// # Errors
/// When a file can't be read, isn't in the format, or breaks a rule of it.
pub fn read(folder: &Path) -> Result<Vec<Area>, String> {
    let shown = folder.display();
    let entries = fs::read_dir(folder).map_err(|e| format!("{shown}: {e}"))?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("{shown}: {e}"))?.path();
        if path.extension().is_some_and(|e| e == "json") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut areas = Vec::new();
    let mut names = BTreeSet::new();
    for path in paths {
        let shown = path.display();
        let text = fs::read_to_string(&path).map_err(|e| format!("{shown}: {e}"))?;
        let cases: Vec<Case> = serde_json::from_str(&text).map_err(|e| format!("{shown}: {e}"))?;
        for case in &cases {
            check(case).map_err(|e| format!("{shown}: {}: {e}", case.name))?;
            if !names.insert(case.name.clone()) {
                return Err(format!("{shown}: two cases are named {}", case.name));
            }
        }
        let name = path.file_stem().unwrap_or_default();
        areas.push(Area {
            name: name.to_string_lossy().into(),
            path,
            cases,
        });
    }
    if areas.is_empty() {
        return Err(format!("{shown} has no case files"));
    }
    Ok(areas)
}

/// Writes an area back to its file, after its answers were recorded.
///
/// # Errors
/// When the file can't be written.
pub fn write(area: &Area) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(&area.cases).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(&area.path, text).map_err(|e| format!("{}: {e}", area.path.display()))
}

fn check(case: &Case) -> Result<(), String> {
    if case.source != "seen"
        && !case
            .source
            .starts_with("https://www.openpolicyagent.org/docs/")
    {
        return Err("the source is neither a page of OPA's documentation nor `seen`".into());
    }
    let by_design = case.kind == Kind::ByDesign;
    if case.why.is_some() != by_design || case.allow.is_some() != by_design {
        return Err("a by-design case has `why` and `allow`, and no other has".into());
    }
    if case.may_lack.is_empty() == (case.allow == Some(Allow::Lacking)) {
        return Err("`may_lack` goes with `allow: lacking`".into());
    }
    if !case.may_lack.iter().all(|pointer| pointer.starts_with('/')) {
        return Err("a pointer in `may_lack` begins with a slash".into());
    }
    if case.steps.is_empty() {
        return Err("no steps".into());
    }
    for step in &case.steps {
        if step.request.is_some() == step.raw.is_some() {
            return Err("a step has either a `request` or a `raw`".into());
        }
        if step.at_once.is_some() && step.raw.is_some() {
            return Err("`at_once` goes with `request`".into());
        }
        if step
            .at_once
            .is_some_and(|a| a.connections == 0 || a.times == 0)
        {
            return Err("`at_once` of nothing".into());
        }
    }
    Ok(())
}
