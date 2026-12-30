//! Keeps the texts of the policies, to convert error locations to OPA's format: columns
//! count characters, and a query has no file name.

use std::borrow::Cow;
use std::collections::HashMap;

use aws_lc_rs::digest::{SHA256, digest};
use rego_rust::Location;

/// The file name that rego-rust uses for a query.
const QUERY: &str = "query";

/// Returns the file name of a policy for rego-rust. A client can upload a policy with the
/// ID `query`, so that name, with any number of NUL characters after it, gets one more. An
/// error in a query then can't be mistaken for one in that policy.
pub(crate) fn engine_name(name: &str) -> Cow<'_, str> {
    if name.trim_end_matches('\0') == QUERY {
        format!("{name}\0").into()
    } else {
        name.into()
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let bytes = bytes.iter();
    bytes.fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// Returns the first `most` characters of a text, followed by `...` if there are more.
pub(crate) fn cut(text: &str, most: usize) -> Cow<'_, str> {
    match text.char_indices().nth(most) {
        None => text.into(),
        Some((end, _)) => format!("{}...", &text[..end]).into(),
    }
}

/// Returns the error for policies that have more than `most` bytes together. The limit
/// exists because compiling a few megabytes of text can take gigabytes of memory.
pub(crate) fn too_long(most: usize) -> String {
    format!("all policies together have more than the {most} bytes that policy-bytes allows")
}

/// A policy, and the package that its rules belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Module {
    pub name: String,
    pub text: String,
    /// The package from [`rego_rust::package_path`], or `None` if that function rejects the
    /// policy. The engine then doesn't load the policy either.
    pub package: Option<Vec<String>>,
}

impl Module {
    pub fn new(name: impl Into<String>, text: impl Into<String>) -> Self {
        let (name, text) = (name.into(), text.into());
        let package = rego_rust::package_path(&name, &text).ok();
        Module {
            name,
            text,
            package,
        }
    }
}

/// The policies of a load, in the order in which they are loaded.
#[derive(Debug, Default)]
pub(crate) struct Texts {
    pub modules: Vec<Module>,
    /// The index of each policy, by its [`engine_name`].
    places: HashMap<String, usize>,
}

impl Texts {
    pub fn new(modules: Vec<Module>) -> Self {
        let places = modules
            .iter()
            .enumerate()
            .map(|(at, module)| (engine_name(&module.name).into_owned(), at))
            .collect();
        Texts { modules, places }
    }

    /// Returns a hash that identifies the content of all policies, whatever their file names
    /// are. It's the SHA-256 of the sorted list of each policy's SHA-256, with one hash on
    /// each line. `sha256sum`, `cut`, and `sort` produce the same value.
    pub fn revision(&self) -> String {
        let hash = |bytes: &[u8]| hex(digest(&SHA256, bytes).as_ref());
        let mut all: Vec<String> = self
            .modules
            .iter()
            .map(|module| hash(module.text.as_bytes()) + "\n")
            .collect();
        all.sort_unstable();
        format!("sha256:{}", hash(all.concat().as_bytes()))
    }

    /// Converts a location from rego-rust to OPA's format. `query` is the text of the query.
    pub fn place(&self, at: &Location, query: &str) -> Location {
        let module = self
            .places
            .get(&*at.file)
            .and_then(|at| self.modules.get(*at));
        let text = module.map_or(query, |module| &module.text);
        let mut place = at.clone();
        match module {
            Some(module) => place.file = module.name.as_str().into(),
            None if &*at.file == QUERY => place.file = "".into(),
            None => {}
        }
        // Without a position, the row and column are both 0.
        let line = at
            .row
            .checked_sub(1)
            .map(|row| text.lines().nth(row as usize));
        let before = line
            .flatten()
            .and_then(|line| line.get(..(at.col as usize).checked_sub(1)?));
        if let Some(before) = before {
            place.col = u32::try_from(before.chars().count() + 1).unwrap_or(at.col);
        }
        place
    }
}

#[cfg(test)]
mod tests {
    use rego_rust::Engine;

    use super::*;

    #[test]
    fn a_column_counts_characters() {
        let text = "package a\nb := \"\u{e9}\u{1f600}\" x";
        let texts = Texts::new(vec![Module::new("a.rego", text)]);
        let error = Engine::load(&[("a.rego", text)]).unwrap_err();
        let place = texts.place(&error.location, "");
        assert_eq!(
            (error.location.col, place.to_string().as_str()),
            (16, "a.rego:2:12")
        );
        let query = "x = \"\u{e9}\" y";
        let engine = Engine::load(&[]).unwrap();
        let error = engine.query(query).unwrap_err();
        assert_eq!(texts.place(&error.location, query).to_string(), ":1:9");
        let mut nowhere = error.location;
        (nowhere.row, nowhere.col) = (0, 0);
        assert_eq!(texts.place(&nowhere, query).to_string(), ":0:0");
    }

    /// A client can choose the ID of a policy that it uploads.
    #[test]
    fn a_policy_named_query_is_no_query() {
        let wrong = "package a\nb := \"\u{e9}\" x";
        for name in ["query", "query\0"] {
            let texts = Texts::new(vec![Module::new(name, wrong)]);
            let error = Engine::load(&[(&*engine_name(name), wrong)]).unwrap_err();
            let place = texts.place(&error.location, "");
            assert_eq!((&*place.file, place.row, place.col), (name, 2, 11));
            let query = "x = \"\u{e9}\" y";
            let error = Engine::load(&[]).unwrap().query(query).unwrap_err();
            assert_eq!(texts.place(&error.location, query).to_string(), ":1:9");
        }
    }
}
