//! The texts of the policies, to say where in them an error is as OPA does: a
//! column counts characters, and a query has no name.

use std::borrow::Cow;
use std::collections::HashMap;

use aws_lc_rs::digest::{SHA256, digest};
use rego_rust::Location;

/// What rego-rust names a query in place of a file.
const QUERY: &str = "query";

pub(crate) fn hex(bytes: &[u8]) -> String {
    let bytes = bytes.iter();
    bytes.fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// The first characters of a text, and dots if there are more.
pub(crate) fn cut(text: &str, most: usize) -> Cow<'_, str> {
    match text.char_indices().nth(most) {
        None => text.into(),
        Some((end, _)) => format!("{}...", &text[..end]).into(),
    }
}

/// Why policies that have more bytes than `most` together aren't read. A few megabytes of
/// text can take gigabytes when they are compiled.
pub(crate) fn too_long(most: usize) -> String {
    format!("all policies together have more than the {most} bytes that policy-bytes allows")
}

/// A policy, and which package it adds rules to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Module {
    pub name: String,
    pub text: String,
    /// As the engine reads it. `None` if it can't, and then it doesn't load the policy.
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
    places: HashMap<String, usize>,
}

impl Texts {
    pub fn new(modules: Vec<Module>) -> Self {
        let places = modules
            .iter()
            .enumerate()
            .map(|(at, module)| (module.name.clone(), at))
            .collect();
        Texts { modules, places }
    }

    /// Names what all policies are, whatever their files are called: the SHA-256 of the
    /// sorted list of their SHA-256, each on a line. `sha256sum`, `cut`, and `sort` give the
    /// same.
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

    /// A place that rego-rust gives, as OPA says it. `query` is the text of the query.
    pub fn place(&self, at: &Location, query: &str) -> Location {
        let module = self
            .places
            .get(&*at.file)
            .and_then(|at| self.modules.get(*at));
        let text = module.map_or(query, |module| &module.text);
        let mut place = at.clone();
        if module.is_none() && &*at.file == QUERY {
            place.file = "".into();
        }
        // Without a position both are 0.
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
}
