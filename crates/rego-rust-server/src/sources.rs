//! Reads policies and data from folders, files, and bundles, and merges them as OPA
//! does. The folders that lead to a data file form its path in the data.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{Context, Digest, SHA256};
use rego_rust::{Value, json, parse_yaml};

use crate::body;
use crate::bundle::{self, Bundle, Rules, add_text};
use crate::config::Config;
use crate::files;
use crate::load::Failure;
use crate::signature::Keys;
use crate::texts::Module;
use crate::weight;

/// The deepest level of nested folders that is read. The limit also ends loops of
/// symbolic links.
pub(crate) const DEEPEST: usize = 32;
/// The largest number of files in one folder or bundle.
pub(crate) const MOST_FILES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Policy,
    Json,
    Yaml,
}

impl Kind {
    /// Determines the kind of a file by its extension. Returns `None` for files that
    /// aren't read.
    pub fn of(name: &str) -> Option<Kind> {
        match name.rsplit_once('.')?.1 {
            "rego" => Some(Kind::Policy),
            "json" => Some(Kind::Json),
            "yaml" | "yml" => Some(Kind::Yaml),
            _ => None,
        }
    }
}

/// Parses a data file whose value may take up to `most` bytes of memory. Returns the
/// value and its size in memory. Errors don't quote the content.
pub(crate) fn data_of(kind: Kind, text: &str, most: usize) -> Result<(Value, usize), String> {
    let too_large = || "the data takes more memory than data-bytes allows".to_owned();
    // The size is estimated from the text first. The estimate may be up to twice the
    // limit, because a parsed value can take twice the memory of the packed one.
    let is_yaml = kind == Kind::Yaml;
    if body::weight(text, is_yaml) > most.saturating_mul(2) {
        return Err(too_large());
    }
    let read = if is_yaml {
        parse_yaml(text)
    } else {
        json::parse(text)
    };
    let value = read.map_err(|error| format!("{} error", error.code.as_str()))?;
    let value = weight::packed(&value);
    let weight = weight::of(&value);
    if weight > most {
        return Err(too_large());
    }
    Ok((value, weight))
}

/// Data that is merged from several files.
#[derive(Debug, Clone)]
pub(crate) enum Tree {
    Leaf(Value),
    Node(BTreeMap<String, Tree>),
}

impl Default for Tree {
    fn default() -> Self {
        Tree::Node(BTreeMap::new())
    }
}

impl From<Value> for Tree {
    /// Converts an object to a node, so that other values can be added to it. Its
    /// members stay leaves until something is added below them.
    fn from(value: Value) -> Tree {
        match value.entries() {
            // The JSON and YAML parsers return objects with string keys.
            Some(entries) => Tree::Node(
                entries
                    .filter_map(|(key, value)| {
                        Some((key.as_str()?.to_owned(), Tree::Leaf(value.clone())))
                    })
                    .collect(),
            ),
            None => Tree::Leaf(value),
        }
    }
}

impl Tree {
    /// Adds a value at a path. The error is the path of the first conflict with a value
    /// that is already there.
    pub fn add(&mut self, path: &[String], value: Value) -> Result<(), String> {
        let new = path.iter().rev().fold(Tree::Leaf(value), |below, name| {
            Tree::Node(BTreeMap::from([(name.clone(), below)]))
        });
        self.merge(new, "")
    }

    fn merge(&mut self, new: Tree, path: &str) -> Result<(), String> {
        let open = |tree: Tree| match tree {
            Tree::Leaf(value) => Tree::from(value),
            node => node,
        };
        let (Tree::Node(own), Tree::Node(others)) = (open(std::mem::take(self)), open(new)) else {
            return Err(if path.is_empty() {
                "/".into()
            } else {
                path.into()
            });
        };
        let mut own = own;
        for (name, other) in others {
            match own.entry(name) {
                Entry::Vacant(place) => drop(place.insert(other)),
                Entry::Occupied(mut place) => {
                    let path = format!("{path}/{}", place.key());
                    place.get_mut().merge(other, &path)?;
                }
            }
        }
        *self = Tree::Node(own);
        Ok(())
    }

    /// Returns whether the data has a value at a path. An empty node doesn't count.
    fn has(&self, path: &[String]) -> bool {
        match (self, path.split_first()) {
            (Tree::Node(members), None) => !members.is_empty(),
            (Tree::Leaf(_), None) => true,
            (Tree::Node(members), Some((name, below))) => {
                members.get(name).is_some_and(|member| member.has(below))
            }
            (Tree::Leaf(value), Some((name, below))) => value
                .get_str(name)
                .is_some_and(|value| Tree::Leaf(value.clone()).has(below)),
        }
    }

    pub fn value(self) -> Value {
        match self {
            Tree::Leaf(value) => value,
            Tree::Node(members) => Value::object(
                members
                    .into_iter()
                    .map(|(name, below)| (name.into(), below.value()))
                    .collect(),
            ),
        }
    }
}

/// Everything that one load has read.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sources {
    pub modules: Vec<Module>,
    pub data: Tree,
    pub bundles: Vec<Bundle>,
    pub data_files: usize,
    /// The size of all policies outside bundles, in bytes.
    policy_bytes: usize,
    /// The size of all data in memory, in bytes.
    pub data_bytes: usize,
    digests: Vec<Digest>,
}

/// A file that was found in a folder.
pub(crate) struct Found {
    pub path: PathBuf,
    /// The names of the folders that lead to the file, and then the file's own name.
    pub names: Vec<String>,
}

/// Returns the files in a folder and its subfolders, sorted by name. Names that start
/// with a dot are left out unless `keeps` accepts them, because a mounted Kubernetes
/// volume repeats its files in such folders.
pub(crate) fn files_of(folder: &Path, keeps: impl Fn(&str) -> bool) -> Result<Vec<Found>, Failure> {
    let mut found = Vec::new();
    let mut folders = vec![(folder.to_owned(), Vec::<String>::new())];
    while let Some((path, names)) = folders.pop() {
        if names.len() > DEEPEST {
            return Err(Failure::of(
                &path,
                format_args!("folders nest deeper than {DEEPEST}"),
            ));
        }
        let entries = std::fs::read_dir(&path).map_err(|error| Failure::of(&path, error))?;
        for entry in entries {
            let entry = entry.map_err(|error| Failure::of(&path, error))?;
            let (path, name) = (entry.path(), entry.file_name());
            let Some(name) = name.to_str() else {
                return Err(Failure::of(&path, "the file name isn't UTF-8"));
            };
            if name.starts_with('.') && !keeps(name) {
                continue;
            }
            let mut names = names.clone();
            names.push(name.to_owned());
            // `metadata` follows symbolic links.
            let data = std::fs::metadata(&path).map_err(|error| Failure::of(&path, error))?;
            if data.is_dir() {
                folders.push((path, names));
            } else if Kind::of(name).is_some() || keeps(name) {
                found.push(Found { path, names });
            }
        }
        if found.len() > MOST_FILES {
            return Err(Failure::of(
                folder,
                format_args!("more than {MOST_FILES} files"),
            ));
        }
    }
    found.sort_by(|one, other| one.names.cmp(&other.names));
    Ok(found)
}

/// Returns the last component of a path. Clients may see only this part.
fn last_name(path: &Path) -> String {
    let real = path.canonicalize();
    // A path such as `.` has no file name, so the resolved path is used.
    let path = if path.file_name().is_some() {
        path
    } else {
        real.as_deref().unwrap_or(path)
    };
    path.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

impl Sources {
    pub fn read(config: &Config, keys: Option<&Keys>) -> Result<Self, Failure> {
        let mut sources = Sources::default();
        if let Some(folder) = &config.folder {
            let name = last_name(folder);
            for file in files_of(folder, |_| false)? {
                let shown = format!("{name}/{}", file.names.join("/"));
                let folders = &file.names[..file.names.len() - 1];
                sources.add_file(&file.path, shown, folders, config)?;
            }
        }
        for path in &config.files {
            sources.add_file(path, last_name(path), &[], config)?;
        }
        let rules = Rules {
            most: config.data_bytes,
            policies: config.policy_bytes,
            keys,
        };
        for path in &config.bundles {
            let bundle = bundle::read(path, last_name(path), rules)?;
            sources.add_bundle(path, &bundle)?;
        }
        Ok(sources)
    }

    fn add_file(
        &mut self,
        path: &Path,
        shown: String,
        folders: &[String],
        config: &Config,
    ) -> Result<(), Failure> {
        let kind = path
            .file_name()
            .and_then(|name| Kind::of(&name.to_string_lossy()));
        let kind = kind.ok_or_else(|| {
            Failure::of(path, "the name must end in .rego, .json, .yaml, or .yml")
        })?;
        if kind == Kind::Policy {
            let left = config.policy_bytes - self.policy_bytes;
            let text = files::text(path, files::read_policy(path, left, config.policy_bytes)?)?;
            self.policy_bytes += text.len();
            self.add_texts(&shown, &text);
            self.modules.push(Module::new(shown, text));
            return Ok(());
        }
        let most = config.data_bytes.saturating_sub(self.data_bytes);
        let text = files::read(path, most)?;
        self.add_texts(&shown, &text);
        let (value, bytes) =
            data_of(kind, &text, most).map_err(|error| Failure::of(path, error))?;
        self.add_data(path, folders, value, bytes)
    }

    fn add_texts(&mut self, name: &str, text: &str) {
        let mut hash = Context::new(&SHA256);
        add_text(&mut hash, name);
        add_text(&mut hash, text);
        self.digests.push(hash.finish());
    }

    /// Returns a digest of everything that was read. Two loads with the same digest
    /// have read the same content.
    pub fn digest(&self) -> Digest {
        let mut hash = Context::new(&SHA256);
        self.digests
            .iter()
            .for_each(|text| hash.update(text.as_ref()));
        hash.finish()
    }

    fn add_data(
        &mut self,
        path: &Path,
        at: &[String],
        value: Value,
        bytes: usize,
    ) -> Result<(), Failure> {
        if at.is_empty() && value.entries().is_none() {
            return Err(Failure::of(path, "the data must be an object"));
        }
        self.data.add(at, value).map_err(|at| {
            Failure::of(
                path,
                format_args!("the data at {at} is in another file too"),
            )
        })?;
        self.data_files += 1;
        self.data_bytes = self.data_bytes.saturating_add(weight::at(at, bytes));
        Ok(())
    }

    /// Adds a bundle. An error includes the path.
    pub fn add_bundle(&mut self, path: &Path, new: &bundle::Contents) -> Result<(), Failure> {
        for other in &self.bundles {
            if other.name == new.bundle.name {
                return Err(Failure::of(path, "another bundle has the same name"));
            }
            let mut roots = new.bundle.roots.iter();
            if let Some(root) = roots.find(|root| other.roots.overlaps(root)) {
                let text = format!(
                    "the root {:?} overlaps with a root of the bundle {:?}",
                    root.join("/"),
                    other.name
                );
                return Err(Failure::of(path, text));
            }
        }
        // The existing policies and data come from files, or from bundles with other
        // roots, so none of them may be below a root of this bundle.
        let roots = &new.bundle.roots;
        let is_owned = |module: &&Module| {
            let package = module.package.as_ref();
            package.is_some_and(|package| roots.have(package))
        };
        let owned = self.modules.iter().find(is_owned);
        let owned = owned.map(|module| module.name.clone()).or_else(|| {
            let root = roots.iter().find(|root| self.data.has(root))?;
            Some(format!("the data at /{}", root.join("/")))
        });
        if let Some(owned) = owned {
            return Err(Failure::of(
                path,
                format_args!("{owned} is below a root of this bundle"),
            ));
        }
        self.digests.push(new.digest);
        for (at, value, bytes) in &new.data {
            if *bytes > new.most.saturating_sub(self.data_bytes) {
                return Err(Failure::of(
                    path,
                    format_args!("the data takes more than {} bytes of memory", new.most),
                ));
            }
            self.add_data(path, at, value.clone(), *bytes)?;
        }
        self.modules.extend(new.modules.iter().cloned());
        self.bundles.push(new.bundle.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str) -> Vec<String> {
        path.split('/')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn data_of_several_files_is_one() {
        let mut tree = Tree::default();
        for (path, text) in [
            ("", r#"{"a":{"x":1},"b":[1]}"#),
            ("a/y", "2"),
            ("", r#"{"a":{"z":{"n":3}}}"#),
            ("a/z/m", "{}"),
        ] {
            tree.add(&names(path), json::parse(text).unwrap()).unwrap();
        }
        let value = tree.value();
        assert_eq!(
            json::to_json(&value),
            r#"{"a":{"x":1,"y":2,"z":{"m":{},"n":3}},"b":[1]}"#
        );
        for (path, text, at) in [
            ("a", r#"{"x":1}"#, "/a/x"),
            ("a/x/y", "1", "/a/x"),
            ("", r#"{"b":[1]}"#, "/b"),
            ("a/z", "1", "/a/z"),
        ] {
            let mut tree = Tree::from(value.clone());
            assert_eq!(
                tree.add(&names(path), json::parse(text).unwrap()),
                Err(at.to_owned())
            );
        }
    }

    #[test]
    fn a_file_is_known_by_its_name() {
        for (name, kind) in [
            ("a.rego", Some(Kind::Policy)),
            ("a.b.json", Some(Kind::Json)),
            ("a.yaml", Some(Kind::Yaml)),
            ("a.yml", Some(Kind::Yaml)),
            ("README.md", None),
            ("rego", None),
            ("a.rego~", None),
        ] {
            assert_eq!(Kind::of(name), kind, "{name}");
        }
    }
}
