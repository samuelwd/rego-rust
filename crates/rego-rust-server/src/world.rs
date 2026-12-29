//! What requests are answered with: the policies, their queries, and the data.
//! A request takes them once, so a reload or a change in between isn't seen by
//! half of it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rego_rust::{Engine, EvalCode, EvalError, Limits, LoadError, Options, Query, Value};

use crate::answer::quoted;
use crate::bundle::Bundle;
use crate::target::{integer, place};
use crate::texts::Texts;

/// How many queries for paths are kept, and how long a path's text can be for
/// that. A client can ask for any number of paths.
const MOST_QUERIES: usize = 1000;
const LONGEST_KEPT: usize = 1024;

/// How many names of a path a query has. A longer one would nest too deep.
const MOST_NAMES: usize = 100;
/// No value nests deeper, and so no path leads further.
const DEEPEST: usize = 1000;

/// The policies of one load, with what is prepared of them.
pub(crate) struct Policies {
    pub engine: Engine,
    pub texts: Arc<Texts>,
    /// A query that holds in any case, to check data against the rules.
    always: Query,
    /// `data.system.authz.allow`.
    pub authorize: Query,
    /// `data.system.log.mask` and `data.system.log.drop`.
    pub mask: Query,
    pub drop: Query,
    /// Whether there can be rules for these.
    has_mask: bool,
    has_drop: bool,
    /// The SHA-256 of what the policies are, with `sha256:` before it.
    pub revision: Arc<str>,
    paths: Mutex<HashMap<String, Arc<Query>>>,
    pub bundles: Vec<Bundle>,
    pub counts: Counts,
    /// Whether every bundle of the settings is there.
    pub are_complete: bool,
}

/// What a load has read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub policies: usize,
    pub data_files: usize,
    pub bundles: usize,
}

/// The query for the value at a path, or at the first names of a long one, which it
/// gives as `x`.
fn text_of(path: &[String]) -> String {
    let mut text = String::from("x = data");
    for name in path.iter().take(MOST_NAMES) {
        text += &match integer(name) {
            // It finds an item of an array, and the member of an object too.
            Some(number) => format!("[{number}]"),
            None => format!("[{}]", quoted(name)),
        };
    }
    text
}

fn owned(path: &str) -> Vec<String> {
    path.split('/').map(str::to_owned).collect()
}

/// Limits for what only looks at a few values.
fn small() -> Options {
    Options::default().with_limits(Limits::default().with_steps(10_000))
}

impl Policies {
    pub fn new(
        engine: Engine,
        texts: Arc<Texts>,
        bundles: Vec<Bundle>,
        counts: Counts,
    ) -> Result<Self, LoadError> {
        let query = |path: &str| engine.query(&text_of(&owned(path)));
        let mut policies = Policies {
            always: engine.query("true")?,
            authorize: query("system/authz/allow")?,
            mask: query("system/log/mask")?,
            drop: query("system/log/drop")?,
            has_mask: false,
            has_drop: false,
            revision: texts.revision().into(),
            paths: Mutex::default(),
            engine,
            texts,
            bundles,
            counts,
            are_complete: true,
        };
        // A package below `mask`, or a rule such as `mask.a`, isn't a mask, but somebody wants
        // one. The evaluation says so.
        let own = ["system", "log"];
        let could_have = policies.texts.modules.iter().any(|module| {
            let package = module.package.as_deref();
            package.is_none_or(|names| names.iter().zip(own).all(|(name, own)| name == own))
        });
        policies.has_mask = could_have || policies.has_rule(&owned("system/log/mask"));
        policies.has_drop = could_have || policies.has_rule(&owned("system/log/drop"));
        Ok(policies)
    }

    /// The query for a path, and whether it was there already.
    pub fn query(&self, path: &[String]) -> Result<(Arc<Query>, bool), LoadError> {
        let text = text_of(path);
        let paths = || self.paths.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(query) = paths().get(&text) {
            return Ok((Arc::clone(query), true));
        }
        let query = Arc::new(self.engine.query(&text)?);
        if text.len() <= LONGEST_KEPT {
            let mut paths = paths();
            // Whoever asks for that many different paths has no use for them again.
            let old = if paths.len() >= MOST_QUERIES {
                std::mem::take(&mut *paths)
            } else {
                HashMap::new()
            };
            paths.insert(text, Arc::clone(&query));
            drop(paths);
            drop(old);
        }
        Ok((query, false))
    }

    /// Checks that no value of the data is where a rule is.
    pub fn check(&self, data: &Value) -> Result<(), EvalError> {
        self.engine
            .eval(&self.always, data, None, &small())
            .map(drop)
    }

    /// Whether a rule is at a path, or above it.
    pub fn has_rule(&self, path: &[String]) -> bool {
        let below = |value, name: &String| Value::object(vec![(name.as_str().into(), value)]);
        let path = &path[..path.len().min(DEEPEST)];
        let data = path.iter().rev().fold(Value::object(Vec::new()), below);
        self.check(&data)
            .is_err_and(|error| error.code == EvalCode::DataConflict)
    }
}

/// The policies and the data of a moment.
pub(crate) struct World {
    pub policies: Arc<Policies>,
    pub data: Value,
    /// The data takes at most so much memory.
    pub bytes: usize,
}

/// The value that the names of a path after those of its query lead to.
pub(crate) fn below(value: Value, path: &[String]) -> Option<Value> {
    let mut names = path.iter().skip(MOST_NAMES);
    names.try_fold(value, |value, name| match value.items() {
        Some(items) => items.get(place(name)?).cloned(),
        None => value.get_str(name).cloned(),
    })
}

/// All values but those of the package `system`.
pub(crate) fn without_system(all: &Value) -> Value {
    let entries = all.entries().into_iter().flatten();
    let others = entries.filter(|(name, _)| name.as_str() != Some("system"));
    Value::object(
        others
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    )
}

/// Whether names lead to an item of an array in the data by another text than its plain
/// integer. The engine reads `01` as an item there, as OPA does.
pub(crate) fn misreads(data: &Value, names: impl Iterator<Item = impl AsRef<str>>) -> bool {
    let mut value = data;
    for name in names {
        let next = match (value.items(), place(name.as_ref())) {
            (Some(_), None) => return true,
            (Some(items), Some(place)) => items.get(place),
            (None, _) => value.get_str(name.as_ref()),
        };
        let Some(next) = next else { return false };
        value = next;
    }
    false
}

impl World {
    /// Whether `data.system.log` can have a rule with this name. It can also be a value in a data
    /// file.
    pub fn has_log_rule(&self, name: &str) -> bool {
        let has_rule = match name {
            "mask" => self.policies.has_mask,
            _ => self.policies.has_drop,
        };
        let data = || self.data.get_str("system")?.get_str("log")?.get_str(name);
        has_rule || data().is_some()
    }

    /// The value that a query has for `x`, or `None` if it's undefined.
    pub fn value(
        &self,
        query: &Query,
        input: Option<&Value>,
        options: &Options,
    ) -> Result<Option<Value>, EvalError> {
        let rows = self
            .policies
            .engine
            .eval(query, &self.data, input, options)?;
        Ok(rows.into_iter().next().and_then(|mut row| row.remove("x")))
    }
}

/// The world in use, and those who replace it one after the other.
pub(crate) struct Current {
    world: RwLock<Arc<World>>,
    changing: Mutex<IsChanged>,
}

/// Whether the data has changes that aren't in any file.
struct IsChanged(bool);

impl Current {
    pub fn new(world: World) -> Self {
        Current {
            world: RwLock::new(Arc::new(world)),
            changing: Mutex::new(IsChanged(false)),
        }
    }

    pub fn world(&self) -> Arc<World> {
        Arc::clone(&self.world.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn put(&self, world: World) {
        let new = Arc::new(world);
        let old = std::mem::replace(
            &mut *self.world.write().unwrap_or_else(PoisonError::into_inner),
            new,
        );
        // This can take long, so it's after the lock.
        drop(old);
    }

    /// Takes what a load has made. Gives whether changes of the data are lost by it.
    pub fn replace(&self, world: World) -> bool {
        let mut changed = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.put(world);
        std::mem::take(&mut changed.0)
    }

    /// Takes a new world that keeps the clients' changes of the data. `make` makes it of
    /// the one in use.
    pub fn update<E>(&self, make: impl FnOnce(&World) -> Result<World, E>) -> Result<(), E> {
        let _changed = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.world();
        self.put(make(&now)?);
        Ok(())
    }

    /// Changes the data. `change` makes the new world of the one in use, or gives
    /// `None` to leave it.
    pub fn change<E>(
        &self,
        change: impl FnOnce(&World) -> Result<Option<World>, E>,
    ) -> Result<(), E> {
        let mut changed = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.world();
        if let Some(world) = change(&now)? {
            self.put(world);
            changed.0 = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rego_rust::json;

    use super::*;

    fn world(policy: &str, data: &str) -> World {
        let engine = Engine::load(&[("a.rego", policy)]).unwrap();
        let policies =
            Policies::new(engine, Arc::default(), Vec::new(), Counts::default()).unwrap();
        World {
            policies: Arc::new(policies),
            data: json::parse(data).unwrap(),
            bytes: data.len(),
        }
    }

    #[test]
    fn a_path_finds_rules_and_data() {
        let world = world(
            "package a\nb := {\"c\": [1, 2]}\nd if false\nr := data.h",
            r#"{"e":{"1":"text","007":7,"7":1,"a\"/\n":[5]},"f":null,"h":[1,2]}"#,
        );
        let at = |path: &str| {
            if misreads(&world.data, path.split('/')) {
                return None;
            }
            let (query, _) = world.policies.query(&owned(path)).unwrap();
            world
                .value(&query, None, &Options::default())
                .unwrap()
                .map(|value| json::to_json(&value))
        };
        for (path, want) in [
            ("a/b/c/1", Some("2")),
            ("h/1", Some("2")),
            ("h/01", None),
            ("a/r/1", Some("2")),
            ("a/r/01", None),
            ("h/+1", None),
            ("e/01", None),
            ("e/007", Some("7")),
            ("h/2", None),
            ("h/-1", None),
            ("a/d", None),
            ("e/1", Some("\"text\"")),
            ("f", Some("null")),
            ("g/h", None),
        ] {
            assert_eq!(at(path).as_deref(), want, "{path}");
        }
        let long = vec!["g".to_owned(); 5000];
        let (query, _) = world.policies.query(&long).unwrap();
        assert!(
            world
                .value(&query, None, &Options::default())
                .unwrap()
                .is_none()
        );
        assert!(!world.policies.has_rule(&long));
        let odd = ["e".to_owned(), "a\"/\n".to_owned(), "0".to_owned()];
        let query = world.policies.query(&odd).unwrap().0;
        assert_eq!(
            world.value(&query, None, &Options::default()).unwrap(),
            Some(5.into())
        );
        assert!(world.policies.query(&odd).unwrap().1);
    }

    #[test]
    fn a_rule_is_told_from_a_package() {
        let world = world(
            "package a.b\nc if false\nd[x].e := 1 if some x in input.l",
            "{}",
        );
        for (path, is_rule) in [
            ("a/b/c", true),
            ("a/b/c/x", true),
            ("a/b", false),
            ("a/b/x", false),
            ("x", false),
        ] {
            assert_eq!(world.policies.has_rule(&owned(path)), is_rule, "{path}");
        }
    }

    #[test]
    fn the_queries_that_are_kept_have_a_limit() {
        let world = world("package a", "{}");
        for number in 0..MOST_QUERIES + 10 {
            world.policies.query(&[format!("n{number}")]).unwrap();
        }
        world.policies.query(&["x".repeat(LONGEST_KEPT)]).unwrap();
        assert_eq!(world.policies.paths.lock().unwrap().len(), 10);
    }

    #[test]
    fn changes_are_seen_as_a_whole() {
        let current = Current::new(world("package a\nb := 1", "{}"));
        let before = current.world();
        let change = |text: &str| {
            current.change(|now| {
                let data = json::parse(text).unwrap();
                now.policies.check(&data)?;
                Ok::<_, EvalError>(Some(World {
                    policies: Arc::clone(&now.policies),
                    data,
                    bytes: 0,
                }))
            })
        };
        change(r#"{"x":1}"#).unwrap();
        assert_eq!(
            change(r#"{"a":{"b":1}}"#).unwrap_err().code,
            EvalCode::DataConflict
        );
        assert_eq!(json::to_json(&before.data), "{}");
        assert_eq!(json::to_json(&current.world().data), r#"{"x":1}"#);
        assert!(current.replace(world("package a", "{}")));
        assert!(!current.replace(world("package a", "{}")));
    }

    #[test]
    fn a_long_path_goes_on_after_its_query() {
        let nested = |count: usize| {
            let inner = json::parse(r#"[{"b":1}]"#).unwrap();
            (0..count).fold(inner, |value, _| Value::object(vec![("a".into(), value)]))
        };
        let mut path = vec!["a".to_owned(); 150];
        path.extend(["0".to_owned(), "b".to_owned()]);
        let found = below(nested(150 - MOST_NAMES), &path);
        assert_eq!(found, Some(1.into()));
        path[151] = "c".into();
        assert_eq!(below(nested(150 - MOST_NAMES), &path), None);
        assert_eq!(below(1.into(), &path[..MOST_NAMES]), Some(1.into()));
    }
}
