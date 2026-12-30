//! The policies, compiled queries, and data that requests are answered with. An evaluation uses
//! one [`World`] from start to end, so that a reload or change during the request can't affect
//! only part of the decision. A write checks the authorization again if the world has changed in
//! the meantime.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rego_rust::{Engine, EvalCode, EvalError, Limits, LoadError, Options, Query, Value};

use crate::answer::quoted;
use crate::bundle::Bundle;
use crate::target::{integer, place};
use crate::texts::Texts;

/// The maximum number of cached path queries and the maximum query length in bytes eligible
/// for caching. Clients can request arbitrarily many different paths.
const MOST_QUERIES: usize = 1000;
const LONGEST_KEPT: usize = 1024;

/// The largest number of path names in a query. A longer query would nest too deeply.
const MOST_NAMES: usize = 100;
/// The deepest nesting of a value, so longer paths never lead to one.
const DEEPEST: usize = 1000;

/// The policies of one load, with the queries that are compiled for them.
pub(crate) struct Policies {
    pub engine: Engine,
    pub texts: Arc<Texts>,
    /// A query that always succeeds. Evaluating it checks the data against the rules.
    always: Query,
    /// `data.system.authz.allow`.
    pub authorize: Query,
    /// `data.system.log.mask` and `data.system.log.drop`.
    pub mask: Query,
    pub drop: Query,
    /// Whether there may be rules for the mask and drop queries.
    has_mask: bool,
    has_drop: bool,
    /// The SHA-256 that identifies the policies' content, prefixed with `sha256:`, from
    /// [`Texts::revision`].
    pub revision: Arc<str>,
    paths: Mutex<HashMap<String, Arc<Query>>>,
    pub bundles: Vec<Bundle>,
    pub counts: Counts,
    /// Whether all bundles in the settings have been loaded.
    pub are_complete: bool,
}

/// The numbers of policies, data files, and bundles that a load has read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub policies: usize,
    pub data_files: usize,
    pub bundles: usize,
}

/// Returns the text of the query for the value at a path, which is bound to `x`. For a long path,
/// the query covers only the first `MOST_NAMES` names, and [`below`] follows the rest.
fn text_of(path: &[String]) -> String {
    let mut text = String::from("x = data");
    for name in path.iter().take(MOST_NAMES) {
        text += &match integer(name) {
            // A number finds an array item, and also an object member whose key is the text of
            // the number.
            Some(number) => format!("[{number}]"),
            None => format!("[{}]", quoted(name)),
        };
    }
    text
}

fn owned(path: &str) -> Vec<String> {
    path.split('/').map(str::to_owned).collect()
}

/// Returns limits for queries that look at only a few values.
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
        // A package below `system.log.mask`, or a rule such as `mask.a`, doesn't define a valid
        // mask, but shows that one is intended. The query is therefore evaluated, and that
        // reports the mistake.
        let own = ["system", "log"];
        let could_have = policies.texts.modules.iter().any(|module| {
            let package = module.package.as_deref();
            package.is_none_or(|names| names.iter().zip(own).all(|(name, own)| name == own))
        });
        policies.has_mask = could_have || policies.has_rule(&owned("system/log/mask"));
        policies.has_drop = could_have || policies.has_rule(&owned("system/log/drop"));
        Ok(policies)
    }

    /// Returns the query for a path, and whether it was cached.
    pub fn query(&self, path: &[String]) -> Result<(Arc<Query>, bool), LoadError> {
        let text = text_of(path);
        let paths = || self.paths.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(query) = paths().get(&text) {
            return Ok((Arc::clone(query), true));
        }
        let query = Arc::new(self.engine.query(&text)?);
        if text.len() <= LONGEST_KEPT {
            let mut paths = paths();
            // The whole cache is cleared at the limit. A client that asks for this many different
            // paths is unlikely to repeat them.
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

    /// Checks that no data value is at the path of a rule.
    pub fn check(&self, data: &Value) -> Result<(), EvalError> {
        self.engine
            .eval(&self.always, data, None, &small())
            .map(drop)
    }

    /// Returns whether there's a rule at a path or above it.
    pub fn has_rule(&self, path: &[String]) -> bool {
        let below = |value, name: &String| Value::object(vec![(name.as_str().into(), value)]);
        let path = &path[..path.len().min(DEEPEST)];
        let data = path.iter().rev().fold(Value::object(Vec::new()), below);
        self.check(&data)
            .is_err_and(|error| error.code == EvalCode::DataConflict)
    }
}

/// The policies and data that are in use at one moment.
pub(crate) struct World {
    pub policies: Arc<Policies>,
    pub data: Value,
    /// An upper bound of the memory that the data takes, in bytes.
    pub bytes: usize,
}

/// Follows the names of a path that its query doesn't cover, and returns the value there.
pub(crate) fn below(value: Value, path: &[String]) -> Option<Value> {
    let mut names = path.iter().skip(MOST_NAMES);
    names.try_fold(value, |value, name| match value.items() {
        Some(items) => items.get(place(name)?).cloned(),
        None => value.get_str(name).cloned(),
    })
}

/// Returns all values except the package `system`.
pub(crate) fn without_system(all: &Value) -> Value {
    let entries = all.entries().into_iter().flatten();
    let others = entries.filter(|(name, _)| name.as_str() != Some("system"));
    Value::object(
        others
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    )
}

/// Returns whether a path reaches an array in the data with a name that isn't an index in its
/// plain form, such as `01` or `-1`. The engine would accept `01` as an index, as OPA does.
pub(crate) fn misreads(data: &Value, names: impl Iterator<Item = impl AsRef<str>>) -> bool {
    misreads_until(data, names, |_| false)
}

/// Like [`misreads`], for a path of a change. In an array, `-` stands for the position after
/// the last item, and the names after it aren't checked. In an object, `-` is a name.
pub(crate) fn misreads_change(data: &Value, names: impl Iterator<Item = impl AsRef<str>>) -> bool {
    misreads_until(data, names, |name| name == "-")
}

/// `is_end` returns whether a name in an array ends the check.
fn misreads_until(
    data: &Value,
    names: impl Iterator<Item = impl AsRef<str>>,
    is_end: impl Fn(&str) -> bool,
) -> bool {
    let mut value = data;
    for name in names {
        let next = match (value.items(), place(name.as_ref())) {
            (Some(_), _) if is_end(name.as_ref()) => return false,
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
    /// Returns whether `data.system.log` may have a value with this name, from a rule or from a
    /// data file.
    pub fn has_log_rule(&self, name: &str) -> bool {
        let has_rule = match name {
            "mask" => self.policies.has_mask,
            _ => self.policies.has_drop,
        };
        let data = || self.data.get_str("system")?.get_str("log")?.get_str(name);
        has_rule || data().is_some()
    }

    /// Returns the value that a query binds to `x`, or `None` if it's undefined.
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

/// The [`World`] in use. A lock ensures that it's replaced by one change at a time.
pub(crate) struct Current {
    world: RwLock<Arc<World>>,
    changing: Mutex<IsChanged>,
}

/// Whether clients have changed the data since the files were loaded.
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
        // Dropping the old world can take long, so it happens after the lock is released.
        drop(old);
    }

    /// Replaces the world with that of a new load. Returns whether this discards changes that
    /// clients made to the data.
    pub fn replace(&self, world: World) -> bool {
        let mut changed = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.put(world);
        std::mem::take(&mut changed.0)
    }

    /// Replaces the world with the one that `make` returns, and doesn't reset the flag for
    /// changes by clients. `make` receives the world in use and decides which data is kept.
    pub fn update<E>(&self, make: impl FnOnce(&World) -> Result<World, E>) -> Result<(), E> {
        let _changed = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.world();
        self.put(make(&now)?);
        Ok(())
    }

    /// Changes the data. `change` receives the world in use and returns the new one, or `None` to
    /// keep the current one.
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
