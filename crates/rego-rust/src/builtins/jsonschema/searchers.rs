//! The patterns of a schema with the caches of their searches. The `regex` crate makes them
//! for the first search of a copy, which takes far longer than to search a short text, and
//! keeps them with the copy, for each thread that uses it. So a check has copies of its own,
//! and leaves them to the next one on the same thread. All copies in an engine together have
//! a limit, past which each search makes its caches anew.

use crate::builtins::regexes::Pattern;
use crate::builtins::{Context, Fault};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

/// The most that all copies in an engine take, with their caches.
const MOST: u64 = 32 << 20;

/// What the copies in an engine take.
#[derive(Clone, Debug, Default)]
pub struct Taken(Arc<AtomicU64>);

impl Taken {
    fn take(&self, weight: u64) -> bool {
        let more = |taken: u64| taken.checked_add(weight).filter(|sum| *sum <= MOST);
        let taken = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        taken.is_ok()
    }
}

/// A pattern of a schema, and which one of them it is.
#[derive(Debug)]
pub struct Numbered {
    pub pattern: Pattern,
    pub number: usize,
}

/// What the checks before have left.
#[derive(Debug)]
pub struct Idle {
    left: Mutex<Vec<Searchers>>,
    taken: Taken,
}

impl Idle {
    pub fn new(taken: Taken) -> Idle {
        Idle {
            left: Mutex::default(),
            taken,
        }
    }

    /// The copies for one check.
    pub fn take(&self) -> Searchers {
        let thread = thread::current().id();
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = left.iter().rposition(|one| one.thread == thread) {
            return left.remove(own);
        }
        // The thread of the oldest may have ended. It makes room for this one.
        let taken = self.taken.0.load(Ordering::Relaxed);
        if left.first().is_some_and(|one| taken + one.weight > MOST) {
            left.remove(0);
        }
        Searchers {
            thread,
            copies: Vec::new(),
            weight: 0,
            taken: self.taken.clone(),
        }
    }

    pub fn leave(&self, searchers: Searchers) {
        if searchers.weight > 0 {
            let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
            left.push(searchers);
        }
    }
}

/// The copies that one check uses, by the number of the pattern.
#[derive(Debug)]
pub struct Searchers {
    thread: ThreadId,
    copies: Vec<Option<Pattern>>,
    weight: u64,
    taken: Taken,
}

impl Searchers {
    pub fn is_match(
        &mut self,
        context: &mut Context,
        given: &Numbered,
        text: &str,
    ) -> Result<bool, Fault> {
        let Numbered { pattern, number } = given;
        if let Some(Some(copy)) = self.copies.get(*number) {
            return copy.is_match(context, text);
        }
        let copy = pattern.once();
        let is_match = copy.is_match(context, text)?;
        if let Some(weight) = pattern.with_caches()
            && self.taken.take(weight)
        {
            self.weight += weight;
            if self.copies.len() <= *number {
                self.copies.resize(number + 1, None);
            }
            self.copies[*number] = Some(copy);
        }
        Ok(is_match)
    }
}

impl Drop for Searchers {
    fn drop(&mut self) {
        self.copies.clear();
        self.taken.0.fetch_sub(self.weight, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::{Cache, jsonschema};
    use crate::{Host, Options, Value};

    fn taken(cache: &Cache) -> u64 {
        cache.searchers.0.load(Ordering::Relaxed)
    }

    fn check(cache: &Arc<Cache>, schema: &str) {
        check_value(cache, "\"a-1\"", schema);
    }

    fn check_value(cache: &Arc<Cache>, value: &str, schema: &str) {
        let mut context = Context::new(&Options::default(), cache.clone());
        let args = [Value::from(value), Value::from(schema)];
        assert!(jsonschema::matches(&mut context, &args).is_ok());
    }

    #[test]
    fn a_check_uses_what_the_one_before_has_left() {
        let cache = Arc::new(Cache::new(Host::default()));
        let schema = r#"{"allOf": [{"pattern": "^a"}, {"pattern": "[0-9]$"}]}"#;
        check(&cache, schema);
        let first = taken(&cache);
        assert!(first > 0);
        for _ in 0..100 {
            check(&cache, schema);
        }
        assert_eq!(taken(&cache), first);
        // The names of an object are searched in the same way.
        check_value(
            &cache,
            r#"{"a-1": 1}"#,
            r#"{"patternProperties": {"^a": {}}}"#,
        );
        assert!(taken(&cache) > first);
    }

    /// Its caches could take far more than what is counted for a small one.
    #[test]
    fn a_large_pattern_leaves_nothing() {
        let after = |schema: &str| {
            let cache = Arc::new(Cache::new(Host::default()));
            check(&cache, schema);
            taken(&cache)
        };
        let words: Vec<String> = (0..1000).map(|n| format!("word{n}[a-z]")).collect();
        assert!(after(r#"{"pattern": "word[0-9]"}"#) > 0);
        let large = format!(r#"{{"pattern": "{}"}}"#, words.join("|"));
        assert_eq!(after(&large), 0);
    }

    /// Those of a thread that has ended are no use to another.
    #[test]
    fn a_new_thread_has_room_after_others() {
        let cache = Arc::new(Cache::new(Host::default()));
        let one = |n| format!(r#"{{"pattern": "^{n}?a"}}"#);
        let schema = format!(
            r#"{{"allOf": [{}]}}"#,
            (0..30).map(one).collect::<Vec<_>>().join(",")
        );
        let mut all = Vec::new();
        for _ in 0..8 {
            let before = taken(&cache);
            thread::scope(|scope| scope.spawn(|| check(&cache, &schema)).join()).expect("it ends");
            all.push(taken(&cache));
            assert!(taken(&cache) >= before);
        }
        assert!(all[0] > 0 && all[7] == all[0] * (MOST / all[0]), "{all:?}");
    }

    #[test]
    fn all_schemas_and_threads_have_one_limit() {
        let cache = Arc::new(Cache::new(Host::default()));
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let cache = &cache;
                scope.spawn(move || {
                    for schema in 0..40 {
                        let one = |n| format!(r#"{{"pattern": "^{thread}?{schema}?{n}?a"}}"#);
                        let all: Vec<String> = (0..20).map(one).collect();
                        check(cache, &format!(r#"{{"allOf": [{}]}}"#, all.join(",")));
                        assert!(taken(cache) <= MOST);
                    }
                });
            }
        });
        assert!(taken(&cache) > MOST / 2);
        // The schemas go, and their copies with them.
        cache.schemas.clear();
        assert_eq!(taken(&cache), 0);
    }
}
