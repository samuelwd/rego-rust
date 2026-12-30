//! The patterns of a schema, together with the caches of their searches. The `regex` crate
//! makes these caches at the first search with a copy of a pattern, which takes far longer
//! than searching a short text, and keeps them in the copy, separately for each thread. Each
//! validation therefore uses its own copies, and leaves them to the next validation on the
//! same thread. All copies in an engine share one size limit. Beyond that limit, each search
//! makes new caches.

use crate::builtins::regexes::Pattern;
use crate::builtins::{Context, Fault};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

/// The limit in estimated bytes for pattern copies retained by an engine,
/// including their search caches.
const MOST: u64 = 32 << 20;

/// The estimated bytes reserved for retained pattern copies and their
/// search caches across the engine.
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

/// A pattern of a schema, and its index among the schema's patterns.
#[derive(Debug)]
pub struct Numbered {
    pub pattern: Pattern,
    pub number: usize,
}

/// The copies that finished validations left for later ones.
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

    /// Returns the copies for one validation: those left on this thread, or an
    /// empty set.
    pub fn take(&self) -> Searchers {
        let thread = thread::current().id();
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = left.iter().rposition(|one| one.thread == thread) {
            return left.remove(own);
        }
        // The oldest copies may belong to a thread that has ended, so they are
        // removed first to make room.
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

/// The copies that one validation uses, indexed by the pattern's number.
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
        // The patterns for the names of an object reuse their copies in the
        // same way.
        check_value(
            &cache,
            r#"{"a-1": 1}"#,
            r#"{"patternProperties": {"^a": {}}}"#,
        );
        assert!(taken(&cache) > first);
    }

    /// A large pattern's caches could take far more memory than the size
    /// counted for a copy, so its copies aren't kept.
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

    /// Copies left by a thread that has ended can't be reused by another
    /// thread.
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
        // Removing the schemas from the cache also frees their copies.
        cache.schemas.clear();
        assert_eq!(taken(&cache), 0);
    }
}
