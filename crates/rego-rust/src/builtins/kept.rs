//! The compiled patterns and schemas that an engine caches between evaluations,
//! limited in number and in size.

use super::Context;
use crate::error::Fault;
use crate::number::{Digits, Number};
use crate::stack::with_room;
use crate::value::{Repr, Value};
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, RwLock};

/// The largest number of entries in one cache.
const MOST: usize = 1000;
/// The largest total size of one cache in bytes, as estimated.
const LARGEST: u64 = 32 << 20;

pub struct Kept<K, V>(RwLock<Inner<K, V>>);

struct Inner<K, V> {
    map: HashMap<K, V>,
    weight: u64,
}

impl<K, V> Default for Inner<K, V> {
    fn default() -> Self {
        Inner {
            map: HashMap::new(),
            weight: 0,
        }
    }
}

impl<K, V> Default for Kept<K, V> {
    fn default() -> Self {
        Kept(RwLock::default())
    }
}

impl<K: Hash + Eq, V: Clone> Kept<K, V> {
    pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        // If another thread panicked while it held the lock, the entries are
        // still complete.
        let inner = self.0.read().unwrap_or_else(|e| e.into_inner());
        inner.map.get(key).cloned()
    }

    #[cfg(test)]
    #[allow(dead_code, reason = "only with a feature")]
    pub fn clear(&self) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Inner::default();
    }

    /// Adds an entry. If the cache would exceed a limit, all other entries are
    /// removed first. An entry of more than half the size limit isn't cached.
    pub fn keep(&self, key: K, value: V, weight: u64) {
        if weight > LARGEST / 2 {
            return;
        }
        let mut inner = self.0.write().unwrap_or_else(|e| e.into_inner());
        if inner.map.len() >= MOST || inner.weight + weight > LARGEST {
            inner.map.clear();
            inner.weight = 0;
        }
        // Another thread may have added the same entry in the meantime.
        if inner.map.insert(key, value).is_none() {
            inner.weight += weight;
        }
    }
}

/// A value as a cache key. Two keys are equal only if their numbers are also
/// written the same way: `1` and `1.0` are equal values, but can mean different
/// things in a schema.
#[derive(Clone)]
pub struct Exact(pub Value);

impl Hash for Exact {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for Exact {
    fn eq(&self, other: &Self) -> bool {
        same(&self.0, &other.0)
    }
}

impl Eq for Exact {}

impl Exact {
    /// Returns whether two values are the same key. A long comparison can be
    /// stopped.
    pub fn same(context: &mut Context, a: &Value, b: &Value) -> Result<bool, Fault> {
        let work = a.comparing(b);
        context.pulse(1 + work)?;
        if !context.is_long(work) {
            return Ok(same(a, b));
        }
        with_room(|| {
            // If the types differ, there is nothing to iterate over, and `same`
            // returns `false` at once.
            let lists = a.items().zip(b.items());
            let (all, others) = lists.unwrap_or_default();
            let entries = a.pairs().zip(b.pairs());
            let (pairs, with) = entries.unwrap_or_default();
            if all.is_empty() && pairs.is_empty() {
                return Ok(same(a, b));
            }
            if all.len() != others.len() || pairs.len() != with.len() {
                return Ok(false);
            }
            for (a, b) in all.iter().zip(others) {
                if !Exact::same(context, a, b)? {
                    return Ok(false);
                }
            }
            for (a, b) in pairs.iter().zip(with) {
                if !Exact::same(context, &a.0, &b.0)? || !Exact::same(context, &a.1, &b.1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (
            Value(Repr::Number(Number(Digits::Int(a)))),
            Value(Repr::Number(Number(Digits::Int(b)))),
        ) => a == b,
        (Value(Repr::Number(a)), Value(Repr::Number(b))) => a.to_string() == b.to_string(),
        (Value(Repr::Array(one)), Value(Repr::Array(two)))
        | (Value(Repr::Set(one)), Value(Repr::Set(two))) => {
            let (all, others) = (a.items().unwrap_or_default(), b.items().unwrap_or_default());
            Arc::ptr_eq(one, two)
                || all.len() == others.len() && all.iter().zip(others).all(|(a, b)| same(a, b))
        }
        (Value(Repr::Object(one)), Value(Repr::Object(two))) => {
            let (all, others) = (a.pairs().unwrap_or_default(), b.pairs().unwrap_or_default());
            Arc::ptr_eq(one, two)
                || all.len() == others.len()
                    && (all.iter().zip(others)).all(|(a, b)| same(&a.0, &b.0) && same(&a.1, &b.1))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_more_is_kept_than_so_much() {
        let kept: Kept<u64, u64> = Kept::default();
        let each = LARGEST / 8;
        for key in 0..100 {
            kept.keep(key, key, each);
            assert_eq!(kept.get(&key), Some(key));
        }
        assert!((0..100).filter(|key| kept.get(key).is_some()).count() <= 8);
        kept.keep(200, 1, LARGEST);
        assert_eq!(kept.get(&200), None);
        for key in 0..5000 {
            kept.keep(key, key, 1);
        }
        assert!((0..5000).filter(|key| kept.get(key).is_some()).count() <= MOST);
        // Adding the same entry again doesn't count its size twice.
        for _ in 0..100 {
            kept.keep(1, 1, each);
        }
        assert_eq!(kept.get(&1), Some(1));
        // An empty cache has room for all of its size.
        kept.clear();
        for key in 0..8 {
            kept.keep(key, key, each);
        }
        assert!((0..8).all(|key| kept.get(&key).is_some()));
    }
}
