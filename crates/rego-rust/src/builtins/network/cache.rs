//! The responses that an engine caches between evaluations, for requests that
//! set `cache` or `force_cache`.

use crate::value::Value;
use std::collections::HashMap;
use std::sync::Mutex;

/// The maximum number of cached responses. `MAX_SIZE` limits the raw body
/// of each response in bytes.
const MAX_KEPT: usize = 100;
const MAX_SIZE: u64 = 1024 * 1024;

/// The cached responses by request, each with the time at which it expires.
#[derive(Default)]
pub struct Kept(Mutex<HashMap<Value, (Value, i64)>>);

impl Kept {
    pub fn find(&self, request: &Value, now: i64) -> Option<Value> {
        let kept = self.0.lock().ok()?;
        let (value, until) = kept.get(request)?;
        (now < *until).then(|| value.clone())
    }

    pub fn keep(&self, (request, value): (Value, Value), until: i64, size: u64) {
        if size > MAX_SIZE {
            return;
        }
        let Ok(mut kept) = self.0.lock() else { return };
        if kept.len() >= MAX_KEPT {
            kept.clear();
        }
        kept.insert(request, (value, until));
    }
}
