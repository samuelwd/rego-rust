//! Responses an engine keeps from one evaluation to the next, for requests
//! that ask for it with `cache` or `force_cache`.

use crate::value::Value;
use std::collections::HashMap;
use std::sync::Mutex;

/// How many responses are kept, and how large one may be.
const MAX_KEPT: usize = 100;
const MAX_SIZE: u64 = 1024 * 1024;

/// Each response, by its request, with the time it is good until.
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
