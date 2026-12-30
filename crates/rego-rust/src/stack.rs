//! Provides enough stack for recursive functions over values.

/// The stack space in bytes that must be free before a recursive function starts. This assumes
/// a value nested at most 1,000 levels. Writing YAML and merging two values use the most stack
/// per level, up to 360 KiB in total, and several times as much without optimization.
const FREE: usize = if cfg!(debug_assertions) { 4096 } else { 512 } * 1024;

/// Runs `body` with enough stack for one recursive function over a value. Allocates a new stack
/// segment if the current one has less than [`FREE`] bytes left.
#[inline]
pub fn with_room<T>(body: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(FREE, 4 * FREE, body)
}
