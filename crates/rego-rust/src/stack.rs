//! Room on the stack for what goes through a value level by level.

/// What must be free. A value nests 1,000 levels at most, and to write one as
/// YAML, or to make one of two, takes the most for each: 360 KiB in all. A
/// build that isn't optimised takes several times that.
const FREE: usize = if cfg!(debug_assertions) { 4096 } else { 512 } * 1024;

/// Runs `body` with enough of the stack for any one function over a value: on
/// a new piece of it, when little is left of this one.
#[inline]
pub fn with_room<T>(body: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(FREE, 4 * FREE, body)
}
