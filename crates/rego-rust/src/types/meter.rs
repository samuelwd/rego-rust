//! Limits the work for the type check of a policy. The size of types can double with each rule,
//! and nested comprehensions are checked again at each level. Without a limit, the check of such a
//! policy could take minutes. With the limit, the policy is refused.

use crate::stop::Stop;
use crate::value::Value;
use std::cell::Cell;

/// The number of steps for one policy or query, in addition to [`STEPS_PER_BYTE`]. In one step, the
/// check processes one type or term, which takes at most some tens of nanoseconds.
const STEPS: u64 = 50_000_000;

/// The number of additional steps for each byte of the source.
const STEPS_PER_BYTE: u64 = 40;

/// The number of steps to count for each new part of a type. This also limits the memory, to at
/// most 40 bytes for each step.
const PLACE: u64 = 10;

/// The number of bytes of a value that can be compared, hashed, or written in one step.
const READ: u64 = 64;

/// The number of bytes of a value that can be copied in one step.
const COPIED: u64 = 8;

/// The meter checks whether to stop each time the number of remaining steps passes a multiple of
/// `TURN`. That many steps take well under a millisecond.
const TURN: u64 = 1 << 12;

/// The maximum nesting depth of a type, which is the same as that of a value.
const DEPTH: u16 = 1_000;

/// Counts the remaining steps. When the meter runs out, functions may return early with
/// incorrect results. The type check must then end with an error regardless of those results.
#[derive(Debug)]
pub struct Meter {
    left: Cell<u64>,
    stop: Stop,
}

impl Meter {
    /// Creates a meter for a source with this many bytes.
    pub fn new(source: usize) -> Meter {
        Meter::watching(source, &Stop::default())
    }

    /// Creates a meter like [`Meter::new`] that also runs out when `stop` is due.
    pub fn watching(source: usize, stop: &Stop) -> Meter {
        Meter {
            left: Cell::new(STEPS + source as u64 * STEPS_PER_BYTE),
            stop: stop.clone(),
        }
    }

    /// Creates a meter with this many steps.
    #[cfg(test)]
    pub fn of(steps: u64) -> Meter {
        Meter {
            left: Cell::new(steps),
            stop: Stop::default(),
        }
    }

    /// Counts steps. Returns whether more than `steps` were left before. If the evaluation must
    /// stop, the meter runs out, but this call can still return `true`.
    #[inline]
    pub fn work(&self, steps: u64) -> bool {
        let left = self.left.get();
        let after = left.saturating_sub(steps);
        self.left.set(after);
        if left / TURN != after / TURN && self.stop.is_due() {
            self.left.set(0);
        }
        left > steps
    }

    /// Counts the steps for reading a whole value. Values in a policy can have any size, even as
    /// keys.
    #[inline]
    pub fn read(&self, value: &Value) -> bool {
        self.work(value.size() / READ)
    }

    /// Counts the steps for a binary search for a key among this many sorted keys.
    #[inline]
    pub fn find(&self, key: &Value, among: usize) -> bool {
        let looks = u64::from(usize::BITS - among.leading_zeros());
        self.work(1 + key.size() / READ * looks)
    }

    /// Counts the steps for copying a value.
    pub fn copy(&self, value: &Value) -> bool {
        self.work(1 + value.size() / COPIED)
    }

    /// Counts the steps for creating a type with this many parts. If `depth` is above the limit,
    /// the meter runs out.
    pub fn make(&self, places: usize, depth: u16) {
        self.work((places as u64 + 1).saturating_mul(PLACE));
        if depth > DEPTH {
            self.left.set(0);
        }
    }

    pub fn is_spent(&self) -> bool {
        self.left.get() == 0
    }

    /// Returns the number of remaining steps.
    pub fn left(&self) -> u64 {
        self.left.get()
    }
}
