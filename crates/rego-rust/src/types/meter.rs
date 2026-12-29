//! What the check of a policy's types may take. A policy can have types that
//! double with each rule, and comprehensions in one another that are gone
//! through again at each level: it is refused then, not checked for minutes.

use crate::stop::Stop;
use crate::value::Value;
use std::cell::Cell;

/// How much may be done for one policy, or for one query. A step is a look at
/// one type or one term, and takes some tens of nanoseconds at most.
const STEPS: u64 = 50_000_000;

/// How much more for each byte of the source.
const STEPS_PER_BYTE: u64 = 40;

/// How many steps one more place in a type counts as. That bounds the memory:
/// what a step makes takes 40 bytes at most.
const PLACE: u64 = 10;

/// How many bytes of a value a step goes through, to compare, hash or write it.
const READ: u64 = 64;

/// And how many it copies.
const COPIED: u64 = 8;

/// After how many steps it looks whether to stop: well under a millisecond.
const TURN: u64 = 1 << 12;

/// How many levels a type may have, as a value may.
const DEPTH: u16 = 1_000;

/// Counts down what is left. Whoever asks when nothing is gets an answer at
/// once, which may be wrong: the check then ends, whatever it says.
#[derive(Debug)]
pub struct Meter {
    left: Cell<u64>,
    stop: Stop,
}

impl Meter {
    /// For a source of so many bytes.
    pub fn new(source: usize) -> Meter {
        Meter::watching(source, &Stop::default())
    }

    /// The same, and it runs out when it is told to stop.
    pub fn watching(source: usize, stop: &Stop) -> Meter {
        Meter {
            left: Cell::new(STEPS + source as u64 * STEPS_PER_BYTE),
            stop: stop.clone(),
        }
    }

    /// With so many steps.
    #[cfg(test)]
    pub fn of(steps: u64) -> Meter {
        Meter {
            left: Cell::new(steps),
            stop: Stop::default(),
        }
    }

    /// Counts steps, and says whether there were as many.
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

    /// Counts going through a value once. A policy can have one of any size, as a
    /// key too.
    #[inline]
    pub fn read(&self, value: &Value) -> bool {
        self.work(value.size() / READ)
    }

    /// Counts looking for a key among so many in order.
    #[inline]
    pub fn find(&self, key: &Value, among: usize) -> bool {
        let looks = u64::from(usize::BITS - among.leading_zeros());
        self.work(1 + key.size() / READ * looks)
    }

    /// Counts making a value anew.
    pub fn copy(&self, value: &Value) -> bool {
        self.work(1 + value.size() / COPIED)
    }

    /// Counts a type of so many places.
    pub fn make(&self, places: usize, depth: u16) {
        self.work((places as u64 + 1).saturating_mul(PLACE));
        if depth > DEPTH {
            self.left.set(0);
        }
    }

    pub fn is_spent(&self) -> bool {
        self.left.get() == 0
    }

    /// How many steps are left.
    pub fn left(&self) -> u64 {
        self.left.get()
    }
}
