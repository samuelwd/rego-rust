//! Finds the members of a value that meet an iteration's equality tests without reading
//! all members. An example is `some b in data.bindings; b.user == input.user`.
//!
//! A lookup uses a hash table over one array, object, or set. The table is stored in that
//! value itself. If a `with` or other data replaces the value, the new value has no table
//! yet, and the old table is freed with the old value. A change to the value, or to
//! anything in it, drops its tables (`value::change`).
//!
//! A lookup returns a superset of the members that pass the tests, in their order. The
//! iteration then treats each of them as a plain loop would. The results and errors are
//! therefore the same as in a loop, provided that no passing member is left out. The steps
//! are the same too, with one exception that `lower/guards.rs` describes. To leave out no
//! passing member, equal values must have equal hashes. They do: `Value`'s hash uses a
//! number's value and not its text, and the members of an array, object, or set in their
//! order.
//!
//! Hashing reads a whole value, and a comparison in a loop only reads up to the first
//! difference. A table is therefore made only if the members have a modest size, and used
//! only if the wanted value is small compared to the list. Otherwise, one long text that
//! occurs ten thousand times would be read ten thousand times for the cost of a few steps.
//!
//! Making a table costs about as much as a few loops. A value gets a table once loops
//! have read `WORTH` times its number of members. Data that many evaluations use reaches
//! that soon, and an input only if the policy loops over it repeatedly.

use crate::plan::Expr;
use crate::stop::Stop;
use crate::value::{Repr, Source, Value};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// The minimum number of members for a lookup. A loop over fewer members is faster.
pub const FEW: usize = 32;
/// A table is made of a value's members once loops have read `WORTH` times as many members
/// as the value has. Only loops that read at least [`FEW`] members count.
const WORTH: u64 = 8;
/// The maximum number of tables for one value. The paths to look up by come from the
/// policy and never from the input, but many policies can share one value.
const MOST: usize = 8;
/// The maximum average size, in bytes, of what is hashed for each member of a table.
const MODEST: usize = 128;
/// Marks the end of a chain in a [`Table`].
const END: u32 = u32::MAX;

/// The keys that lead from a member to the value that is compared.
pub type Path = Vec<Value>;

/// The equality tests that an iteration's members must pass, in the iteration itself or
/// in the steps after it. It has only tests whose other side can be evaluated before the
/// iteration, or, for `late`, at its first member.
#[derive(Clone, Debug)]
pub struct Find {
    /// The position in the iteration's path of the key whose members are looked up: the
    /// last key that isn't known.
    pub level: usize,
    /// The value that the member's own key must be equal to.
    pub key: Option<Expr>,
    /// The paths in a member to the compared values. If `late` is set, its path is the
    /// last.
    pub paths: Vec<Path>,
    /// What the value at each path must be equal to. The value for the path of `late` is
    /// in `late`.
    pub values: Vec<Expr>,
    pub late: Option<Late>,
    /// How many keys at the start of every path belong to the reference itself. In the
    /// data given to the evaluation, such a key can match in more ways than in other
    /// values (`Value::step`). 0 if that makes no difference for these keys.
    pub given: usize,
}

/// A comparison with the value of a rule. The rule is evaluated when the first member
/// reaches the comparison.
#[derive(Clone, Debug)]
pub struct Late {
    pub value: Expr,
    /// Whether the rule is on the left side. It is then evaluated even if the member's
    /// side turns out to be undefined.
    pub left: bool,
}

/// The tables of one value, as a linked list with one entry for each combination of paths
/// and `given`.
#[derive(Debug, Default)]
pub struct Lookups(OnceLock<Box<Kept>>);

#[derive(Debug)]
struct Kept {
    paths: Vec<Path>,
    /// How many keys at the start of each path are steps in the data given to the
    /// evaluation. See [`Find::given`].
    given: usize,
    /// How many members loops have read that would have used a table with these paths.
    /// This decides when the table is made.
    read: AtomicU64,
    table: OnceLock<Table>,
    next: Lookups,
}

/// A hash table of members, keyed by the hash of the compared values. Members with the
/// same bucket form a chain, in ascending order.
#[derive(Debug)]
pub struct Table {
    /// Seeded randomly for each table, so that nobody can choose members that all have
    /// the same chain.
    hasher: RandomState,
    /// The first member of each bucket's chain, or `END`.
    first: Box<[u32]>,
    /// For each member, the next member of its chain, or `END`.
    next: Box<[u32]>,
}

/// Returns the value at a path in a member. The first `given` keys follow the rules for
/// the data given to the evaluation (`Value::step`).
pub fn at<'v>(value: &'v Value, path: &'v [Value], given: usize) -> Option<&'v Value> {
    path.iter().enumerate().try_fold(value, |value, (at, key)| {
        let data = at < given;
        value.step(key, if data { Source::Data } else { Source::Value })
    })
}

/// Returns the steps to count before the value is compared with the members of `list`.
pub fn reading(wanted: &Value, list: &Value) -> u64 {
    if let Value(Repr::Set(_)) = list {
        return wanted.finding(list.count());
    }
    wanted.reading().saturating_mul(list.count() as u64)
}

/// Returns whether the value is a member of `list`, as in `x in list`, and the number of
/// steps that the plain search counts for the test (`builtins::collections`).
pub fn member(wanted: &Value, list: &Value, stop: &Stop) -> (bool, u64) {
    if let Value(Repr::Set(_)) = list {
        return (list.get(wanted).is_some(), 0);
    }
    if let (Value(Repr::Array(_)), Some(items)) = (list, list.items()) {
        return (
            among(wanted, list, items.len(), |at| &items[at], stop),
            items.len() as u64,
        );
    }
    match list.pairs() {
        Some(entries) => {
            let found = among(wanted, list, entries.len(), |at| &entries[at].1, stop);
            (found, entries.len() as u64)
        }
        None => (false, 0),
    }
}

fn among<'v>(
    wanted: &Value,
    list: &'v Value,
    count: usize,
    member: impl Fn(usize) -> &'v Value,
    stop: &Stop,
) -> bool {
    // The only path is the empty one, which leads to the member itself.
    const ITSELF: &[Path] = &[Path::new()];
    let lookups = list.lookups().filter(|_| fits(count));
    if let Some(table) = lookups.and_then(|l| l.find(ITSELF, 0))
        && is_small(std::iter::once(wanted), count)
    {
        let mut members = table.members(std::iter::once(wanted));
        return members.any(|at| member(at) == wanted);
    }
    let place = if matches!(wanted, Value(Repr::String(..))) {
        (0..count).position(|at| member(at).same_text(wanted))
    } else {
        (0..count).position(|at| member(at) == wanted)
    };
    if let Some(lookups) = lookups {
        let read = place.map_or(count, |at| at + 1);
        lookups.note((ITSELF, 0), read, count, member, stop);
    }
    place.is_some()
}

impl Lookups {
    /// Returns the table for these paths, if it exists.
    pub fn find(&self, paths: &[Path], given: usize) -> Option<&Table> {
        let mut kept = self.0.get();
        while let Some(one) = kept {
            if one.paths == paths && one.given == given {
                return one.table.get();
            }
            kept = one.next.0.get();
        }
        None
    }

    /// Records that a loop read `read` of the value's `count` members, and makes the table
    /// once loops have read enough members.
    pub fn note<'v>(
        &self,
        (paths, given): (&[Path], usize),
        read: usize,
        count: usize,
        member: impl Fn(usize) -> &'v Value,
        stop: &Stop,
    ) {
        // So few members aren't worth counting.
        if read < FEW {
            return;
        }
        let mut slot = &self.0;
        for _ in 0..MOST {
            let kept = slot.get_or_init(|| {
                Box::new(Kept {
                    paths: paths.to_vec(),
                    given,
                    read: AtomicU64::new(0),
                    table: OnceLock::new(),
                    next: Lookups::default(),
                })
            });
            if kept.paths != paths || kept.given != given {
                slot = &kept.next.0;
                continue;
            }
            let worth = count as u64 * WORTH;
            let before = kept.read.fetch_add(read as u64, Ordering::Relaxed);
            // Only one thread crosses the threshold and makes the table. The others
            // continue with their loops and never wait.
            if before < worth && before + read as u64 >= worth {
                // No other thread sets the table. If the members are too large for a
                // table, `read` stays above the threshold, so nobody tries again.
                match Table::new(paths, given, count, member, stop) {
                    Some(table) => {
                        let _ = kept.table.set(table);
                    }
                    // This evaluation has to stop. A later one makes the table after as
                    // much reading.
                    None if stop.is_due() => kept.read.store(0, Ordering::Relaxed),
                    None => {}
                }
            }
            return;
        }
    }

    /// Counts the bytes in the `Kept` records and their bucket and link arrays.
    /// Excludes the value itself and the heap allocations for the paths.
    #[cfg(any(test, feature = "unstable"))]
    pub fn bytes(&self) -> usize {
        self.0.get().map_or(0, |kept| {
            let table = kept.table.get().map_or(0, |table| {
                (table.first.len() + table.next.len()) * size_of::<u32>()
            });
            size_of::<Kept>() + table + kept.next.bytes()
        })
    }
}

impl Table {
    /// Makes a table of the members. Returns `None` if the members are too large, or if
    /// the evaluation has to stop.
    fn new<'v>(
        paths: &[Path],
        given: usize,
        count: usize,
        member: impl Fn(usize) -> &'v Value,
        stop: &Stop,
    ) -> Option<Table> {
        let hasher = RandomState::new();
        // A value with more than `u32::MAX` members would get an empty table, which is
        // never used, because `fits` is false for such a value.
        let count = u32::try_from(count).unwrap_or(0);
        let mut left = MODEST * count as usize;
        let mut first = vec![END; (count as usize).next_power_of_two()].into_boxed_slice();
        let mut next = vec![END; count as usize].into_boxed_slice();
        // Goes from the last member to the first and puts each at the start of its chain,
        // so each chain is in ascending order.
        for place in (0..count).rev() {
            if place % (1 << 14) == 0 && stop.is_due() {
                return None;
            }
            let member = member(place as usize);
            let mut state = hasher.build_hasher();
            let mut whole = true;
            for path in paths {
                match at(member, path, given) {
                    Some(value) if small(value, &mut left) => value.hash(&mut state),
                    Some(_) => return None,
                    // A member that doesn't have the path can't pass the comparison, so
                    // the table leaves it out.
                    None => whole = false,
                }
            }
            if whole {
                let chain = &mut first[chain_of(state.finish(), count as usize)];
                next[place as usize] = *chain;
                *chain = place;
            }
        }
        Some(Table {
            hasher,
            first,
            next,
        })
    }

    /// Returns the positions of the members that can have these values at the paths, in
    /// order. A returned member can have other values, because hashes can collide.
    pub fn members<'v>(&self, values: impl Iterator<Item = &'v Value>) -> Members<'_> {
        let mut state = self.hasher.build_hasher();
        values.for_each(|value| value.hash(&mut state));
        Members {
            next: &self.next,
            at: self.first[chain_of(state.finish(), self.next.len())],
        }
    }
}

/// Returns whether the wanted values are small, both in absolute terms and compared to
/// the number of members. Comparing such a value with a member doesn't count any steps.
pub fn is_small<'v>(mut wanted: impl Iterator<Item = &'v Value>, count: usize) -> bool {
    let mut left = count.saturating_mul(4);
    wanted.all(|value| value.reading() == 0 && small(value, &mut left))
}

/// Subtracts the approximate size of a value, in bytes, from `left`. Returns `false` if
/// the value is larger than `left`.
fn small(value: &Value, left: &mut usize) -> bool {
    let own = match value {
        Value(Repr::Null) | Value(Repr::Bool(_)) => 1,
        Value(Repr::Number(number)) => 8 + number.weight(),
        Value(Repr::String(text, _)) => text.len(),
        Value(Repr::Bytes(bytes)) => bytes.len(),
        Value(Repr::Array(_)) | Value(Repr::Set(_)) | Value(Repr::Object(_)) => 8,
    };
    let Some(rest) = left.checked_sub(own) else {
        return false;
    };
    *left = rest;
    let mut items = value.items().unwrap_or_default().iter();
    let mut entries = value.pairs().unwrap_or_default().iter();
    items.all(|item| small(item, left))
        && entries.all(|(key, item)| small(key, left) && small(item, left))
}

#[allow(clippy::cast_possible_truncation)]
fn chain_of(hash: u64, count: usize) -> usize {
    hash as usize & (count.next_power_of_two() - 1)
}

/// Returns whether a value with this many members can have a table.
pub fn fits(count: usize) -> bool {
    count >= FEW && u32::try_from(count).is_ok_and(|count| count < END)
}

pub struct Members<'t> {
    next: &'t [u32],
    at: u32,
}

impl Iterator for Members<'_> {
    type Item = usize;
    #[inline]
    fn next(&mut self) -> Option<usize> {
        let at = self.at as usize;
        // `END` is past the end of `next`, so `get` returns `None`.
        self.at = *self.next.get(at)?;
        Some(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(count: i64) -> Vec<Value> {
        (0..count).map(|n| Value::int(n % 100)).collect()
    }

    #[test]
    fn members_come_in_order_and_none_is_missing() {
        let list = numbers(5000);
        let table = Table::new(
            &[Path::new()],
            0,
            list.len(),
            |at| &list[at],
            &Stop::default(),
        )
        .expect("a table");
        let wanted = Value::int(7);
        let found: Vec<usize> = table
            .members(std::iter::once(&wanted))
            .filter(|at| list[*at] == wanted)
            .collect();
        let want: Vec<usize> = (0..list.len()).filter(|at| at % 100 == 7).collect();
        assert_eq!(found, want);
    }

    #[test]
    fn each_table_hashes_in_its_own_way() {
        // With a predictable hash, an attacker could choose members that all have the
        // same chain.
        let list = numbers(100);
        let table = || {
            Table::new(
                &[Path::new()],
                0,
                list.len(),
                |at| &list[at],
                &Stop::default(),
            )
        };
        assert_ne!(table().map(|t| t.first), table().map(|t| t.first));
    }

    #[test]
    fn long_texts_are_not_read_for_a_table() {
        let long = Value::from("x".repeat(1_000_000));
        let list = vec![long.clone(); 30_000];
        let start = std::time::Instant::now();
        assert!(
            Table::new(
                &[Path::new()],
                0,
                list.len(),
                |at| &list[at],
                &Stop::default()
            )
            .is_none()
        );
        // Reading all the texts would take many times longer.
        assert!(start.elapsed().as_secs() < 5);
        assert!(!is_small(std::iter::once(&long), 1000));
        assert!(is_small(
            std::iter::once(&Value::from("a user's name")),
            FEW
        ));
    }

    #[test]
    fn a_table_comes_after_enough_reading_and_there_are_not_many() {
        let list = Value::array(numbers(100));
        let items = list.items().unwrap_or_default();
        let lookups = list.lookups().expect("an array has lookups");
        let paths = |n: i64| [vec![Value::int(n)]];
        for _ in 0..WORTH - 1 {
            lookups.note((&paths(0), 0), 100, 100, |at| &items[at], &Stop::default());
        }
        assert!(lookups.find(&paths(0), 0).is_none());
        lookups.note((&paths(0), 0), 100, 100, |at| &items[at], &Stop::default());
        assert!(lookups.find(&paths(0), 0).is_some());
        for n in 0..100 {
            lookups.note((&paths(n), 0), 1000, 100, |at| &items[at], &Stop::default());
        }
        let made = (0..100).filter(|n| lookups.find(&paths(*n), 0).is_some());
        assert_eq!(made.count(), MOST);
        assert!(lookups.bytes() < MOST * (100 * 12 + size_of::<Kept>()));
    }
}
