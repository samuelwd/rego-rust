//! Finds the members of a value that pass an iteration's equalities, without
//! going through all of them: `some b in data.bindings; b.user == input.user`.
//!
//! A lookup is a table over one array, object or set, kept in that value
//! itself. So whatever replaces the value, a `with` or other data, has no table
//! yet, and the old table goes when the old value does. A change of the value,
//! or of anything below it, drops its tables (`value::change`).
//!
//! What it gives is a superset of the members that pass, in their order, and
//! the iteration then does with each what it does in a plain loop. Nothing in
//! a loop's answers, errors or steps can differ then, as long as no member
//! that passes is left out: equal values must hash alike. They do, since
//! `Value`'s hash goes by a number's value and not its text, and by the
//! members of an array, an object or a set in their order.
//!
//! Hashing reads a value in full, and a loop only its first difference. So a
//! table is made only of members of modest size, and asked only for a value
//! small beside the list: else ten thousand uses of one long text would be
//! read ten thousand times, at the cost of a few steps.
//!
//! A table costs about as much as a few loops. So a value gets one once loops
//! have read `WORTH` times what it holds: the data of many decisions soon, an
//! input only when the policy goes through it again and again.

use crate::plan::Expr;
use crate::stop::Stop;
use crate::value::{Repr, Source, Value};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Fewer members than this are gone through sooner than looked up.
pub const FEW: usize = 32;
/// How often a value's members are read before a table is made of them.
const WORTH: u64 = 8;
/// How many tables one value may have. The policy chooses what is looked up
/// by, never the input, but many policies may share one value.
const MOST: usize = 8;
/// How many bytes a member may have, on average, for a table.
const MODEST: usize = 128;
/// No member.
const END: u32 = u32::MAX;

/// The keys that lead from a member to what is compared.
pub type Path = Vec<Value>;

/// What an iteration's members must equal to come through the steps behind it,
/// as far as that is known before it starts.
#[derive(Clone, Debug)]
pub struct Find {
    /// Which of the iteration's keys the members are of: its last one that is
    /// not known.
    pub level: usize,
    /// What the member's own key must be.
    pub key: Option<Expr>,
    /// The paths in a member, the late one last, and what must be there. The
    /// late one has its value further down.
    pub paths: Vec<Path>,
    pub values: Vec<Expr>,
    pub late: Option<Late>,
    /// How many keys every path begins with that belong to the reference
    /// itself: in the data given these find more (`Value::step`). 0 when none of
    /// them is a key that does.
    pub given: usize,
}

/// A comparison with a rule's value, which is evaluated when the first member
/// comes to it.
#[derive(Clone, Debug)]
pub struct Late {
    pub value: Expr,
    /// Whether it is on the left, and so evaluated before the member's side is
    /// known to have a value.
    pub left: bool,
}

/// The tables of one value, one for each set of paths asked for.
#[derive(Debug, Default)]
pub struct Lookups(OnceLock<Box<Kept>>);

#[derive(Debug)]
struct Kept {
    paths: Vec<Path>,
    /// How many keys of each path are steps in the data given.
    given: usize,
    /// How many members loops have read in vain for want of the table.
    read: AtomicU64,
    table: OnceLock<Table>,
    next: Lookups,
}

/// Chains of members by the hash of what is compared, each in order.
#[derive(Debug)]
pub struct Table {
    /// Of its own for each table, so that nobody can choose members that all
    /// share a chain.
    hasher: RandomState,
    first: Box<[u32]>,
    next: Box<[u32]>,
}

/// The value at a path below a member. The first `given` steps go through the
/// data given (`Value::step`).
pub fn at<'v>(value: &'v Value, path: &'v [Value], given: usize) -> Option<&'v Value> {
    path.iter().enumerate().try_fold(value, |value, (at, key)| {
        let data = at < given;
        value.step(key, if data { Source::Data } else { Source::Value })
    })
}

/// The steps to count before the value is compared with the members of `list`.
pub fn reading(wanted: &Value, list: &Value) -> u64 {
    if let Value(Repr::Set(_)) = list {
        return wanted.finding(list.count());
    }
    wanted.reading().saturating_mul(list.count() as u64)
}

/// Whether `list` has the value among its members, as `x in list` asks, and
/// the steps that the plain search counts for it (`builtins::collections`).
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
    // The one path there is: to the member itself.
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
    /// The table for these paths, if there is one.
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

    /// Notes that a loop read so many of the value's members, and makes the
    /// table when that has been worth it.
    pub fn note<'v>(
        &self,
        (paths, given): (&[Path], usize),
        read: usize,
        count: usize,
        member: impl Fn(usize) -> &'v Value,
        stop: &Stop,
    ) {
        // Too little to be worth the counting.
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
            // One thread alone passes the mark. The others go on with their
            // loops and never wait for it.
            if before < worth && before + read as u64 >= worth {
                // Nobody else sets it, nor tries again when there can be none.
                match Table::new(paths, given, count, member, stop) {
                    Some(table) => {
                        let _ = kept.table.set(table);
                    }
                    // Another evaluation makes it when it has read as much.
                    None if stop.is_due() => kept.read.store(0, Ordering::Relaxed),
                    None => {}
                }
            }
            return;
        }
    }

    /// What the tables hold beside the value itself, in bytes.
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
    /// `None` when the members are too large, or the evaluation has to stop.
    fn new<'v>(
        paths: &[Path],
        given: usize,
        count: usize,
        member: impl Fn(usize) -> &'v Value,
        stop: &Stop,
    ) -> Option<Table> {
        let hasher = RandomState::new();
        // A value this long does not fit in memory; were there one, its table
        // is empty and never asked, as `fits` says.
        let count = u32::try_from(count).unwrap_or(0);
        let mut left = MODEST * count as usize;
        let mut first = vec![END; (count as usize).next_power_of_two()].into_boxed_slice();
        let mut next = vec![END; count as usize].into_boxed_slice();
        // From the last to the first, each put before its chain: so a chain
        // has its members in order.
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
                    // A member without the path passes no comparison there.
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

    /// The members that can have these values at the paths, in order.
    pub fn members<'v>(&self, values: impl Iterator<Item = &'v Value>) -> Members<'_> {
        let mut state = self.hasher.build_hasher();
        values.for_each(|value| value.hash(&mut state));
        Members {
            next: &self.next,
            at: self.first[chain_of(state.finish(), self.next.len())],
        }
    }
}

/// Whether what is looked for is small, by itself and beside a list of so many
/// members. To compare it with a member then counts no step of its own.
pub fn is_small<'v>(mut wanted: impl Iterator<Item = &'v Value>, count: usize) -> bool {
    let mut left = count.saturating_mul(4);
    wanted.all(|value| value.reading() == 0 && small(value, &mut left))
}

/// Takes about the bytes of a value from what is left, and stops when there is
/// no more.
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

/// Whether a value with so many members may have a table.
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
        // Past the end for `END`.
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
        // Whoever knew the hash could choose members that share one chain.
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
        // To read them all would take many times that.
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
