//! Rego's values. Strings and containers are shared behind an `Arc`, so a clone
//! is cheap and a value can cross threads. An evaluation never changes a value.
//! A host can change a part of one at a path (`change`), which doesn't affect
//! the clones of the value.
//!
//! The members of a container are in a list. Objects and sets are sorted, so
//! that iteration has OPA's order and a lookup can be a binary search. In a
//! small object, a string key is compared with one entry at a time instead.

use crate::buffer::Buffer;
use crate::builtins::regexes::printable;
use crate::error::Fault;
use crate::lookup::Lookups;
use crate::number::{Digits, Number};
use crate::stack::with_room;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

mod change;

/// A Rego value: `null`, a boolean, a number, a string, an array, an object, or a
/// set.
///
/// Cloning is cheap, because clones share strings and containers. To change a part
/// of a value, use [`Value::set_path`], [`Value::remove_path`], or
/// [`Value::apply_patch`]. Its clones don't change.
///
/// Create one with `From`, [`Value::array`], [`Value::set`], or
/// [`Value::object`], or parse one with [`json::parse`](crate::json::parse). Read
/// it with [`Value::view`] or a method such as [`Value::as_str`]. `Display` and
/// `Debug` write Rego syntax.
///
/// Values compare as in OPA: `1` and `1.0` are equal, but each keeps its own
/// text.
///
/// Don't nest a value deeper than 1,000 levels. [`Engine::eval`] rejects it, and
/// comparing, serializing, or dropping a value with many thousands of levels can
/// overflow the stack.
///
/// [`Engine::eval`]: crate::Engine::eval
///
/// # Examples
///
/// ```
/// use rego_rust::{Value, ValueRef};
///
/// let roles = Value::set(vec!["dev".into(), "admin".into(), "dev".into()]);
/// let user = Value::object(vec![("id".into(), 7.into()), ("roles".into(), roles)]);
/// assert_eq!(user.to_string(), r#"{"id": 7, "roles": {"admin", "dev"}}"#);
/// match user.get_str("roles").map(Value::view) {
///     Some(ValueRef::Set(roles)) => assert_eq!(roles[0].as_str(), Some("admin")),
///     _ => unreachable!(),
/// }
/// ```
pub struct Value(pub(crate) Repr);

// Written by hand, because a derived `Clone` would call the one of `Repr`, and
// the compiler's code for each clone would then be slower.
impl Clone for Value {
    #[inline]
    fn clone(&self) -> Value {
        match &self.0 {
            Repr::Null => Value(Repr::Null),
            Repr::Bool(b) => Value(Repr::Bool(*b)),
            Repr::Number(n) => Value(Repr::Number(n.clone())),
            Repr::String(text, print) => Value(Repr::String(Arc::clone(text), *print)),
            Repr::Bytes(bytes) => Value(Repr::Bytes(Arc::clone(bytes))),
            Repr::Array(items) => Value(Repr::Array(Arc::clone(items))),
            Repr::Object(members) => Value(Repr::Object(Arc::clone(members))),
            Repr::Set(items) => Value(Repr::Set(Arc::clone(items))),
        }
    }
}

/// A borrowed view of a [`Value`], for matching on its type.
///
/// New variants can be added. If you use the value to decide access, deny in the
/// `_` arm.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ValueRef<'v> {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(&'v Number),
    /// A string that is valid UTF-8.
    String(&'v str),
    /// The bytes of a string that isn't valid UTF-8. See [`Value::from_bytes`].
    Bytes(&'v [u8]),
    /// The items of an array.
    Array(&'v [Value]),
    /// The entries of an object.
    Object(Entries<'v>),
    /// The members of a set, sorted and without duplicates.
    Set(&'v [Value]),
}

/// An iterator over the entries of an object, sorted by key.
#[derive(Clone, Debug)]
pub struct Entries<'v>(std::slice::Iter<'v, (Value, Value)>);

impl<'v> Iterator for Entries<'v> {
    type Item = (&'v Value, &'v Value);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(key, value)| (key, value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl DoubleEndedIterator for Entries<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back().map(|(key, value)| (key, value))
    }
}

impl ExactSizeIterator for Entries<'_> {}

/// The representation of a value. It isn't public, because it has invariants:
/// the `Print` belongs to the string, and the members of a set are sorted.
#[derive(Debug)]
pub(crate) enum Repr {
    Null,
    Bool(bool),
    Number(Number),
    /// A string and its `Print`, which makes most comparisons of unequal
    /// strings quick.
    String(Arc<str>, Print),
    Array(Arc<Items>),
    Object(Arc<Members>),
    Set(Arc<Items>),
    /// A string that isn't valid UTF-8. A valid one is always a `String`, so
    /// equal strings always have the same variant. This variant is the last
    /// one, because operations on the others are slower otherwise.
    Bytes(Arc<[u8]>),
}

/// The members of an array, an object, or a set, and facts about all of them.
#[derive(Debug)]
pub(crate) struct Container<M> {
    depth: u16,
    size: u64,
    /// Whether the container holds, at any depth, a string that isn't valid
    /// UTF-8.
    raw: bool,
    list: Vec<M>,
    lookups: Lookups,
}

/// The items of an array, or the members of a set (sorted, without duplicates).
pub(crate) type Items = Container<Value>;

/// The entries of an object, sorted by key, without duplicate keys.
pub(crate) type Members = Container<(Value, Value)>;

/// A 32-bit fingerprint of a string, made from its length, its first bytes, and
/// its last bytes. Equal strings have equal prints, so different prints show
/// that two strings differ without reading either. Equal prints show nothing,
/// and the strings are compared. Input that is chosen to make prints collide
/// only causes these ordinary comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Print(u32);

impl Print {
    #[inline]
    fn of(text: &str) -> Print {
        let bytes = text.as_bytes();
        let (head, tail) =
            if let (Some(head), Some(tail)) = (bytes.first_chunk(), bytes.last_chunk()) {
                (u64::from_le_bytes(*head), u64::from_le_bytes(*tail))
            } else if let (Some(head), Some(tail)) = (bytes.first_chunk(), bytes.last_chunk()) {
                (
                    u64::from(u32::from_le_bytes(*head)),
                    u64::from(u32::from_le_bytes(*tail)),
                )
            } else {
                let all = bytes
                    .iter()
                    .fold(0, |all, byte| all << 8 | u64::from(*byte));
                (all, 0)
            };
        let mixed = (head ^ bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mixed = (mixed ^ mixed >> 32 ^ tail).wrapping_mul(0xff51_afd7_ed55_8ccd);
        #[allow(clippy::cast_possible_truncation)]
        Print((mixed >> 32) as u32)
    }
}

/// The bytes that the size of an array or a set counts for each member, in
/// addition to the member's own size. `ENTRY` is the same for each entry of an
/// object.
const MEMBER: u64 = 24;
const ENTRY: u64 = 2 * MEMBER;

/// The facts that a container stores about itself: its depth, its size, and
/// whether it holds a string that isn't valid UTF-8. The constructors in this
/// module compute them, and `change` updates them after an edit.
pub(crate) struct Above {
    depth: u16,
    size: u64,
    raw: bool,
}

/// Computes the facts about a container from its children. The size doesn't
/// include the bytes counted for each place in the container.
fn above<'a>(children: impl Iterator<Item = &'a Value>) -> Above {
    let mut all = Above {
        depth: 0,
        size: 0,
        raw: false,
    };
    for child in children {
        let (depth, size, raw) = child.noted();
        all.depth = all.depth.max(depth);
        all.size = all.size.saturating_add(size);
        all.raw |= raw;
    }
    all.depth = all.depth.saturating_add(1);
    all
}

/// Sorts up to eight entries by key, which covers most objects, without
/// comparing two keys twice. Returns `false` if two keys are equal, or if there
/// are more entries and they aren't already sorted without duplicates.
fn sorted(list: &mut [(Value, Value)]) -> bool {
    if list.len() > 8 {
        return list.is_sorted_by(|a, b| a.0 < b.0);
    }
    for next in 1..list.len() {
        let mut at = next;
        while at > 0 {
            match list[at - 1].0.cmp(&list[at].0) {
                Ordering::Less => break,
                Ordering::Equal => return false,
                Ordering::Greater => list.swap(at - 1, at),
            }
            at -= 1;
        }
    }
    true
}

/// Returns the size of a container: the size of its members, plus `each` bytes
/// for every place.
fn sized(members: u64, places: usize, each: u64) -> u64 {
    members.saturating_add((places as u64).saturating_mul(each))
}

/// Returns the most comparisons that a binary search among `count` members
/// needs, or 1 if there are no members.
fn halves(count: usize) -> u64 {
    u64::from(count.checked_ilog2().unwrap_or(0)) + 1
}

impl Value {
    /// Returns `null`.
    pub fn null() -> Value {
        Value(Repr::Null)
    }

    pub(crate) fn string(text: impl Into<Arc<str>>) -> Value {
        let text = text.into();
        let print = Print::of(&text);
        Value(Repr::String(text, print))
    }

    /// Creates a string from bytes, which don't have to be valid UTF-8.
    ///
    /// `base64.decode` can return such a string. Bytes that are valid UTF-8 create
    /// the same value as the equivalent `&str`.
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::Value;
    ///
    /// assert_eq!(Value::from_bytes(b"text".to_vec()), Value::from("text"));
    /// let raw = Value::from_bytes(vec![b'a', 0xff]);
    /// assert_eq!(raw.type_name(), "string");
    /// assert_eq!((raw.as_str(), raw.as_bytes()), (None, Some(&b"a\xff"[..])));
    /// ```
    pub fn from_bytes(bytes: Vec<u8>) -> Value {
        match String::from_utf8(bytes) {
            Ok(text) => Value::string(text),
            Err(error) => Value(Repr::Bytes(error.into_bytes().into())),
        }
    }

    /// Returns the depth, the size, and whether the value holds a string that
    /// isn't valid UTF-8.
    #[inline(always)]
    fn noted(&self) -> (u16, u64, bool) {
        match &self.0 {
            Repr::Null | Repr::Bool(_) => (0, 0, false),
            Repr::Number(n) => (0, n.weight() as u64, false),
            Repr::String(text, _) => (0, text.len() as u64, false),
            Repr::Bytes(bytes) => (0, bytes.len() as u64, true),
            Repr::Array(items) | Repr::Set(items) => (items.depth, items.size, items.raw),
            Repr::Object(entries) => (entries.depth, entries.size, entries.raw),
        }
    }

    /// Computes `holds_raw` by looking at every value below, to check the
    /// stored fact.
    #[cfg(any(test, debug_assertions))]
    pub(crate) fn finds_raw(&self) -> bool {
        match &self.0 {
            Repr::Null | Repr::Bool(_) | Repr::Number(_) | Repr::String(..) => false,
            Repr::Bytes(_) => true,
            Repr::Array(items) | Repr::Set(items) => items.list.iter().any(Value::finds_raw),
            Repr::Object(entries) => {
                (entries.list.iter()).any(|(key, value)| key.finds_raw() || value.finds_raw())
            }
        }
    }

    /// Whether the value is, or holds at any depth, a string that isn't valid
    /// UTF-8. Reads a stored fact, and doesn't look at the members.
    #[inline]
    pub(crate) fn holds_raw(&self) -> bool {
        match &self.0 {
            Repr::Null | Repr::Bool(_) | Repr::Number(_) | Repr::String(..) => false,
            Repr::Bytes(_) => true,
            Repr::Array(items) | Repr::Set(items) => items.raw,
            Repr::Object(entries) => entries.raw,
        }
    }

    pub(crate) fn int(value: i64) -> Value {
        Value(Repr::Number(Number(Digits::Int(value))))
    }

    /// Creates an array.
    pub fn array(list: Vec<Value>) -> Value {
        let Above { depth, size, raw } = above(list.iter());
        Value(Repr::Array(Arc::new(Items {
            depth,
            size: sized(size, list.len(), MEMBER),
            raw,
            list,
            lookups: Lookups::default(),
        })))
    }

    /// Creates a set. The members can be in any order and have duplicates.
    pub fn set(mut list: Vec<Value>) -> Value {
        if !list.is_sorted_by(|a, b| a < b) {
            // The sort is stable, so of two equal numbers the first one keeps
            // its text.
            list.sort();
            list.dedup();
        }
        Value::set_in_order(list)
    }

    /// Creates a set from members that are already sorted and without
    /// duplicates.
    pub(crate) fn set_in_order(list: Vec<Value>) -> Value {
        let Above { depth, size, raw } = above(list.iter());
        Value(Repr::Set(Arc::new(Items {
            depth,
            size: sized(size, list.len(), MEMBER),
            raw,
            list,
            lookups: Lookups::default(),
        })))
    }

    /// Creates an object. If a key occurs more than once, the last value is kept.
    pub fn object(mut list: Vec<(Value, Value)>) -> Value {
        if !sorted(&mut list) {
            list.sort_by(|a, b| a.0.cmp(&b.0));
            list.dedup_by(|later, kept| {
                let same = later.0 == kept.0;
                if same {
                    std::mem::swap(&mut kept.1, &mut later.1);
                }
                same
            });
        }
        Value::object_in_order(list)
    }

    /// Creates an object from entries that are already sorted by key and
    /// without duplicate keys.
    pub(crate) fn object_in_order(list: Vec<(Value, Value)>) -> Value {
        let Above { depth, size, raw } = above(list.iter().flat_map(|(k, v)| [k, v]));
        Value(Repr::Object(Arc::new(Members {
            depth,
            size: sized(size, list.len(), ENTRY),
            raw,
            list,
            lookups: Lookups::default(),
        })))
    }

    /// How many levels of containers the value has. The evaluator limits it,
    /// because comparing, printing, and dropping a value are recursive.
    pub(crate) fn depth(&self) -> u16 {
        self.noted().0
    }

    /// The approximate number of bytes that the value and everything in it
    /// hold. A shared part counts every time it occurs, because writing,
    /// comparing, or hashing the value reads it every time. The size can
    /// therefore be much larger than the memory in use. It never exceeds
    /// `u64::MAX`.
    pub(crate) fn size(&self) -> u64 {
        self.noted().1
    }

    /// The steps to count before the whole value is read: one for every 256
    /// bytes of its `size`, so none for most values.
    pub(crate) fn reading(&self) -> u64 {
        self.size() / STEP
    }

    /// The steps to count before two values are compared: those of reading the
    /// smaller one. None if the types alone decide, or if both are strings or
    /// containers that share one allocation.
    #[inline]
    pub(crate) fn comparing(&self, other: &Value) -> u64 {
        match (self, other) {
            (Value(Repr::String(a, _)), Value(Repr::String(b, _))) if !Arc::ptr_eq(a, b) => {
                a.len().min(b.len()) as u64 / STEP
            }
            (Value(Repr::Array(a)), Value(Repr::Array(b)))
            | (Value(Repr::Set(a)), Value(Repr::Set(b)))
                if !Arc::ptr_eq(a, b) =>
            {
                a.size.min(b.size) / STEP
            }
            (Value(Repr::Object(a)), Value(Repr::Object(b))) if !Arc::ptr_eq(a, b) => {
                a.size.min(b.size) / STEP
            }
            (Value(Repr::Number(a)), Value(Repr::Number(b))) => {
                a.weight().min(b.weight()) as u64 / STEP
            }
            (Value(Repr::Bytes(a)), Value(Repr::Bytes(b))) if Arc::ptr_eq(a, b) => 0,
            (Value(Repr::Bytes(raw)), other) | (other, Value(Repr::Bytes(raw))) => {
                let other = other.as_bytes().map_or(0, <[u8]>::len);
                raw.len().min(other) as u64 / STEP
            }
            _ => 0,
        }
    }

    /// The steps to count before `==` or `!=`. None if the lengths of two
    /// containers differ, or the lengths or prints of two UTF-8 strings.
    /// Otherwise the same as for `comparing`.
    #[inline]
    pub(crate) fn equating(&self, other: &Value) -> u64 {
        match (self, other) {
            (Value(Repr::String(a, x)), Value(Repr::String(b, y)))
                if x != y || a.len() != b.len() =>
            {
                0
            }
            (Value(Repr::Array(a)), Value(Repr::Array(b)))
            | (Value(Repr::Set(a)), Value(Repr::Set(b)))
                if a.list.len() != b.list.len() =>
            {
                0
            }
            (Value(Repr::Object(a)), Value(Repr::Object(b))) if a.list.len() != b.list.len() => 0,
            _ => self.comparing(other),
        }
    }

    /// The steps to count before a key is searched for among `among` members.
    pub(crate) fn finding(&self, among: usize) -> u64 {
        self.reading().saturating_mul(halves(among))
    }

    /// The steps to count before these values are sorted, or become the members
    /// of a set or the keys of an object. Each value counts once for every time
    /// that the list can be halved.
    pub(crate) fn sorting<'v>(list: impl ExactSizeIterator<Item = &'v Value>) -> u64 {
        let halves = halves(list.len());
        let all = list.fold(0_u64, |all, one| all.saturating_add(one.reading()));
        all.saturating_mul(halves)
    }

    /// Returns a [`ValueRef`] to match on.
    pub fn view(&self) -> ValueRef<'_> {
        match &self.0 {
            Repr::Null => ValueRef::Null,
            Repr::Bool(b) => ValueRef::Bool(*b),
            Repr::Number(n) => ValueRef::Number(n),
            Repr::String(text, _) => ValueRef::String(text),
            Repr::Bytes(bytes) => ValueRef::Bytes(bytes),
            Repr::Array(items) => ValueRef::Array(&items.list),
            Repr::Object(entries) => ValueRef::Object(Entries(entries.list.iter())),
            Repr::Set(items) => ValueRef::Set(&items.list),
        }
    }

    /// Returns the name of the type, as Rego's `type_name` does.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value(Repr::Null) => "null",
            Value(Repr::Bool(_)) => "boolean",
            Value(Repr::Number(_)) => "number",
            Value(Repr::String(..)) | Value(Repr::Bytes(_)) => "string",
            Value(Repr::Array(_)) => "array",
            Value(Repr::Object(_)) => "object",
            Value(Repr::Set(_)) => "set",
        }
    }

    /// Returns the members of an array or set, or `None` for any other type.
    pub fn items(&self) -> Option<&[Value]> {
        match self {
            Value(Repr::Array(items)) | Value(Repr::Set(items)) => Some(&items.list),
            _ => None,
        }
    }

    /// How many members or entries the value has.
    pub(crate) fn count(&self) -> usize {
        match self {
            Value(Repr::Array(items)) | Value(Repr::Set(items)) => items.list.len(),
            Value(Repr::Object(entries)) => entries.list.len(),
            _ => 0,
        }
    }

    /// Returns the lookup tables that were built for the value's members so
    /// far.
    pub(crate) fn lookups(&self) -> Option<&Lookups> {
        match self {
            Value(Repr::Array(items)) | Value(Repr::Set(items)) => Some(&items.lookups),
            Value(Repr::Object(entries)) => Some(&entries.lookups),
            _ => None,
        }
    }

    /// Returns the size in bytes of the lookup tables of this value and the
    /// values in it, for tests and benchmarks.
    #[cfg(feature = "unstable")]
    pub fn lookup_bytes(&self) -> usize {
        let items = self.items().unwrap_or_default().iter();
        let entries = self.pairs().unwrap_or_default().iter();
        let below: usize = items
            .chain(entries.map(|(_, value)| value))
            .map(Value::lookup_bytes)
            .sum();
        below + self.lookups().map_or(0, Lookups::bytes)
    }

    /// Returns the entries of an object, sorted by key, or `None` for any other
    /// type.
    pub fn entries(&self) -> Option<Entries<'_>> {
        self.pairs().map(|pairs| Entries(pairs.iter()))
    }

    /// Returns the entries of an object as a slice.
    pub(crate) fn pairs(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value(Repr::Object(entries)) => Some(&entries.list),
            _ => None,
        }
    }

    /// Returns `true` if the value is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self.0, Repr::Null)
    }

    /// Returns the boolean, or `None` for any other type.
    pub fn as_bool(&self) -> Option<bool> {
        match self.0 {
            Repr::Bool(b) => Some(b),
            _ => None,
        }
    }

    /// Returns the number, or `None` for any other type.
    pub fn as_number(&self) -> Option<&Number> {
        match &self.0 {
            Repr::Number(n) => Some(n),
            _ => None,
        }
    }

    /// Returns the string, or `None` for any other type.
    ///
    /// Also returns `None` for a string that isn't valid UTF-8. Use
    /// [`Value::as_bytes`] for those.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value(Repr::String(s, _)) => Some(s),
            _ => None,
        }
    }

    /// Returns the bytes of a string, or `None` for any other type.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value(Repr::String(text, _)) => Some(text.as_bytes()),
            Value(Repr::Bytes(bytes)) => Some(bytes),
            _ => None,
        }
    }

    /// Returns `value[key]`: the item of an array, the value of an object key, or
    /// the member of a set. Returns `None` if there isn't one.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value(Repr::Object(entries)) => entries.get(key),
            Value(Repr::Array(items)) => match key {
                Value(Repr::Number(at)) => items.list.get(place(at)?),
                _ => None,
            },
            Value(Repr::Set(items)) => {
                let at = items.list.binary_search(key).ok()?;
                items.list.get(at)
            }
            _ => None,
        }
    }

    /// Follows one step of a reference, `value[key]`. Every reference uses this
    /// function.
    ///
    /// A step into a set returns the key as the reference writes it: `{1,
    /// 2}[1.0]` is `1.0` (`evalTerm.get` in OPA's `v1/topdown/eval.go`).
    ///
    /// While a reference goes through the original data, OPA converts every key
    /// to a string first: `data.x[7]` finds the key `"7"`, and `data.list["0"]`
    /// finds the first item (`storage.NewPathForRef`, and `ptr.go` in
    /// `v1/storage/internal/ptr`). A value that was assigned to a variable
    /// doesn't count as original data: `x := data.x; x[7]` finds nothing.
    pub(crate) fn step<'v>(&'v self, key: &'v Value, from: Source) -> Option<&'v Value> {
        match (self, key) {
            (Value(Repr::Set(_)), _) => self.get(key).map(|_| key),
            (Value(Repr::Object(_)), Value(Repr::Number(n))) if from == Source::Data => {
                // Data that a host builds can have keys that aren't strings.
                self.get_str(&n.to_string()).or_else(|| self.get(key))
            }
            (Value(Repr::Array(items)), Value(Repr::String(text, _))) if from == Source::Data => {
                items.list.get(index(text)?)
            }
            _ => self.get(key),
        }
    }

    /// Whether this key can be used in a cache by key. `1.0` and `1e0` are
    /// equal, but only `1.0` finds an item of an array. Numbers stored as
    /// `Digits::Big`, which keep their spelling, must therefore not be used
    /// there.
    pub(crate) fn names_one_place(&self) -> bool {
        !matches!(self, Value(Repr::Number(Number(Digits::Big(_)))))
    }

    /// Returns the value of a string key in an object. Returns `None` if the key
    /// doesn't exist or the value isn't an object.
    pub fn get_str(&self, key: &str) -> Option<&Value> {
        let entries = self.pairs()?;
        let at = entries.binary_search_by(|(k, _)| match k {
            Value(Repr::String(s, _)) => (**s).cmp(key),
            Value(Repr::Bytes(bytes)) => (**bytes).cmp(key.as_bytes()),
            other => other.rank().cmp(&STRING_RANK),
        });
        Some(&entries[at.ok()?].1)
    }

    /// Whether both values are valid UTF-8 strings with the same text.
    #[inline]
    pub(crate) fn same_text(&self, other: &Value) -> bool {
        match (self, other) {
            (Value(Repr::String(a, x)), Value(Repr::String(b, y))) => {
                x == y && (Arc::ptr_eq(a, b) || a == b)
            }
            _ => false,
        }
    }

    /// Compares two values of which at least one is a string that isn't valid
    /// UTF-8. Strings are compared by their bytes. This is a separate cold
    /// function, so that it doesn't slow down other comparisons.
    #[cold]
    #[inline(never)]
    fn beside_raw(&self, other: &Value) -> Ordering {
        match (self.as_bytes(), other.as_bytes()) {
            (Some(own), Some(theirs)) if std::ptr::eq(own, theirs) => Ordering::Equal,
            (Some(own), Some(theirs)) => own.cmp(theirs),
            _ => self.rank().cmp(&other.rank()),
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Value(Repr::Null) => 0,
            Value(Repr::Bool(_)) => 1,
            Value(Repr::Number(_)) => 2,
            Value(Repr::String(..)) | Value(Repr::Bytes(_)) => STRING_RANK,
            Value(Repr::Array(_)) => 4,
            Value(Repr::Object(_)) => 5,
            Value(Repr::Set(_)) => 6,
        }
    }

    /// Returns the value in Rego's notation, as OPA prints a term: `{"a": [1,
    /// 2]}`, `set()`.
    pub(crate) fn to_term(&self) -> String {
        let mut out = Buffer::new(u64::MAX);
        // This buffer has no limit, so writing can't fail.
        let _ = self.write_term(&mut out);
        out.done()
    }

    /// Writes the value in Rego's notation. Fails if the text would exceed the
    /// buffer's limit, or if the evaluation is stopped.
    pub(crate) fn write_term(&self, out: &mut Buffer) -> Result<(), Fault> {
        match self {
            Value(Repr::Null) => out.push_str("null"),
            Value(Repr::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            Value(Repr::Number(n)) => out.push_str(&n.to_string()),
            Value(Repr::String(s, _)) => write_quoted(s, out),
            Value(Repr::Bytes(bytes)) => write_quoted_bytes(bytes, out),
            Value(Repr::Array(items)) => {
                out.push('[')?;
                write_list(&items.list, out)?;
                out.push(']')
            }
            Value(Repr::Set(items)) if items.list.is_empty() => out.push_str("set()"),
            Value(Repr::Set(items)) => {
                out.push('{')?;
                write_list(&items.list, out)?;
                out.push('}')
            }
            Value(Repr::Object(entries)) => {
                out.push('{')?;
                for (i, (key, value)) in entries.list.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ")?;
                    }
                    key.write_term(out)?;
                    out.push_str(": ")?;
                    value.write_term(out)?;
                }
                out.push('}')
            }
        }
    }
}

/// Where a value that a reference goes through was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// The original data, in which OPA only knows string keys.
    Data,
    /// Any other place.
    Value,
}

/// Returns the array index that a number stands for, which depends on its text:
/// `1` and `1.0` are indexes, and `1e0` isn't.
fn place(number: &Number) -> Option<usize> {
    match number {
        Number(Digits::Int(at)) => usize::try_from(*at).ok(),
        Number(Digits::Big(_)) => index(&number.to_string()),
    }
}

/// Parses an array index as OPA does: `01`, `+1`, and `1.00` are 1 (`Atoi64` in
/// `v1/util/performance.go`).
fn index(text: &str) -> Option<usize> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || digits.len() > 19 {
        return None;
    }
    let (whole, rest) = digits.split_once('.').unwrap_or((digits, ""));
    if !whole.bytes().all(|b| b.is_ascii_digit()) || rest.bytes().any(|b| b != b'0') {
        return None;
    }
    // OPA reads a missing whole part as 0.
    let at: usize = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    (at == 0 || !text.starts_with('-')).then_some(at)
}

/// Whether a step with this key can find a member in the original data that it
/// wouldn't find elsewhere.
pub(crate) fn reads_as_text(key: &Value) -> bool {
    match key {
        Value(Repr::Number(_)) => true,
        Value(Repr::String(text, _)) => index(text).is_some(),
        _ => false,
    }
}

const STRING_RANK: u8 = 3;
/// How many bytes of a value one step covers.
const STEP: u64 = 256;
/// In objects with up to this many entries, `Members::get` compares a string
/// key with one entry at a time.
const FEW: usize = 32;

fn write_list(list: &[Value], out: &mut Buffer) -> Result<(), Fault> {
    for (i, value) in list.iter().enumerate() {
        if i > 0 {
            out.push_str(", ")?;
        }
        value.write_term(out)?;
    }
    Ok(())
}

/// Appends a string as Go's `strconv.Quote` writes it.
pub(crate) fn quote_go(text: &str, out: &mut String) {
    let mut quoted = Buffer::new(u64::MAX);
    // This buffer has no limit, so writing can't fail.
    let _ = write_quoted(text, &mut quoted);
    out.push_str(&quoted.done());
}

/// Writes a string as Go's `strconv.Quote` does. Fails if the text would exceed
/// the buffer's limit, or if the evaluation is stopped.
pub(crate) fn write_quoted(text: &str, out: &mut Buffer) -> Result<(), Fault> {
    out.push('"')?;
    text.chars().try_for_each(|c| write_escaped(c, out))?;
    out.push('"')
}

/// Writes a string that may not be valid UTF-8 as Go's `strconv.Quote` does.
/// Each byte that isn't part of a character becomes an escape such as `\xff`.
pub(crate) fn write_quoted_bytes(bytes: &[u8], out: &mut Buffer) -> Result<(), Fault> {
    out.push('"')?;
    for part in bytes.utf8_chunks() {
        part.valid()
            .chars()
            .try_for_each(|c| write_escaped(c, out))?;
        for byte in part.invalid() {
            out.push_str(&format!("\\x{byte:02x}"))?;
        }
    }
    out.push('"')
}

fn write_escaped(c: char, out: &mut Buffer) -> Result<(), Fault> {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{b}' => out.push_str("\\v"),
        '\u{c}' => out.push_str("\\f"),
        c if printable(c) => out.push(c),
        c => {
            let code = c as u32;
            out.push_str(&match code {
                0..0x20 | 0x7f => format!("\\x{code:02x}"),
                0x20..0x1_0000 => format!("\\u{code:04x}"),
                _ => format!("\\U{code:08x}"),
            })
        }
    }
}

impl Members {
    fn get(&self, key: &Value) -> Option<&Value> {
        // In a small object, comparing the print of every key is faster than a
        // binary search.
        if self.list.len() <= FEW && matches!(key, Value(Repr::String(..))) {
            let entry = self.list.iter().find(|(k, _)| k == key);
            return entry.map(|(_, value)| value);
        }
        let at = self.list.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&self.list[at].1)
    }
}

impl Ord for Value {
    /// Compares by type, and then by value, as in
    /// [OPA](https://www.openpolicyagent.org/docs/policy-reference/builtins/comparison).
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Value(Repr::String(a, _)), Value(Repr::String(b, _))) => {
                // `comparing` counts no steps for two values that share one
                // allocation, so this must not read the text.
                if Arc::ptr_eq(a, b) {
                    return Ordering::Equal;
                }
                a.cmp(b)
            }
            (Value(Repr::Number(a)), Value(Repr::Number(b))) => a.cmp(b),
            (Value(Repr::Bool(a)), Value(Repr::Bool(b))) => a.cmp(b),
            (Value(Repr::Array(a)), Value(Repr::Array(b)))
            | (Value(Repr::Set(a)), Value(Repr::Set(b))) => {
                if Arc::ptr_eq(a, b) {
                    return Ordering::Equal;
                }
                a.list.cmp(&b.list)
            }
            (Value(Repr::Object(a)), Value(Repr::Object(b))) => {
                if Arc::ptr_eq(a, b) {
                    return Ordering::Equal;
                }
                a.list.cmp(&b.list)
            }
            (Value(Repr::Bytes(_)), _) | (_, Value(Repr::Bytes(_))) => self.beside_raw(other),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value(Repr::String(..)), Value(Repr::String(..))) => self.same_text(other),
            (Value(Repr::Array(a)), Value(Repr::Array(b)))
            | (Value(Repr::Set(a)), Value(Repr::Set(b))) => Arc::ptr_eq(a, b) || a.list == b.list,
            (Value(Repr::Object(a)), Value(Repr::Object(b))) => {
                Arc::ptr_eq(a, b) || a.list == b.list
            }
            // This also covers two strings that aren't valid UTF-8, which `cmp`
            // compares by their bytes. A separate arm for them would slow down
            // every other comparison.
            _ => self.cmp(other) == Ordering::Equal,
        }
    }
}

impl Eq for Value {}

impl Value {
    /// Starts the hash of a container. The hashes of its members must follow.
    pub(crate) fn hash_start(&self, state: &mut impl Hasher) {
        self.rank().hash(state);
        state.write_usize(self.count());
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // `hash_start` must begin the hash of a container in the same way.
        self.rank().hash(state);
        match self {
            Value(Repr::Null) => {}
            Value(Repr::Bool(b)) => b.hash(state),
            Value(Repr::Number(n)) => n.hash(state),
            Value(Repr::String(s, _)) => s.hash(state),
            Value(Repr::Bytes(bytes)) => bytes.hash(state),
            Value(Repr::Array(items)) | Value(Repr::Set(items)) => items.list.hash(state),
            Value(Repr::Object(entries)) => entries.list.hash(state),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&with_room(|| self.to_term()))
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Value::int(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value(Repr::Bool(value))
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Value::string(value)
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Value::string(value)
    }
}

impl From<Number> for Value {
    fn from(value: Number) -> Self {
        Value(Repr::Number(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_counts_all_that_is_below() {
        let text = Value::from("four");
        assert_eq!(Value(Repr::Null).size(), 0);
        assert_eq!(text.size(), 4);
        let list = Value::array(vec![text.clone(), Value::int(1)]);
        assert_eq!(list.size(), 2 * MEMBER + 4);
        // A set holds equal members once.
        let set = Value::set(vec![text.clone(), text.clone()]);
        assert_eq!(set.size(), MEMBER + 4);
        let object = Value::object(vec![(text.clone(), list.clone()), (text, list)]);
        assert_eq!(object.size(), ENTRY + 4 + 2 * MEMBER + 4);
    }

    #[test]
    fn a_shared_part_counts_as_often_as_it_occurs() {
        let mut value = Value::from("x");
        for level in 1..=40 {
            value = Value::array(vec![value.clone(), value]);
            // The size is the same as if no text and no list were shared.
            let leaves = 1_u64 << level;
            assert_eq!(value.size(), leaves + MEMBER * (2 * leaves - 2));
        }
        for _ in 0..40 {
            value = Value::object(vec![(value.clone(), value)]);
        }
        assert_eq!(value.size(), u64::MAX);
        assert_eq!(Value::set(vec![value]).size(), u64::MAX);
    }

    /// Returns a generated value that may contain strings with invalid UTF-8.
    fn made(draw: &mut impl FnMut(usize) -> usize, depth: usize) -> Value {
        const STRINGS: [&[u8]; 6] = [b"", b"a", b"\xc3\xa9", b"b", b"a\xff", b"\xc3"];
        // Invalid strings are rare, because otherwise every large value would
        // hold one.
        let string = |draw: &mut dyn FnMut(usize) -> usize| {
            let kinds = if draw(4) == 0 { STRINGS.len() } else { 4 };
            Value::from_bytes(STRINGS[draw(kinds)].to_vec())
        };
        let count = draw(4);
        match draw(if depth == 0 { 3 } else { 6 }) {
            0 => Value::from(draw(9).is_multiple_of(2)),
            1 => Value::int(7),
            2 => string(draw),
            3 => Value::array((0..count).map(|_| made(draw, depth - 1)).collect()),
            4 => Value::set((0..count).map(|_| made(draw, depth - 1)).collect()),
            _ => {
                let pair = |_| (made(draw, depth - 1), made(draw, depth - 1));
                Value::object((0..count).map(pair).collect())
            }
        }
    }

    #[test]
    fn a_container_knows_whether_it_holds_a_string_that_is_no_text() {
        let mut state = 0x9e37_79b9_u32;
        let mut draw = |below: usize| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as usize % below
        };
        let mut counts = [0; 2];
        for _ in 0..20_000 {
            let value = made(&mut draw, 3);
            assert_eq!(value.holds_raw(), value.finds_raw(), "{value}");
            counts[usize::from(value.finds_raw())] += 1;
        }
        assert!(counts.iter().all(|count| *count > 1000), "{counts:?}");
    }
}
