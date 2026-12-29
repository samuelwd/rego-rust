//! Rego's values, which are cheap to copy: the large ones are shared behind an
//! `Arc`, so a value may cross threads. No evaluation changes one. A host can,
//! at a path (`change`), and whoever shares it keeps what they had.
//!
//! Arrays, objects and sets keep their members in order, objects and sets
//! sorted, so a lookup is a binary search and iteration has OPA's order.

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

// Written out, since a derived one would go by `Repr`'s, and the compiler then
// makes every copy of a value take longer.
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

/// How a value is kept. No caller sees it: a text must never have another
/// text's print, nor a set an order of its own.
#[derive(Debug)]
pub(crate) enum Repr {
    Null,
    Bool(bool),
    Number(Number),
    /// A text, and a print of it that tells most texts apart at once.
    String(Arc<str>, Print),
    Array(Arc<Items>),
    Object(Arc<Members>),
    Set(Arc<Items>),
    /// A string that is not UTF-8. One that is is always a `String`, so no
    /// string has two forms, and none of one kind equals one of the other. Last
    /// of all, which keeps what is done to the others as quick as without it.
    Bytes(Arc<[u8]>),
}

/// The members of an array, an object or a set, and what is known of them all.
#[derive(Debug)]
pub(crate) struct Container<M> {
    depth: u16,
    size: u64,
    /// Whether a string that is not UTF-8 is anywhere below.
    raw: bool,
    list: Vec<M>,
    lookups: Lookups,
}

/// An array's items, or a set's (sorted, each once).
pub(crate) type Items = Container<Value>;

/// An object's entries, sorted by key, each key once.
pub(crate) type Members = Container<(Value, Value)>;

/// A few bits of a text, made from its length and its two ends. Equal texts
/// have equal prints, so unequal prints settle a comparison without reading
/// either text. Equal prints settle nothing: whoever chooses texts with one
/// print gains the comparison there would have been anyway.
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

/// What the size of an array or a set counts for each member, beside the
/// member's own size, and what an object's counts for each entry.
const MEMBER: u64 = 24;
const ENTRY: u64 = 2 * MEMBER;

/// What a container is told of itself once, when it is made: its depth, its size
/// and whether it holds a string that is not UTF-8. `Value::array`, `set` and
/// `object` alone make one, and `change` alone changes one: its fields are this
/// module's.
pub(crate) struct Above {
    depth: u16,
    size: u64,
    raw: bool,
}

/// The size is without what it counts for each place in the container.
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

/// Sorts a few entries, as most objects have, with no key compared twice. False
/// when it did not: there are more of them, or two have one key.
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

/// A container's size: its members', and so much for each place in it.
fn sized(members: u64, places: usize, each: u64) -> u64 {
    members.saturating_add((places as u64).saturating_mul(each))
}

/// How often so many can be halved before one is left, and once more.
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

    /// The depth, the size and whether it holds a string that is not UTF-8.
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

    /// `holds_raw` as it is found by looking at everything below.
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

    /// Whether the value is, or holds anywhere below, a string that is not
    /// UTF-8. Told without looking below.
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
            // A stable sort: of two equal numbers the first one's text stays.
            list.sort();
            list.dedup();
        }
        Value::set_in_order(list)
    }

    /// The same of members in order, with no two equal.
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

    /// The same of entries in the order of their keys, with no two equal.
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

    /// How many containers the value nests. Bounded by the evaluator, since
    /// comparing, printing and dropping a value recurse into it.
    pub(crate) fn depth(&self) -> u16 {
        self.noted().0
    }

    /// About how many bytes the value holds with all that is below it. A part
    /// that is shared counts each time it occurs, as it would be written out,
    /// compared or hashed: a value can be far larger than the memory it takes.
    /// It stops at the largest `u64`.
    pub(crate) fn size(&self) -> u64 {
        self.noted().1
    }

    /// The steps to count before the whole value is read: one for each 256 bytes
    /// of its `size`, and so none for most values.
    pub(crate) fn reading(&self) -> u64 {
        self.size() / STEP
    }

    /// The steps to count before the value is compared with another one: those
    /// of reading the smaller. None when they are told apart at once, or are
    /// one value in one place.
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

    /// The same when only `==` or `!=` is asked, which lengths and the prints
    /// of texts answer too.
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

    /// The steps to count before a key is looked for among so many.
    pub(crate) fn finding(&self, among: usize) -> u64 {
        self.reading().saturating_mul(halves(among))
    }

    /// The steps to count before these are sorted, or put in a set or in an
    /// object as its keys: each is read once for each time the list halves.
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

    /// The lookups made of the value's members so far.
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

    /// The same as they are kept.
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

    /// One step of a reference, `value[key]`. Every reference goes down by
    /// this one function, whoever reads it.
    ///
    /// A set gives the key as it is written: `{1, 2}[1.0]` is `1.0`
    /// (`evalTerm.get` in OPA's `v1/topdown/eval.go`).
    ///
    /// In the data given, as long as nothing has been made of it, OPA turns
    /// every key into a text and looks for that: `data.x[7]` finds the key
    /// `"7"`, and `data.list["0"]` the first item (`storage.NewPathForRef`, and
    /// `ptr.go` in `v1/storage/internal/ptr`). A value that a variable was
    /// given is no longer read from there: `x := data.x; x[7]` finds nothing.
    pub(crate) fn step<'v>(&'v self, key: &'v Value, from: Source) -> Option<&'v Value> {
        match (self, key) {
            (Value(Repr::Set(_)), _) => self.get(key).map(|_| key),
            (Value(Repr::Object(_)), Value(Repr::Number(n))) if from == Source::Data => {
                // Data that a host makes may have other keys than JSON's.
                self.get_str(&n.to_string()).or_else(|| self.get(key))
            }
            (Value(Repr::Array(items)), Value(Repr::String(text, _))) if from == Source::Data => {
                items.list.get(index(text)?)
            }
            _ => self.get(key),
        }
    }

    /// Whether two of these keys that are equal always lead to the same place.
    /// `1.0` and `1e0` are equal, and only the first finds an item of an array:
    /// what is kept by such keys must not take one for the other.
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

    /// Whether both are one text.
    #[inline]
    pub(crate) fn same_text(&self, other: &Value) -> bool {
        match (self, other) {
            (Value(Repr::String(a, x)), Value(Repr::String(b, y))) => {
                x == y && (Arc::ptr_eq(a, b) || a == b)
            }
            _ => false,
        }
    }

    /// The order when one of the two is a string that is not UTF-8. Beside any
    /// string it goes by their bytes. Out of the way of all other comparisons.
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

    /// Rego's own notation, as OPA prints a term: `{"a": [1, 2]}`, `set()`.
    pub(crate) fn to_term(&self) -> String {
        let mut out = Buffer::new(u64::MAX);
        // A text with no limit cannot be too long.
        let _ = self.write_term(&mut out);
        out.done()
    }

    /// The same, written until the text is as long as it may be.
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
    /// The data given, which only has texts as keys.
    Data,
    /// Anywhere else.
    Value,
}

/// The place in an array that a number names, by how it is written: `1` and
/// `1.0`, and not `1e0`.
fn place(number: &Number) -> Option<usize> {
    match number {
        Number(Digits::Int(at)) => usize::try_from(*at).ok(),
        Number(Digits::Big(_)) => index(&number.to_string()),
    }
}

/// Reads a place in an array as OPA does: `01`, `+1` and `1.00` are 1
/// (`Atoi64` in `v1/util/performance.go`).
fn index(text: &str) -> Option<usize> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || digits.len() > 19 {
        return None;
    }
    let (whole, rest) = digits.split_once('.').unwrap_or((digits, ""));
    if !whole.bytes().all(|b| b.is_ascii_digit()) || rest.bytes().any(|b| b != b'0') {
        return None;
    }
    // Without a digit before the point OPA reads 0.
    let at: usize = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    (at == 0 || !text.starts_with('-')).then_some(at)
}

/// Whether a step by this key finds more in the data given than elsewhere.
pub(crate) fn reads_as_text(key: &Value) -> bool {
    match key {
        Value(Repr::Number(_)) => true,
        Value(Repr::String(text, _)) => index(text).is_some(),
        _ => false,
    }
}

const STRING_RANK: u8 = 3;
/// How many bytes of a value are read for one step.
const STEP: u64 = 256;
/// Up to so many keys an object is searched one by one.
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

/// A string as Go's `strconv.Quote` writes it.
pub(crate) fn quote_go(text: &str, out: &mut String) {
    let mut quoted = Buffer::new(u64::MAX);
    // A text with no limit cannot be too long.
    let _ = write_quoted(text, &mut quoted);
    out.push_str(&quoted.done());
}

/// The same, written until the text is as long as it may be.
pub(crate) fn write_quoted(text: &str, out: &mut Buffer) -> Result<(), Fault> {
    out.push('"')?;
    text.chars().try_for_each(|c| write_escaped(c, out))?;
    out.push('"')
}

/// The same of a string that may not be UTF-8: Go writes a byte that is part of
/// no character as `\xff`, so the text says which bytes there are.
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
        // In a small object it is quicker to look at every key's print.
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
                // `comparing` counts nothing for one text in one place.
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
            // Two strings that are not UTF-8 too: `cmp` goes by their bytes. An arm
            // of their own would make every other comparison take longer.
            _ => self.cmp(other) == Ordering::Equal,
        }
    }
}

impl Eq for Value {}

impl Value {
    /// What a value with members begins its hash with. Those of the members follow.
    pub(crate) fn hash_start(&self, state: &mut impl Hasher) {
        self.rank().hash(state);
        state.write_usize(self.count());
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // `hash_start` says the same.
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
        // A set holds an equal member once.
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
            // As many texts, and as many places on each level, as if none were shared.
            let leaves = 1_u64 << level;
            assert_eq!(value.size(), leaves + MEMBER * (2 * leaves - 2));
        }
        for _ in 0..40 {
            value = Value::object(vec![(value.clone(), value)]);
        }
        assert_eq!(value.size(), u64::MAX);
        assert_eq!(Value::set(vec![value]).size(), u64::MAX);
    }

    /// A made-up value, of strings that are UTF-8 and others.
    fn made(draw: &mut impl FnMut(usize) -> usize, depth: usize) -> Value {
        const STRINGS: [&[u8]; 6] = [b"", b"a", b"\xc3\xa9", b"b", b"a\xff", b"\xc3"];
        // Mostly no such string, or every large value would hold one.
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
