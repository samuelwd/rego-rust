//! Changes a part of a value at a path. A container on the path is changed in
//! place if nothing else shares it, and otherwise copied, one level at a time.
//! All other parts stay shared and keep their lookup tables.
//!
//! Paths and errors follow OPA's Data API
//! (<https://www.openpolicyagent.org/docs/rest-api#data-api>), as the server of
//! OPA 1.22.2 answers: `PUT` is `set_path`, `DELETE` is `remove_path`, and
//! `PATCH` is `apply_patch`. `docs/differences.md`, "Changing data", lists what
//! differs.

use super::{Above, Container, ENTRY, MEMBER, Repr, Value, index, sized};
use crate::error::{ChangeCode, ChangeError};
use crate::eval::MAX_VALUE_DEPTH;
use crate::lookup::Lookups;
use crate::stack::with_room;
use std::sync::Arc;

/// The most operations in a patch.
const MOST_OPERATIONS: usize = 100_000;
/// The most members that all operations of one patch together may copy, move,
/// and look at. Adding an item at the front of an array moves all other items,
/// and a patch of a few megabytes could do that a hundred thousand times.
const MOST_MEMBERS: u64 = 100_000_000;
/// How many members each key of a path counts as. The key is searched for in
/// its container, and the container's facts are updated afterward.
const LEVEL: u64 = 32;
/// The most characters of a path that an error shows, counted before `~` and
/// `/` are escaped.
const MOST_SHOWN: usize = 200;

/// The change to make at the end of a path, as in RFC 6902.
enum Change {
    Add(Value),
    Replace(Value),
    Remove,
}

/// A change to one container, by the index of the member. A `Change` becomes an
/// `Edit` after all checks, so an `Edit` can't fail.
enum Edit {
    Set(usize, Value),
    /// The index, the key if the container is an object, and the value.
    Insert(usize, Option<Value>, Value),
    Remove(usize),
}

type Changed = Result<(), ChangeError>;

fn refuse<T>(code: ChangeCode, message: impl Into<String>) -> Result<T, ChangeError> {
    Err(ChangeError::new(code, message))
}

fn not_found<T>(path: &[Value]) -> Result<T, ChangeError> {
    let message = format!("{} does not exist", shown(path));
    refuse(ChangeCode::NotFound, message)
}

/// Returns a path for an error message, in the notation of RFC 6901, cut after
/// `MOST_SHOWN` characters. The empty path is `the root`, and a key that has no
/// text is shown as its type.
fn shown(path: &[Value]) -> String {
    if path.is_empty() {
        return "the root".into();
    }
    let mut out = String::new();
    let mut left = MOST_SHOWN;
    for key in path {
        let key = match text(key) {
            Some(text) => text,
            // Such a key can be large, so only its type is shown.
            None => format!("({})", key.type_name()),
        };
        out.push('/');
        for c in key.chars() {
            if left == 0 {
                break;
            }
            left -= 1;
            match c {
                '~' => out.push_str("~0"),
                '/' => out.push_str("~1"),
                c => out.push(c),
            }
        }
        if left == 0 {
            out.push_str("...");
            break;
        }
        // The slash before the next key counts too.
        left -= 1;
    }
    out
}

impl Value {
    /// Sets the value at a path, like `PUT` in
    /// [OPA's Data API](https://www.openpolicyagent.org/docs/rest-api#data-api).
    ///
    /// Replaces the value if there is one, and creates objects for missing
    /// parents. Clones of this value don't change. A container that no clone
    /// shares is changed in place. Otherwise, only the containers on the path are
    /// copied, one level each.
    ///
    /// A key is anything that converts to a `Value`. A number matches a string
    /// key, and a string such as `"0"` matches an array index, as in a reference
    /// into `data`. An empty path replaces the whole value, which must then be an
    /// object.
    ///
    /// # Errors
    ///
    /// Returns a [`ChangeError`], and doesn't change the value, if:
    ///
    /// - The deepest existing parent reached by the path isn't an object
    ///   ([`ChangeCode::Conflict`]). The path can cross an array, but to add or
    ///   replace an array item, use [`Value::apply_patch`].
    /// - The root would not be an object, or a new key isn't a string or a number
    ///   ([`ChangeCode::InvalidPatch`])
    /// - The result would be nested deeper than 1,000 levels
    ///   ([`ChangeCode::Depth`])
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::json;
    ///
    /// let old = json::parse(r#"{"users": {"alice": {"role": "dev"}}}"#)?;
    /// let mut data = old.clone();
    /// data.set_path(["users", "alice", "role"], "admin".into())?;
    /// data.set_path(["teams", "ops", "lead"], "alice".into())?;
    ///
    /// let want = r#"{"teams":{"ops":{"lead":"alice"}},"users":{"alice":{"role":"admin"}}}"#;
    /// assert_eq!(json::to_json(&data), want);
    /// assert_eq!(json::to_json(&old), r#"{"users":{"alice":{"role":"dev"}}}"#);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn set_path<K: Into<Value>>(
        &mut self,
        path: impl IntoIterator<Item = K>,
        value: Value,
    ) -> Result<(), ChangeError> {
        let path = keys(path)?;
        let Some((_, parents)) = path.split_last() else {
            return self.set_root(value);
        };
        fits(&path, &value)?;
        let (places, parent) = self.walk(parents);
        let (there, missing) = path.split_at(places.len());
        let Some(entries) = parent.pairs() else {
            let message = format!(
                "{} is not an object, but {}",
                shown(there),
                parent.type_name()
            );
            return refuse(ChangeCode::Conflict, message);
        };
        // `missing` always has at least the last key, because `walk` only got
        // its parents.
        let Some((key, below)) = missing.split_first() else {
            return not_found(&path);
        };
        let edit = match find(entries, key) {
            Ok(at) => Edit::Set(at, value),
            Err(new) => {
                let mut value = value;
                for key in below.iter().rev() {
                    value = Value::object(vec![(new_key(key)?, value)]);
                }
                Edit::Insert(new, Some(new_key(key)?), value)
            }
        };
        self.edit(&places, edit, &mut 0);
        Ok(())
    }

    /// Removes the value at a path, like `DELETE` in
    /// [OPA's Data API](https://www.openpolicyagent.org/docs/rest-api#data-api).
    ///
    /// Keys and copies are the same as for [`Value::set_path`]. In an array, the
    /// items after the removed one move down.
    ///
    /// # Errors
    ///
    /// Returns a [`ChangeError`] without changing the value if the path has
    /// more than 1,000 keys ([`ChangeCode::Depth`]), is empty
    /// ([`ChangeCode::InvalidPatch`]), or doesn't lead to an existing value
    /// ([`ChangeCode::NotFound`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::{ChangeCode, json};
    ///
    /// let mut data = json::parse(r#"{"roles": {"alice": ["dev", "admin"]}}"#)?;
    /// data.remove_path(["roles", "alice", "1"])?;
    /// assert_eq!(json::to_json(&data), r#"{"roles":{"alice":["dev"]}}"#);
    ///
    /// let error = data.remove_path(["roles", "bob"]).unwrap_err();
    /// assert_eq!(error.code, ChangeCode::NotFound);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn remove_path<K: Into<Value>>(
        &mut self,
        path: impl IntoIterator<Item = K>,
    ) -> Result<(), ChangeError> {
        let path = keys(path)?;
        if self.walk(&path).0.len() < path.len() {
            return not_found(&path);
        }
        self.change(&path, Change::Remove, &mut 0)
    }

    /// Applies a [JSON Patch](https://www.rfc-editor.org/rfc/rfc6902), like
    /// `PATCH` in
    /// [OPA's Data API](https://www.openpolicyagent.org/docs/rest-api#data-api).
    ///
    /// Supports the operations `add`, `remove`, and `replace`, as OPA does. `add`
    /// inserts an array item before the given index, or at the end for `-`. It
    /// doesn't create missing parents. Clones of this value don't change, and
    /// each container on the paths is copied at most once.
    ///
    /// # Errors
    ///
    /// Returns a [`ChangeError`], and applies none of the operations, if:
    ///
    /// - A parent, or the value to remove or replace, doesn't exist
    ///   ([`ChangeCode::NotFound`])
    /// - An operation isn't valid or supported, or the root would be removed or
    ///   not be an object ([`ChangeCode::InvalidPatch`])
    /// - The result would be nested deeper than 1,000 levels
    ///   ([`ChangeCode::Depth`])
    /// - The patch has more than 100,000 operations, or copies, moves, or checks
    ///   more than 100,000,000 members of arrays and objects. Each key of a path
    ///   counts as 32 members ([`ChangeCode::Size`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::json;
    ///
    /// let mut data = json::parse(r#"{"bindings": [{"user": "alice", "role": "dev"}]}"#)?;
    /// let patch = json::parse(
    ///     r#"[
    ///         {"op": "replace", "path": "/bindings/0/role", "value": "admin"},
    ///         {"op": "add", "path": "/bindings/-", "value": {"user": "bob", "role": "dev"}}
    ///     ]"#,
    /// )?;
    /// data.apply_patch(&patch)?;
    ///
    /// let want = r#"{"bindings":[{"role":"admin","user":"alice"},{"role":"dev","user":"bob"}]}"#;
    /// assert_eq!(json::to_json(&data), want);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn apply_patch(&mut self, patch: &Value) -> Result<(), ChangeError> {
        let Value(Repr::Array(operations)) = patch else {
            return refuse(ChangeCode::InvalidPatch, "a patch must be an array");
        };
        if operations.list.len() > MOST_OPERATIONS {
            let message = format!("a patch can have up to {MOST_OPERATIONS} operations");
            return refuse(ChangeCode::Size, message);
        }
        // The operations change a clone, so if one fails, the value stays as it
        // was.
        let mut next = self.clone();
        let mut members = 0;
        for (at, operation) in operations.list.iter().enumerate() {
            let done = read(operation).and_then(|(path, change)| {
                members += LEVEL * path.len() as u64;
                next.change(&path, change, &mut members)?;
                if members > MOST_MEMBERS {
                    let message = format!(
                        "the patch copies, moves, or checks more than {MOST_MEMBERS} members"
                    );
                    return refuse(ChangeCode::Size, message);
                }
                Ok(())
            });
            done.map_err(|error| {
                ChangeError::new(error.code, format!("operation {at}: {}", error.message))
            })?;
        }
        *self = next;
        Ok(())
    }

    fn set_root(&mut self, value: Value) -> Changed {
        if value.pairs().is_none() {
            return refuse(ChangeCode::InvalidPatch, "the root must be an object");
        }
        fits(&[], &value)?;
        *self = value;
        Ok(())
    }

    /// Follows a path as far as it exists. Returns the index in each container
    /// on the way, and the value that was reached.
    fn walk(&self, path: &[Value]) -> (Vec<usize>, &Value) {
        let mut value = self;
        let mut places = Vec::with_capacity(path.len());
        for key in path {
            let below = match &value.0 {
                Repr::Object(entries) => (find(&entries.list, key).ok())
                    .and_then(|at| entries.list.get(at).map(|entry| (at, &entry.1))),
                Repr::Array(items) => place(key).and_then(|at| Some((at, items.list.get(at)?))),
                _ => None,
            };
            let Some((at, below)) = below else {
                break;
            };
            places.push(at);
            value = below;
        }
        (places, value)
    }

    /// Makes one change at a path whose parents must exist. Adds to `members`
    /// how many members were copied, moved, and looked at.
    fn change(&mut self, path: &[Value], change: Change, members: &mut u64) -> Changed {
        let Some((key, parents)) = path.split_last() else {
            return match change {
                Change::Add(value) | Change::Replace(value) => self.set_root(value),
                Change::Remove => refuse(ChangeCode::InvalidPatch, "the root can't be removed"),
            };
        };
        if let Change::Add(value) | Change::Replace(value) = &change {
            fits(path, value)?;
        }
        let (places, parent) = self.walk(parents);
        if places.len() < parents.len() {
            return not_found(path);
        }
        let edit = match &parent.0 {
            Repr::Object(entries) => match (find(&entries.list, key), change) {
                (Ok(at), Change::Add(value) | Change::Replace(value)) => Edit::Set(at, value),
                (Ok(at), Change::Remove) => Edit::Remove(at),
                (Err(at), Change::Add(value)) => Edit::Insert(at, Some(new_key(key)?), value),
                (Err(_), _) => return not_found(path),
            },
            Repr::Array(items) => {
                let count = items.list.len();
                // OPA only accepts `-` or the exact decimal length as the end
                // of an array. `+3` doesn't mean the end of an array of three
                // items.
                let text = text(key);
                let end = text.as_deref().is_some_and(|text| {
                    text == "-" || text.len() < 20 && text == count.to_string()
                });
                match (place(key).filter(|at| *at < count), change) {
                    (_, Change::Add(value)) if end => Edit::Insert(count, None, value),
                    _ if end => {
                        let message = format!("{} is past the last item", shown(path));
                        return refuse(ChangeCode::InvalidPatch, message);
                    }
                    (Some(at), Change::Add(value)) => Edit::Insert(at, None, value),
                    (Some(at), Change::Replace(value)) => Edit::Set(at, value),
                    (Some(at), Change::Remove) => Edit::Remove(at),
                    (None, _) => return not_found(path),
                }
            }
            // JSON data has no sets, so no path leads into a set.
            _ => return not_found(path),
        };
        self.edit(&places, edit, members);
        Ok(())
    }

    /// Makes an edit in the container at `places`, which `walk` returned.
    fn edit(&mut self, places: &[usize], edit: Edit, members: &mut u64) {
        match &mut self.0 {
            Repr::Array(items) => own(items, members).edit(places, edit, members),
            Repr::Object(entries) => own(entries, members).edit(places, edit, members),
            _ => debug_assert!(false, "a path goes through arrays and objects"),
        }
    }
}

/// Returns the container to change: the container itself if nothing shares it,
/// or otherwise a copy.
fn own<'c, M: Member>(
    shared: &'c mut Arc<Container<M>>,
    members: &mut u64,
) -> &'c mut Container<M> {
    if Arc::get_mut(shared).is_none() {
        *members += shared.list.len() as u64;
    }
    Arc::make_mut(shared)
}

/// Converts the keys of a path. Returns an error for more keys than the levels
/// that a value may have.
fn keys<K: Into<Value>>(path: impl IntoIterator<Item = K>) -> Result<Vec<Value>, ChangeError> {
    let most = usize::from(MAX_VALUE_DEPTH);
    let path: Vec<Value> = path.into_iter().take(most + 1).map(Into::into).collect();
    if path.len() > most {
        return refuse(ChangeCode::Depth, format!("a path has over {most} keys"));
    }
    Ok(path)
}

/// Returns an error if the value would be nested too deep at this path.
fn fits(path: &[Value], value: &Value) -> Changed {
    let most = usize::from(MAX_VALUE_DEPTH);
    if path.len() + usize::from(value.depth()) > most {
        let message = format!("the value would nest deeper than {most} levels");
        return refuse(ChangeCode::Depth, message);
    }
    Ok(())
}

/// Returns a key as text, since OPA's store only has string keys. Returns
/// `None` for a key that OPA doesn't accept in a path.
fn text(key: &Value) -> Option<String> {
    match key {
        Value(Repr::String(text, _)) => Some(text.to_string()),
        Value(Repr::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

/// Returns the key for a new entry. A number becomes a string.
fn new_key(key: &Value) -> Result<Value, ChangeError> {
    match key {
        Value(Repr::String(..) | Repr::Bytes(_)) => Ok(key.clone()),
        Value(Repr::Number(number)) => Ok(number.to_string().into()),
        _ => {
            let kind = key.type_name();
            let message = format!("a new key must be a string or a number, not {kind}");
            refuse(ChangeCode::InvalidPatch, message)
        }
    }
}

/// Finds the index of a key in an object's entries, or the index at which to
/// insert it. As in `Value::step` with original data, a number first matches a
/// string key with its text.
fn find(entries: &[(Value, Value)], key: &Value) -> Result<usize, usize> {
    let among = |key: &Value| entries.binary_search_by(|(k, _)| k.cmp(key));
    let Value(Repr::Number(number)) = key else {
        return among(key);
    };
    among(&number.to_string().into()).or_else(|new| among(key).map_err(|_| new))
}

/// Returns the array index that a key stands for, as in `Value::step`.
fn place(key: &Value) -> Option<usize> {
    index(&text(key)?)
}

/// Reads one operation of a patch.
fn read(operation: &Value) -> Result<(Vec<Value>, Change), ChangeError> {
    let field = |name: &str| match operation.get_str(name) {
        Some(value) => Ok(value),
        None => refuse(
            ChangeCode::InvalidPatch,
            format!("it has no \"{name}\" member"),
        ),
    };
    let value = || field("value").cloned();
    let change = match field("op")?.as_str() {
        Some("add") => Change::Add(value()?),
        Some("replace") => Change::Replace(value()?),
        Some("remove") => Change::Remove,
        _ => {
            let message = "\"op\" must be \"add\", \"remove\", or \"replace\"";
            return refuse(ChangeCode::InvalidPatch, message);
        }
    };
    let Some(path) = field("path")?.as_str() else {
        return refuse(ChangeCode::InvalidPatch, "\"path\" must be a string");
    };
    Ok((keys(pointer(path)?)?, change))
}

/// Returns the keys of a JSON Pointer (RFC 6901). Rejects a pointer that OPA's
/// server reads differently than the RFC: the server drops slashes at both
/// ends, and decodes `%41`.
fn pointer(path: &str) -> Result<Vec<String>, ChangeError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let wrong = |why: &str| refuse(ChangeCode::InvalidPatch, format!("\"path\" {why}"));
    let Some(rest) = path.strip_prefix('/') else {
        return wrong("must be empty or start with \"/\"");
    };
    if rest.is_empty() || rest.starts_with('/') || rest.ends_with('/') {
        return wrong("can't start or end with an empty key");
    }
    if rest.contains('%') {
        return wrong("can't contain \"%\"");
    }
    let escaped =
        |(at, _): (usize, &str)| !matches!(rest.as_bytes().get(at + 1), Some(b'0' | b'1'));
    if rest.match_indices('~').any(escaped) {
        return wrong("can have \"~\" only in \"~0\" and \"~1\"");
    }
    let key = |part: &str| part.replace("~1", "/").replace("~0", "~");
    // One key more than a path may have, so that `keys` rejects a longer path.
    let most = usize::from(MAX_VALUE_DEPTH) + 1;
    Ok(rest.split('/').take(most).map(key).collect())
}

/// A member of a container: an item, or an entry.
pub(crate) trait Member: Clone {
    /// How many bytes its place adds to the size of the container.
    const PLACE: u64;
    fn new(key: Option<Value>, value: Value) -> Self;
    fn value(&mut self) -> &mut Value;
    /// Returns the facts that the container stores about this member, as
    /// `above` does.
    fn noted(&self) -> Above;
}

impl Member for Value {
    const PLACE: u64 = MEMBER;
    fn new(_: Option<Value>, value: Value) -> Value {
        value
    }
    fn value(&mut self) -> &mut Value {
        self
    }
    fn noted(&self) -> Above {
        let (depth, size, raw) = Value::noted(self);
        Above { depth, size, raw }
    }
}

impl Member for (Value, Value) {
    const PLACE: u64 = ENTRY;
    fn new(key: Option<Value>, value: Value) -> (Value, Value) {
        (key.unwrap_or(Value(Repr::Null)), value)
    }
    fn value(&mut self) -> &mut Value {
        &mut self.1
    }
    fn noted(&self) -> Above {
        let (key, value) = (Value::noted(&self.0), Value::noted(&self.1));
        Above {
            depth: key.0.max(value.0),
            size: key.1.saturating_add(value.1),
            raw: key.2 || value.2,
        }
    }
}

/// Copies a shared container for `Arc::make_mut`: the same members, with space
/// for one more, and no lookup tables.
impl<M: Clone> Clone for Container<M> {
    fn clone(&self) -> Container<M> {
        let mut list = Vec::with_capacity(self.list.len() + 1);
        list.extend_from_slice(&self.list);
        Container {
            depth: self.depth,
            size: self.size,
            raw: self.raw,
            list,
            lookups: Lookups::default(),
        }
    }
}

impl<M: Member> Container<M> {
    /// Makes an edit in this container, or in the container that `places` leads
    /// to.
    fn edit(&mut self, places: &[usize], edit: Edit, members: &mut u64) {
        // The lookup tables describe the old members and the values in them.
        self.lookups = Lookups::default();
        let nothing = Above {
            depth: 0,
            size: 0,
            raw: false,
        };
        let before = self.list.len();
        let (gone, come) = if let Some((at, below)) = places.split_first() {
            let member = &mut self.list[*at];
            let gone = member.noted();
            with_room(|| member.value().edit(below, edit, members));
            (gone, member.noted())
        } else {
            match edit {
                Edit::Set(at, value) => {
                    let member = &mut self.list[at];
                    let gone = member.noted();
                    *member.value() = value;
                    (gone, member.noted())
                }
                Edit::Insert(at, key, value) => {
                    *members += (before - at) as u64;
                    let member = M::new(key, value);
                    let come = member.noted();
                    self.list.insert(at, member);
                    (nothing, come)
                }
                Edit::Remove(at) => {
                    *members += (before - at) as u64;
                    (self.list.remove(at).noted(), nothing)
                }
            }
        };
        *members += self.renote(before, &gone, &come);
    }

    /// Updates the facts about the container after an edit. `before` is the
    /// number of members before the edit. Looks at the other members only if
    /// the removed one may have determined a fact, or if the size was at its
    /// maximum. Returns how many it looked at, counting repeated looks.
    fn renote(&mut self, before: usize, gone: &Above, come: &Above) -> u64 {
        let mut looked = 0;
        let mut look = |member: &M| {
            looked += 1;
            member.noted()
        };
        let members = if self.size == u64::MAX {
            // A size at the maximum no longer tells the sum, so all members are
            // added again.
            let sizes = self.list.iter().map(|member| look(member).size);
            sizes.fold(0, u64::saturating_add)
        } else {
            (self.size - sized(gone.size, before, M::PLACE)).saturating_add(come.size)
        };
        self.size = sized(members, self.list.len(), M::PLACE);

        let deepest = self.depth.saturating_sub(1);
        let mut depth = come.depth;
        if depth < deepest && gone.depth < deepest {
            depth = deepest;
        } else if depth < deepest {
            for member in &self.list {
                depth = depth.max(look(member).depth);
                if depth == deepest {
                    break;
                }
            }
        }
        self.depth = depth.saturating_add(1);

        self.raw =
            come.raw || self.raw && (!gone.raw || self.list.iter().any(|member| look(member).raw));
        looked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the same value with its outermost container built again.
    fn afresh(value: &Value) -> Value {
        match &value.0 {
            Repr::Array(items) => Value::array(items.list.clone()),
            Repr::Set(items) => Value::set(items.list.clone()),
            Repr::Object(entries) => Value::object(entries.list.clone()),
            _ => value.clone(),
        }
    }

    /// Compares the facts that each container stores with those of a newly
    /// built one.
    #[track_caller]
    fn check(value: &Value) {
        let fresh = afresh(value);
        assert_eq!(value.noted(), fresh.noted(), "{value}");
        // The members are in the same order, without duplicate keys.
        assert_eq!(value.to_string(), fresh.to_string());
        value.items().unwrap_or_default().iter().for_each(check);
        for (_, below) in value.pairs().unwrap_or_default() {
            check(below);
        }
    }

    fn draws(seed: u32) -> impl FnMut(usize) -> usize {
        let mut state = seed;
        move |below| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as usize % below
        }
    }

    /// Returns a generated value of any kind. Objects can have keys of any
    /// simple kind.
    fn made(draw: &mut impl FnMut(usize) -> usize, depth: usize) -> Value {
        let count = draw(5);
        match draw(if depth == 0 { 4 } else { 10 }) {
            0 => Value(Repr::Null),
            1 => Value::int(i64::try_from(draw(4)).unwrap_or(0)),
            2 => Value::from(["", "a", "0", "1", "long enough to tell"][draw(5)]),
            3 => match draw(8) {
                0 => Value::from_bytes(vec![b'a', 0xff]),
                _ => Value::from(true),
            },
            4..=6 => Value::array((0..count).map(|_| made(draw, depth - 1)).collect()),
            7 => Value::set((0..count).map(|_| made(draw, depth - 1)).collect()),
            _ => {
                let pair = |_| (made(draw, 0), made(draw, depth - 1));
                Value::object((0..count).map(pair).collect())
            }
        }
    }

    /// Returns a path that usually exists in the value.
    fn path(draw: &mut impl FnMut(usize) -> usize, value: &Value) -> Vec<Value> {
        let mut path = Vec::new();
        while draw(5) > 0 {
            let at = value.walk(&path).1;
            let key = match (at.items(), at.pairs()) {
                (Some(items), _) if !items.is_empty() => draw(items.len()).to_string().into(),
                (_, Some(entries)) if !entries.is_empty() => entries[draw(entries.len())].0.clone(),
                _ => break,
            };
            path.push(key);
        }
        if draw(3) == 0 {
            path.push(made(draw, 0));
        }
        path
    }

    #[test]
    fn what_a_container_notes_stays_right() {
        let mut draw = draws(0x9e37_79b9);
        let (mut done, mut refused, mut raw) = (0, 0, 0);
        for _ in 0..4_000 {
            let mut value = made(&mut draw, 4);
            for _ in 0..8 {
                // In about half of the changes the value is shared, so the
                // change has to copy.
                let shared = (draw(2) == 0).then(|| (value.clone(), value.to_string()));
                let before = value.to_string();
                let (path, new) = (path(&mut draw, &value), made(&mut draw, 2));
                let result = match draw(5) {
                    0 => value.set_path(path.clone(), new.clone()),
                    1 => value.remove_path(path.clone()),
                    2 => value.change(&path, Change::Remove, &mut 0),
                    3 => value.change(&path, Change::Replace(new.clone()), &mut 0),
                    _ => value.change(&path, Change::Add(new.clone()), &mut 0),
                };
                check(&value);
                match result {
                    Ok(()) => done += 1,
                    Err(_) => {
                        refused += 1;
                        assert_eq!(value.to_string(), before);
                    }
                }
                if let Some((other, text)) = shared {
                    assert_eq!(other.to_string(), text);
                    check(&other);
                }
                raw += usize::from(value.holds_raw());
            }
        }
        assert!(
            done > 8_000 && refused > 2_000 && raw > 1_000,
            "{done} {refused} {raw}"
        );
    }

    #[test]
    fn a_size_past_what_fits_is_counted_again() {
        let mut large = Value::array(vec!["x".into()]);
        for _ in 0..70 {
            large = Value::array(vec![large.clone(), large]);
        }
        assert_eq!(large.size(), u64::MAX);
        let mut value = Value::object(vec![("a".into(), 1.into()), ("b".into(), large.clone())]);
        for (key, new) in [("b", 2.into()), ("c", large.clone()), ("a", large)] {
            value.set_path([key], new).expect("a key can be set");
            assert_eq!(value.noted(), afresh(&value).noted());
        }
        for key in ["c", "a"] {
            value.remove_path([key]).expect("the key is there");
            assert_eq!(value.noted(), afresh(&value).noted());
        }
        assert_eq!(value.to_string(), r#"{"b": 2}"#);
    }

    #[test]
    fn a_container_that_nobody_shares_stays_where_it_is() {
        let place = |value: &Value| value.get_str("a").and_then(Value::items).map(<[_]>::as_ptr);
        let list = Value::array(vec![1.into(), Value::object(Vec::new())]);
        let mut value = Value::object(vec![("a".into(), list)]);
        let before = place(&value);
        value
            .set_path(["a", "1", "k"], 7.into())
            .expect("the path exists");
        assert_eq!(place(&value), before);
        let other = value.clone();
        value
            .set_path(["a", "1", "k"], 8.into())
            .expect("the path exists");
        assert_ne!(place(&value), before);
        assert_eq!(place(&other), before);
    }

    #[test]
    fn all_members_that_a_change_touches_are_counted() {
        let deep = || Value::array(vec![Value::array(Vec::new())]);
        let mut list = vec![Value::null(); 1000];
        list[999] = deep();
        let mut value = Value::object(vec![("l".into(), Value::array(list))]);
        let mut count = |path: &str, change: Change, shared: bool| {
            let _other = shared.then(|| value.clone());
            let keys = keys(pointer(path).expect("a pointer")).expect("it is short");
            let mut members = 0;
            value
                .change(&keys, change, &mut members)
                .expect("the path exists");
            check(&value);
            members
        };
        // Two containers are copied: the object with one entry, and the list.
        assert_eq!(count("/l/0", Change::Replace(1.into()), true), 1001);
        assert_eq!(count("/l/0", Change::Replace(1.into()), false), 0);
        assert_eq!(count("/l/0", Change::Add(1.into()), false), 1000);
        assert_eq!(count("/l/-", Change::Add(1.into()), false), 0);
        assert_eq!(count("/l/1", Change::Remove, false), 1001);
        // The deepest item is removed, so the list and then the object are
        // looked through.
        assert_eq!(count("/l/999", Change::Replace(1.into()), false), 1002);
        assert_eq!(count("/l/999", Change::Replace(deep()), false), 0);
    }

    #[test]
    fn keys_that_json_does_not_have() {
        let mut value = Value::object(vec![
            (1.into(), "number".into()),
            ("2".into(), "text".into()),
            (true.into(), Value::object(Vec::new())),
            (
                "s".into(),
                Value::set(vec![1.into(), Value::object(Vec::new())]),
            ),
        ]);
        // As in a reference, a number matches a string key first, but a string
        // never matches a number key.
        value.set_path([1], "one".into()).expect("a number");
        value.set_path([2], "two".into()).expect("a number");
        value.set_path([3], "three".into()).expect("a number");
        value.set_path(["1"], "new".into()).expect("a string");
        value
            .set_path([true.into(), Value::from("x")], 5.into())
            .expect("it is there");
        let want =
            r#"{true: {"x": 5}, 1: "one", "1": "new", "2": "two", "3": "three", "s": {1, {}}}"#;
        assert_eq!(value.to_string(), want);
        let code = |result: Changed| result.expect_err("it is refused").code;
        let mut set = |path: Vec<Value>| code(value.set_path(path, 1.into()));
        assert_eq!(set(vec![false.into()]), ChangeCode::InvalidPatch);
        assert_eq!(
            set(vec!["x".into(), Value::null()]),
            ChangeCode::InvalidPatch
        );
        assert_eq!(set(vec!["s".into(), 1.into()]), ChangeCode::Conflict);
        assert_eq!(code(value.remove_path(["s", "1"])), ChangeCode::NotFound);
        assert_eq!(value.to_string(), want);
    }
}
