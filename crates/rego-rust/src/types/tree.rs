//! The known types of `input` and `data`: a tree of types by path
//! (`typeTreeNode` in OPA's `v1/ast/env.go`).

use super::form::Head;
use super::{Known, Meter, Object, Set, Type, or};
use crate::value::{Repr, Value};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// The index of a place in `Tree::places`.
pub type At = usize;

#[derive(Debug, Default)]
pub struct Tree {
    places: Vec<Place>,
    input: Option<At>,
    data: Option<At>,
}

#[derive(Debug, Default)]
struct Place {
    /// The type of the whole document here, if a rule or a `with` gives one.
    whole: Known,
    below: HashMap<Value, At>,
    /// Whether a key directly below isn't a string, or a function is directly
    /// below.
    odd: bool,
    /// The object type made of the places below. Cached when it is first
    /// needed.
    made: OnceLock<Type>,
}

impl Tree {
    pub fn start(&self, head: Head) -> Option<At> {
        match head {
            Head::Input => self.input,
            Head::Data => self.data,
            Head::Var(_) | Head::Scalar => None,
        }
    }

    pub fn child(&self, meter: &Meter, at: At, key: &Value) -> Option<At> {
        meter.read(key);
        self.places[at].below.get(key).copied()
    }

    /// Returns the type that was stored for exactly this place.
    pub fn whole(&self, at: At) -> Option<&Type> {
        self.places[at].whole.as_ref()
    }

    /// Returns the place at a path, and creates it if it is missing. Calls
    /// `pass` with the type of each place above it, and with that place's
    /// distance from the root.
    fn reach(
        &mut self,
        meter: &Meter,
        head: Head,
        path: &[Value],
        mut pass: impl FnMut(&mut Known, usize),
    ) -> At {
        let next = self.places.len();
        let start = match head {
            Head::Input => &mut self.input,
            _ => &mut self.data,
        };
        let mut at = *start.get_or_insert(next);
        if at == next {
            self.places.push(Place::default());
        }
        for (nth, key) in path.iter().enumerate() {
            self.places[at].made = OnceLock::new();
            pass(&mut self.places[at].whole, nth);
            at = match self.child(meter, at, key) {
                Some(child) => child,
                None => {
                    let child = self.places.len();
                    self.places[at].below.insert(key.clone(), child);
                    self.places[at].odd |= key.as_str().is_none();
                    self.places.push(Place::default());
                    child
                }
            };
        }
        self.places[at].made = OnceLock::new();
        at
    }

    /// Stores a type at a path, and replaces the type that was there.
    pub fn put(&mut self, meter: &Meter, head: Head, path: &[Value], one: Type) {
        // A place takes as much memory as six types.
        meter.make(path.len() + 6, 0);
        let at = self.reach(meter, head, path, |_, _| {});
        self.has_function(meter, head, path, &one);
        self.places[at].whole = Some(one);
    }

    fn has_function(&mut self, meter: &Meter, head: Head, path: &[Value], one: &Type) {
        if let (Type::Function(_), Some((_, above))) = (one, path.split_last()) {
            let above = self.reach(meter, head, above, |_, _| {});
            self.places[above].odd = true;
        }
    }

    /// Merges a rule's type with the type at its path and updates enclosing
    /// object types. If the new and merged types are both objects, also adds
    /// the types found below the path to the merged object.
    pub fn insert(&mut self, meter: &Meter, path: &[Value], one: Type) {
        meter.make(path.len(), 0);
        let at = self.reach(meter, Head::Data, path, |whole, nth| {
            if let Some(Type::Object(object)) = whole {
                *whole = Some(with_entry(meter, object, &path[nth..], one.clone()));
            }
        });
        let object = matches!(one, Type::Object(_));
        self.has_function(meter, Head::Data, path, &one);
        let place = &mut self.places[at];
        place.whole = merge(meter, place.whole.take(), Some(one));
        if object && !self.places[at].below.is_empty() {
            let mut leaves = Vec::new();
            self.leaves(meter, at, &mut Vec::new(), &mut leaves);
            for (path, leaf) in leaves {
                if let Some(Type::Object(object)) = &self.places[at].whole {
                    let more = with_entry(meter, object, &path, leaf);
                    self.places[at].whole = Some(more);
                }
            }
        }
    }

    fn leaves(
        &self,
        meter: &Meter,
        at: At,
        path: &mut Vec<Value>,
        out: &mut Vec<(Vec<Value>, Type)>,
    ) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
            let mut below: Vec<_> = self.places[at].below.iter().collect();
            let count = below.len();
            below.sort();
            for (key, child) in below {
                // Each entry copies the path to it, and takes part in the sort
                // above.
                if !meter.work(4 + path.len() as u64) || !meter.find(key, count) {
                    return;
                }
                path.push(key.clone());
                match &self.places[*child].whole {
                    Some(leaf) => out.push((path.clone(), leaf.clone())),
                    None => self.leaves(meter, *child, path, out),
                }
                path.pop();
            }
        });
    }

    /// Returns the type of the whole document at a place (`getRefRecExtent` in
    /// OPA). This is the stored type if there is one, and otherwise an object
    /// type made of the types below the place. That object type allows more
    /// entries, because data that no rule defines is unknown to the check.
    pub fn all(&self, meter: &Meter, at: At) -> Type {
        let place = &self.places[at];
        if let Some(whole) = &place.whole {
            return whole.clone();
        }
        let make = || {
            let keyed = |key: &&Value| {
                matches!(
                    key,
                    Value(Repr::String(..) | Repr::Number(_) | Repr::Bool(_))
                )
            };
            let keys = place.below.keys().filter(keyed);
            let entries = keys.map(|key| {
                let child = place.below[key];
                (key.clone(), Some(self.all(meter, child)))
            });
            Type::document(meter, entries.collect())
        };
        let made = || stacker::maybe_grow(64 * 1024, 1024 * 1024, make);
        // `kept` returns `None` only after the meter has run out. The check
        // then ends, so this type isn't used.
        super::kept(meter, &place.made, made).map_or(Type::Any, Type::clone)
    }

    /// Returns the type of all keys, and the type of all values, of the
    /// document at a place. In most cases, both are known without building the
    /// type of the whole document. That matters for rules that read a package
    /// while its other rules are still being checked: each of those rules
    /// changes the package's type, so a cached type would be rebuilt every
    /// time.
    pub fn sides(&self, meter: &Meter, at: At) -> (Known, Known) {
        if self.places[at].odd {
            let all = self.all(meter, at);
            return (super::keys(meter, &all), super::values(meter, &all));
        }
        (Some(Type::String), Some(Type::Any))
    }

    /// Returns the type at a path (`GetByRef` in OPA). `None` means that the
    /// tree has nothing on the way, and `Some(None)` that the type isn't known.
    pub fn at(&self, meter: &Meter, head: Head, path: &[Value]) -> Option<Known> {
        let mut at = self.start(head)?;
        for (nth, key) in path.iter().enumerate() {
            meter.work(1);
            match (self.child(meter, at, key), self.whole(at)) {
                (Some(child), _) => at = child,
                (None, None) => return None,
                (None, Some(whole)) => {
                    let mut whole = Some(whole.clone());
                    for key in &path[nth..] {
                        let key = super::as_key(meter, key);
                        whole = whole.and_then(|whole| super::select(meter, &whole, &key));
                    }
                    return Some(whole);
                }
            }
        }
        Some(Some(self.all(meter, at)))
    }
}

/// Adds an entry at a path below an object (`insertIntoObject` in OPA).
fn with_entry(meter: &Meter, object: &Arc<Object>, path: &[Value], one: Type) -> Type {
    let Some((first, rest)) = path.split_first() else {
        return Type::Object(Arc::clone(object));
    };
    let key = |key: &Value| Some(Type::of(meter, key));
    let one = rest.iter().rev().fold(one, |one, k| {
        Type::object(meter, Vec::new(), Some((key(k), Some(one))))
    });
    let (keys, values) = object.rest.clone().unwrap_or_default();
    let rest = (or(meter, keys, key(first)), or(meter, values, Some(one)));
    Type::object(meter, object.fixed.clone(), Some(rest))
}

/// Returns the key type and value type of an object's other entries. Rules with
/// the same name extend these types one at a time, so they are moved out, not
/// cloned, if nothing else shares the object.
fn rest(object: Arc<Object>) -> (Known, Known) {
    let rest = match Arc::try_unwrap(object) {
        Ok(object) => object.rest,
        Err(object) => object.rest.clone(),
    };
    rest.unwrap_or_default()
}

/// Combines the types of two rules with the same name (`mergeTypes` in OPA).
fn merge(meter: &Meter, a: Known, b: Known) -> Known {
    let (a, b) = match (a, b) {
        (None, one) | (one, None) => return one,
        (Some(a), Some(b)) => (a, b),
    };
    let open = |object: &Object| object.fixed.is_empty();
    match (a, b) {
        (Type::Object(a), Type::Object(b)) if open(&a) && open(&b) => {
            // An empty object fits every object type.
            if a.rest.is_none() || b.rest.is_none() {
                return Some(Type::Object(if a.rest.is_none() { b } else { a }));
            }
            let ((key, value), (other_key, other)) = (rest(a), rest(b));
            let key = or(meter, key, other_key);
            let deeper = || merge(meter, value, other);
            let value = stacker::maybe_grow(64 * 1024, 1024 * 1024, deeper);
            Some(Type::object(meter, Vec::new(), Some((key, value))))
        }
        (Type::Object(object), Type::OneOf(one)) | (Type::OneOf(one), Type::Object(object)) => {
            let fits = |one: &Type| {
                matches!(one, Type::Object(other)
                    if open(&object) && object.rest.is_some() && open(other) && other.rest.is_some())
            };
            let object = Type::Object(Arc::clone(&object));
            meter.work(one.of.len() as u64 / 4);
            let Some(place) = one.of.iter().position(fits) else {
                return or(meter, Some(Type::OneOf(one)), Some(object));
            };
            let mut of = None;
            for (at, one) in one.of.iter().enumerate() {
                let one = match at == place {
                    true => either(meter, one, &object),
                    false => Some(one.clone()),
                };
                of = or(meter, of, one);
            }
            of
        }
        (Type::Set(a), Type::Set(b)) => {
            let of = |set: Arc<Set>| match Arc::try_unwrap(set) {
                Ok(set) => set.of,
                Err(set) => set.of.clone(),
            };
            Some(Type::set(meter, or(meter, of(a), of(b))))
        }
        (a, b) => or(meter, Some(a), Some(b)),
    }
}

/// Combines two object types without fixed keys into one.
fn either(meter: &Meter, a: &Type, b: &Type) -> Known {
    let (Type::Object(a), Type::Object(b)) = (a, b) else {
        return None;
    };
    let (key, value) = a.rest.clone().unwrap_or_default();
    let (other_key, other) = b.rest.clone().unwrap_or_default();
    let rest = (or(meter, key, other_key), or(meter, value, other));
    Some(Type::object(meter, Vec::new(), Some(rest)))
}
