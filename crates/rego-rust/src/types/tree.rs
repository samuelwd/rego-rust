//! What is known of the documents: a tree of the rules' types by their paths
//! (`typeTreeNode` in `v1/ast/env.go`).

use super::form::Head;
use super::{Known, Meter, Object, Set, Type, or};
use crate::value::{Repr, Value};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// A place in a tree. The first is where `input` and `data` begin.
pub type At = usize;

#[derive(Debug, Default)]
pub struct Tree {
    places: Vec<Place>,
    input: Option<At>,
    data: Option<At>,
}

#[derive(Debug, Default)]
struct Place {
    /// The type of all there is here, where a rule or a `with` gives it.
    whole: Known,
    below: HashMap<Value, At>,
    /// Whether it has a key below that is no text, or a function right below.
    odd: bool,
    /// The type of an object of what is below, once that was asked.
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

    /// The type that was given for just this place.
    pub fn whole(&self, at: At) -> Option<&Type> {
        self.places[at].whole.as_ref()
    }

    /// The place at a path, made if it is missing. `pass` sees each on the way.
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

    /// Gives a path this type, whatever it had.
    pub fn put(&mut self, meter: &Meter, head: Head, path: &[Value], one: Type) {
        // A place takes as much as six types.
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

    /// Adds a rule's type to what its path has. An object above the path may
    /// have it as an entry, and so may this one what is below it.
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
                // Each has the path to it, and was put in its order.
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

    /// The type of all there is at a place (`getRefRecExtent`). What data there
    /// is without rules isn't known, so there may always be more.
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
        // The check ends when there is none.
        super::kept(meter, &place.made, made).map_or(Type::Any, Type::clone)
    }

    /// The types of all the keys and of all the values of what is below a place.
    /// To have them without the type of it all matters where rules that read a
    /// package stand between those that it is made of.
    pub fn sides(&self, meter: &Meter, at: At) -> (Known, Known) {
        if self.places[at].odd {
            let all = self.all(meter, at);
            return (super::keys(meter, &all), super::values(meter, &all));
        }
        (Some(Type::String), Some(Type::Any))
    }

    /// The type at a path, or none where the tree has nothing on the way
    /// (`GetByRef`).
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

/// An object with one more entry, some way down (`insertIntoObject`).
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

/// The key and the value of an object's other entries. Rules of one name add to
/// them one by one, so they are taken out where nothing else has them.
fn rest(object: Arc<Object>) -> (Known, Known) {
    let rest = match Arc::try_unwrap(object) {
        Ok(object) => object.rest,
        Err(object) => object.rest.clone(),
    };
    rest.unwrap_or_default()
}

/// The type of what two rules of one name give together (`mergeTypes`).
fn merge(meter: &Meter, a: Known, b: Known) -> Known {
    let (a, b) = match (a, b) {
        (None, one) | (one, None) => return one,
        (Some(a), Some(b)) => (a, b),
    };
    let open = |object: &Object| object.fixed.is_empty();
    match (a, b) {
        (Type::Object(a), Type::Object(b)) if open(&a) && open(&b) => {
            // The empty object is one of every kind.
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

/// Two objects whose keys aren't known, as one.
fn either(meter: &Meter, a: &Type, b: &Type) -> Known {
    let (Type::Object(a), Type::Object(b)) = (a, b) else {
        return None;
    };
    let (key, value) = a.rest.clone().unwrap_or_default();
    let (other_key, other) = b.rest.clone().unwrap_or_default();
    let rest = (or(meter, key, other_key), or(meter, value, other));
    Some(Type::object(meter, Vec::new(), Some(rest)))
}
