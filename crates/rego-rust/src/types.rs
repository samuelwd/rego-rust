//! The types that OPA assigns to terms when it checks a policy, and the operations on them:
//! whether values of two types can be equal, the union of two types, and the type that a key
//! selects.
//!
//! Based on OPA's `v1/types/types.go` and `unifies` in `v1/ast/check.go`, by The OPA Authors,
//! Apache License 2.0. The goal is to accept every policy that OPA loads. Known differences in
//! type checking are listed in `docs/differences.md`.
//!
//! A type describes the possible values of a term. The checker rejects an equation when the
//! types of its sides can't unify. `None` stands for an unknown type, such as that of a variable
//! without a type so far, or that of the members of an empty set.

mod check;
mod declared;
mod form;
mod meter;
mod order;
mod reads;
mod rules;
#[cfg(test)]
mod tests;
mod tree;
mod turns;
mod write;

pub use declared::{Added, added};
pub use meter::Meter;
pub use rules::{One, Policy};
pub use tree::Tree;

use crate::value::{Repr, Value};
use form::is_scalar;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// A type, or `None` if the type is unknown.
pub type Known = Option<Type>;

#[derive(Clone, Debug)]
pub enum Type {
    Null,
    Boolean,
    Number,
    String,
    Array(Arc<Array>),
    Object(Arc<Object>),
    Set(Arc<Set>),
    /// Any value.
    Any,
    /// One of several types, which are sorted and distinct.
    OneOf(Arc<OneOf>),
    Function(Arc<Function>),
}

/// Properties of a type that depend on all types nested in it.
#[derive(Clone, Copy, Debug, Default)]
struct Within {
    depth: u16,
    /// Whether OPA treats the type as unknown (`types.Nil`).
    unknown: bool,
    /// Whether any nested type is unknown, including those within a `OneOf`.
    holes: bool,
}

#[derive(Debug)]
pub struct Array {
    fixed: Vec<Known>,
    /// The type of all further items, or `None` if there are none.
    rest: Known,
    within: Within,
    /// The type of any item. Calculated when it is first needed.
    any: OnceLock<Box<Known>>,
}

#[derive(Debug)]
pub struct Object {
    /// The entries whose keys are known, sorted by key.
    fixed: Vec<(Value, Known)>,
    /// The types of the key and the value of all other entries, or `None` if there can't be any.
    rest: Option<(Known, Known)>,
    within: Within,
    /// The type of any key and of any value. Calculated when one of them is first needed.
    sides: OnceLock<Box<(Known, Known)>>,
}

#[derive(Debug)]
pub struct Set {
    of: Known,
    within: Within,
}

#[derive(Clone, Debug)]
pub struct OneOf {
    of: Vec<Type>,
    within: Within,
    /// The type of any key and of any value, as in [`Object`].
    sides: OnceLock<Box<(Known, Known)>>,
    /// The positions in `of` of the object types that have a key, by key, followed by the
    /// positions of all types that aren't objects or can have other keys. Calculated when it is
    /// first needed.
    by_key: OnceLock<Box<ByKey>>,
}

type ByKey = (HashMap<Value, Vec<usize>>, Vec<usize>);

#[derive(Debug)]
pub struct Function {
    pub args: Vec<Known>,
    pub result: Known,
    /// The type of any further arguments, or `None` if there can't be any.
    pub more: Known,
    within: Within,
}

/// For types with up to this many parts, results are calculated each time and not cached.
const FEW: usize = 8;

impl Within {
    /// Adds the properties of a directly nested type. `several` says whether it is part of a
    /// `OneOf`, which isn't unknown even if one of its types is.
    fn add(&mut self, one: Option<&Type>, several: bool) {
        let Some(one) = one else {
            self.unknown |= !several;
            self.holes = true;
            return;
        };
        let within = one.within();
        self.depth = self.depth.max(within.depth.saturating_add(1));
        self.unknown |= within.unknown && !several;
        self.holes |= within.holes;
    }

    fn of<'t>(all: impl IntoIterator<Item = &'t Known>) -> Within {
        let mut within = Within::default();
        all.into_iter().for_each(|t| within.add(t.as_ref(), false));
        within
    }
}

impl Type {
    fn within(&self) -> Within {
        match self {
            Type::Null | Type::Boolean | Type::Number | Type::String | Type::Any => {
                Within::default()
            }
            Type::Array(array) => array.within,
            Type::Object(object) => object.within,
            Type::Set(set) => set.within,
            Type::OneOf(one) => one.within,
            Type::Function(function) => function.within,
        }
    }

    pub fn array(meter: &Meter, fixed: Vec<Known>, rest: Known) -> Type {
        let mut within = Within::of(&fixed);
        // Here, `None` means that there are no further items, and not that their type is
        // unknown.
        if let Some(rest) = &rest {
            within.add(Some(rest), false);
        }
        meter.make(fixed.len(), within.depth);
        Type::Array(Arc::new(Array {
            fixed,
            rest,
            within,
            any: OnceLock::new(),
        }))
    }

    /// Creates the type of an object. The keys can be in any order, but must be distinct.
    pub fn object(
        meter: &Meter,
        mut fixed: Vec<(Value, Known)>,
        rest: Option<(Known, Known)>,
    ) -> Type {
        fixed.iter().for_each(|(key, _)| {
            meter.read(key);
        });
        if !fixed.is_sorted_by(|a, b| a.0 <= b.0) {
            meter.work(fixed.len() as u64 * 4);
            let among = fixed.len();
            fixed.iter().for_each(|(key, _)| {
                meter.find(key, among);
            });
            fixed.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let mut within = Within::of(fixed.iter().map(|(_, value)| value));
        if let Some((key, value)) = &rest {
            within.add(key.as_ref(), false);
            within.add(value.as_ref(), false);
        }
        meter.make(fixed.len(), within.depth);
        Type::Object(Arc::new(Object {
            fixed,
            rest,
            within,
            sides: OnceLock::new(),
        }))
    }

    /// Creates the type of a set. If `of` is `None`, it is the type of an empty set.
    pub fn set(meter: &Meter, of: Known) -> Type {
        let within = Within::of([&of]);
        meter.make(1, within.depth);
        Type::Set(Arc::new(Set { of, within }))
    }

    pub fn function(meter: &Meter, args: Vec<Known>, result: Known, more: Known) -> Type {
        let within = Within::of(args.iter().chain([&result]));
        meter.make(args.len(), within.depth);
        Type::Function(Arc::new(Function {
            args,
            result,
            more,
            within,
        }))
    }

    fn one_of(meter: &Meter, of: Vec<Type>) -> Type {
        let mut within = Within::default();
        of.iter().for_each(|one| within.add(Some(one), true));
        meter.make(of.len(), within.depth);
        Type::OneOf(Arc::new(OneOf {
            of,
            within,
            sides: OnceLock::new(),
            by_key: OnceLock::new(),
        }))
    }

    /// Creates the type of an object with these entries, and any other entries whose keys are
    /// strings.
    pub fn document(meter: &Meter, fixed: Vec<(Value, Known)>) -> Type {
        Type::object(meter, fixed, Some((Some(Type::String), Some(Type::Any))))
    }

    /// Returns the type of a constant value.
    pub fn of(meter: &Meter, value: &Value) -> Type {
        match value {
            Value(Repr::Null) => Type::Null,
            Value(Repr::Bool(_)) => Type::Boolean,
            Value(Repr::Number(_)) => Type::Number,
            Value(Repr::String(..) | Repr::Bytes(_)) => Type::String,
            Value(Repr::Array(_)) => {
                let items = value.items().unwrap_or_default().iter();
                Type::array(
                    meter,
                    items.map(|i| Some(Type::of(meter, i))).collect(),
                    None,
                )
            }
            Value(Repr::Set(_)) => {
                let items = value.items().unwrap_or_default().iter();
                let of = items.fold(None, |of, i| or(meter, of, Some(Type::of(meter, i))));
                Type::set(meter, of)
            }
            Value(Repr::Object(_)) => {
                let entries = value.pairs().unwrap_or_default().iter();
                let entry = |(key, value): &(Value, Value)| {
                    (
                        as_key(meter, key).into_owned(),
                        Some(Type::of(meter, value)),
                    )
                };
                Type::object(meter, entries.map(entry).collect(), None)
            }
        }
    }

    /// Returns whether this is the type of an empty array, object, or set.
    pub fn is_empty(&self) -> bool {
        match self {
            Type::Array(array) => array.fixed.is_empty() && array.rest.is_none(),
            Type::Object(object) => object.fixed.is_empty() && object.rest.is_none(),
            Type::Set(set) => set.of.is_none(),
            _ => false,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Type::Null => 0,
            Type::Boolean => 1,
            Type::Number => 2,
            Type::String => 3,
            Type::Array(_) => 4,
            Type::Object(_) => 5,
            Type::Set(_) => 6,
            Type::Any | Type::OneOf(_) => 7,
            Type::Function(_) => 8,
        }
    }
}

/// Returns the cached result, or calculates and caches it. Returns `None` if the meter has run
/// out during the calculation. Such a result can be wrong and must not be cached, because later
/// checks, including those of other callers' queries, use the same cache.
fn kept<'c, T>(meter: &Meter, cell: &'c OnceLock<T>, make: impl FnOnce() -> T) -> Option<&'c T> {
    if let Some(known) = cell.get() {
        return Some(known);
    }
    let made = make();
    (!meter.is_spent()).then(|| cell.get_or_init(|| made))
}

/// Returns whether OPA treats the type as unknown. A term with such a type isn't refused because
/// of its type, and gets the type of the term that it is compared with.
pub fn unknown(of: Option<&Type>) -> bool {
    of.is_none_or(|of| of.within().unknown)
}

/// Converts a key to its form in JSON, in which OPA compares keys. A set becomes an array, and the
/// keys of an object become strings.
pub fn as_key<'v>(meter: &Meter, key: &'v Value) -> Cow<'v, Value> {
    if is_scalar(key) || (meter.read(key) && is_as_json(key)) {
        return Cow::Borrowed(key);
    }
    // If the meter has run out, the check ends and doesn't use the result.
    if !meter.copy(key) {
        return Cow::Borrowed(key);
    }
    Cow::Owned(remade(key))
}

/// Returns whether a value stays the same when it is converted to JSON.
fn is_as_json(value: &Value) -> bool {
    match value {
        Value(Repr::Array(_)) => value.items().unwrap_or_default().iter().all(is_as_json),
        Value(Repr::Set(_)) => false,
        Value(Repr::Object(_)) => {
            let mut entries = value.pairs().unwrap_or_default().iter();
            entries.all(|(key, value)| {
                matches!(key, Value(Repr::String(..) | Repr::Bytes(_))) && is_as_json(value)
            })
        }
        _ => true,
    }
}

fn remade(key: &Value) -> Value {
    match key {
        Value(Repr::Array(_) | Repr::Set(_)) => {
            let items = key.items().unwrap_or_default().iter();
            Value::array(items.map(remade).collect())
        }
        Value(Repr::Object(_)) => {
            let entries = key.pairs().unwrap_or_default().iter();
            let entry = |(key, value): &(Value, Value)| {
                let key = match key {
                    Value(Repr::String(..) | Repr::Bytes(_)) => key.clone(),
                    key => Value::string(key.to_term()),
                };
                (key, remade(value))
            };
            Value::object(entries.map(entry).collect())
        }
        _ => key.clone(),
    }
}

/// Compares two types in OPA's order (`Compare`).
pub fn compare(meter: &Meter, a: Option<&Type>, b: Option<&Type>) -> Ordering {
    let (Some(a), Some(b)) = (a, b) else {
        return a.is_some().cmp(&b.is_some());
    };
    if !meter.work(1) {
        return Ordering::Equal;
    }
    let known = |a: &Known, b: &Known| compare(meter, a.as_ref(), b.as_ref());
    match (a, b) {
        (Type::Array(a), Type::Array(b)) => {
            if Arc::ptr_eq(a, b) {
                return Ordering::Equal;
            }
            known(&a.rest, &b.rest).then_with(|| {
                let items = a.fixed.iter().zip(&b.fixed).map(|(a, b)| known(a, b));
                first(items).then(a.fixed.len().cmp(&b.fixed.len()))
            })
        }
        (Type::Object(a), Type::Object(b)) => {
            if Arc::ptr_eq(a, b) {
                return Ordering::Equal;
            }
            let rest = match (&a.rest, &b.rest) {
                (Some(a), Some(b)) => known(&a.0, &b.0).then_with(|| known(&a.1, &b.1)),
                (a, b) => a.is_some().cmp(&b.is_some()),
            };
            rest.then_with(|| {
                let entries = a.fixed.iter().zip(&b.fixed);
                let entries = entries.map(|(a, b)| {
                    meter.work(a.0.comparing(&b.0));
                    a.0.cmp(&b.0).then_with(|| known(&a.1, &b.1))
                });
                first(entries).then(a.fixed.len().cmp(&b.fixed.len()))
            })
        }
        (Type::Set(a), Type::Set(b)) => known(&a.of, &b.of),
        (Type::OneOf(a), Type::OneOf(b)) => {
            if Arc::ptr_eq(a, b) {
                return Ordering::Equal;
            }
            let of = a.of.iter().zip(&b.of);
            first(of.map(|(a, b)| compare(meter, Some(a), Some(b))))
                .then(a.of.len().cmp(&b.of.len()))
        }
        (Type::Any, Type::OneOf(_)) => Ordering::Less,
        (Type::OneOf(_), Type::Any) => Ordering::Greater,
        (Type::Function(a), Type::Function(b)) => {
            let args = a.args.iter().zip(&b.args).map(|(a, b)| known(a, b));
            (a.args.len().cmp(&b.args.len()))
                .then_with(|| first(args))
                .then_with(|| known(&a.result, &b.result))
                .then_with(|| known(&a.more, &b.more))
        }
        (a, b) => a.rank().cmp(&b.rank()),
    }
}

fn first(mut orders: impl Iterator<Item = Ordering>) -> Ordering {
    orders
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Returns the union of two types (`Or`).
pub fn or(meter: &Meter, a: Known, b: Known) -> Known {
    let (a, b) = match (a, b) {
        (None, one) | (one, None) => return one,
        (Some(a), Some(b)) => (a, b),
    };
    Some(match (a, b) {
        (Type::Function(a), Type::Function(b)) => return either_function(meter, a, b),
        (Type::Function(_), _) | (_, Type::Function(_)) => return None,
        (Type::Any, _) | (_, Type::Any) => Type::Any,
        (Type::OneOf(a), Type::OneOf(b)) => {
            // The types of the shorter list are added to the longer one.
            let (mut to, from) = if a.of.len() < b.of.len() {
                (b, a)
            } else {
                (a, b)
            };
            if !Arc::ptr_eq(&to, &from) {
                from.of
                    .iter()
                    .for_each(|one| add(meter, &mut to, one.clone()));
            }
            Type::OneOf(to)
        }
        (Type::OneOf(mut to), one) | (one, Type::OneOf(mut to)) => {
            add(meter, &mut to, one);
            Type::OneOf(to)
        }
        (a, b) => match compare(meter, Some(&a), Some(&b)) {
            Ordering::Equal => a,
            Ordering::Less => Type::one_of(meter, vec![a, b]),
            Ordering::Greater => Type::one_of(meter, vec![b, a]),
        },
    })
}

/// Adds a type to a `OneOf`, unless the `OneOf` already contains it.
fn add(meter: &Meter, to: &mut Arc<OneOf>, one: Type) {
    let place = to
        .of
        .binary_search_by(|known| compare(meter, Some(known), Some(&one)));
    if let Err(at) = place {
        if Arc::get_mut(to).is_none() {
            meter.make(to.of.len(), 0);
        }
        // The types after the new one are moved with a single copy, so 64 of them count as one
        // part.
        meter.make(1 + (to.of.len() - at) / 64, 0);
        let to = Arc::make_mut(to);
        to.sides = OnceLock::new();
        to.by_key = OnceLock::new();
        to.within.add(Some(&one), true);
        meter.make(0, to.within.depth);
        to.of.insert(at, one);
    }
}

/// Returns the type of a function with two definitions.
fn either_function(meter: &Meter, a: Arc<Function>, b: Arc<Function>) -> Known {
    if a.args.len() != b.args.len() || a.more.is_some() != b.more.is_some() {
        return None;
    }
    // Definitions are added one after another, so usually there is no other reference to the
    // combined type, and its parts can be moved instead of copied.
    let parts = |of: Arc<Function>| match Arc::try_unwrap(of) {
        Ok(of) => (of.args, of.result, of.more),
        Err(of) => (of.args.clone(), of.result.clone(), of.more.clone()),
    };
    let ((args, result, more), (other_args, other_result, other_more)) = (parts(a), parts(b));
    let args = args.into_iter().zip(other_args);
    let args = args.map(|(a, b)| or(meter, a, b)).collect();
    let result = or(meter, result, other_result);
    let more = or(meter, more, other_more);
    Some(Type::function(meter, args, result, more))
}

/// Returns whether the type `a` contains the type `b`, as in OPA (`Contains`). A `OneOf` contains
/// only the exact types in its list.
fn holds(meter: &Meter, a: Option<&Type>, b: &Type) -> bool {
    match a {
        Some(Type::Any | Type::OneOf(_)) if matches!(b, Type::Function(_)) => false,
        Some(Type::Any) => true,
        Some(Type::OneOf(one)) => {
            let place = one
                .of
                .binary_search_by(|t| compare(meter, Some(t), Some(b)));
            place.is_ok()
        }
        a => compare(meter, a, Some(b)).is_eq(),
    }
}

impl Array {
    fn at(&self, index: usize) -> Option<&Type> {
        self.fixed.get(index).unwrap_or(&self.rest).as_ref()
    }

    /// Returns the union of the types of all items.
    fn any(&self, meter: &Meter) -> Known {
        let any = || {
            meter.work(self.fixed.len() as u64);
            let items = self.fixed.iter().chain([&self.rest]).cloned();
            items.fold(None, |all, one| or(meter, all, one))
        };
        if self.fixed.len() <= FEW {
            return any();
        }
        let known = kept(meter, &self.any, || Box::new(any()));
        known.and_then(|known| (**known).clone())
    }
}

impl Object {
    /// Returns the type of the value with this key, which must be in the form that [`as_key`]
    /// returns.
    fn at(&self, meter: &Meter, key: &Value) -> Option<&Type> {
        meter.find(key, self.fixed.len());
        if let Ok(at) = self.fixed.binary_search_by(|(k, _)| k.cmp(key)) {
            return self.fixed[at].1.as_ref();
        }
        let (rest, value) = self.rest.as_ref()?;
        holds(meter, rest.as_ref(), &Type::of(meter, key)).then_some(value.as_ref()?)
    }

    fn rest_value(&self) -> Option<&Type> {
        self.rest.as_ref()?.1.as_ref()
    }

    /// Returns the union of the types of all keys, and that of all values.
    fn sides(&self, meter: &Meter) -> (Known, Known) {
        let sides = || {
            let mut sides = (None, None);
            for (key, value) in &self.fixed {
                meter.work(1);
                sides.0 = or(meter, sides.0, Some(Type::of(meter, key)));
                sides.1 = or(meter, sides.1, value.clone());
            }
            let (key, value) = self.rest.clone().unwrap_or_default();
            (or(meter, sides.0, key), or(meter, sides.1, value))
        };
        if self.fixed.len() <= FEW {
            return sides();
        }
        let known = kept(meter, &self.sides, || Box::new(sides()));
        known.map(|known| (**known).clone()).unwrap_or_default()
    }
}

impl OneOf {
    /// Returns the union of the types of all keys, and that of all values, over all types of this
    /// `OneOf`.
    fn sides(&self, meter: &Meter) -> (Known, Known) {
        let sides = || {
            let either = |side: fn(&Meter, &Type) -> Known| {
                let sides = self.of.iter().map(|one| side(meter, one));
                sides.fold(None, |all, one| or(meter, all, one))
            };
            (either(keys), either(values))
        };
        if self.of.len() <= FEW {
            return sides();
        }
        let known = kept(meter, &self.sides, || Box::new(sides()));
        known.map(|known| (**known).clone()).unwrap_or_default()
    }

    /// Returns the union of the types that a key selects in each type of this `OneOf`.
    fn at(&self, meter: &Meter, key: &Value) -> Known {
        let find = |all, one: &Type| or(meter, all, select(meter, one, key));
        if self.of.len() <= FEW {
            return self.of.iter().fold(None, find);
        }
        let known = kept(meter, &self.by_key, || {
            let (mut by_key, mut open) = (HashMap::<Value, Vec<usize>>::new(), Vec::new());
            for (at, one) in self.of.iter().enumerate() {
                match one {
                    Type::Object(object) if object.rest.is_none() => {
                        meter.make(object.fixed.len() * 2, 0);
                        for (key, _) in &object.fixed {
                            meter.read(key);
                            by_key.entry(key.clone()).or_default().push(at);
                        }
                    }
                    _ => open.push(at),
                }
            }
            Box::new((by_key, open))
        });
        let (by_key, open) = &**known?;
        meter.read(key);
        let found = by_key.get(key).into_iter().flatten();
        found
            .chain(open)
            .fold(None, |all, at| find(all, &self.of[*at]))
    }
}

/// Returns the type that a key selects in a value of type `a` (`Select`). Returns `None` if
/// the key can't occur, the selected type is unknown, or the meter has run out.
pub fn select(meter: &Meter, a: &Type, key: &Value) -> Known {
    if !meter.work(1) {
        return None;
    }
    match a {
        Type::Array(array) => match key {
            // As in OPA, `1.0` and `1e0` aren't valid indexes of an array.
            Value(Repr::Number(crate::number::Number(crate::number::Digits::Int(at)))) => {
                array.at(usize::try_from(*at).ok()?).cloned()
            }
            _ => None,
        },
        Type::Object(object) => object.at(meter, key).cloned(),
        Type::Set(set) => {
            let one = Type::of(meter, key);
            let holds = holds(meter, set.of.as_ref(), &one);
            holds.then_some(one)
        }
        Type::Any => Some(Type::Any),
        Type::OneOf(one) => one.at(meter, key),
        _ => None,
    }
}

/// Returns the type of the keys of a value (`Keys`), or `None` if no key type is known.
/// This includes empty objects and sets, and values that can't be iterated over.
pub fn keys(meter: &Meter, a: &Type) -> Known {
    meter.work(1);
    match a {
        Type::Array(_) => Some(Type::Number),
        Type::Object(object) => object.sides(meter).0,
        Type::Set(set) => set.of.clone(),
        Type::Any => Some(Type::Any),
        Type::OneOf(one) => one.sides(meter).0,
        _ => None,
    }
}

/// Returns the type of the items, members, or values in a value of type `a` (`Values`). Returns
/// `None` if the value contains nothing or the type of its contents is unknown.
pub fn values(meter: &Meter, a: &Type) -> Known {
    meter.work(1);
    match a {
        Type::Array(array) => array.any(meter),
        Type::Object(object) => object.sides(meter).1,
        Type::Set(set) => set.of.clone(),
        Type::Any => Some(Type::Any),
        Type::OneOf(one) => one.sides(meter).1,
        _ => None,
    }
}

/// Returns whether a value of one type can be equal to a value of the other (`unifies`).
///
/// OPA checks each pair of types in both directions, with the same result. This function checks
/// each pair only once, because the work would otherwise double with each level of nesting.
pub fn unifies(meter: &Meter, a: Option<&Type>, b: Option<&Type>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    if !meter.work(1) {
        return false;
    }
    let known = |a: &Known, b: &Known| unifies(meter, a.as_ref(), b.as_ref());
    match (a, b) {
        (Type::Any, other) | (other, Type::Any) => !matches!(other, Type::Function(_)),
        (Type::OneOf(one), other) | (other, Type::OneOf(one)) => {
            if let Type::OneOf(two) = other
                && Arc::ptr_eq(one, two)
                && !one.within.holes
            {
                return true;
            }
            let may = |one: &Type| unifies(meter, Some(one), Some(other));
            !matches!(other, Type::Function(_)) && one.of.iter().any(may)
        }
        (Type::Array(a), Type::Array(b)) => {
            if Arc::ptr_eq(a, b) && !a.within.holes {
                return true;
            }
            let mut fixed = 0..a.fixed.len().max(b.fixed.len());
            fixed.all(|at| unifies(meter, a.at(at), b.at(at)))
                && (a.rest.is_none() || b.rest.is_none() || known(&a.rest, &b.rest))
        }
        (Type::Object(a), Type::Object(b)) => {
            (Arc::ptr_eq(a, b) && !a.within.holes) || unify_objects(meter, a, b)
        }
        (Type::Set(a), Type::Set(b)) => {
            // The type of an empty set unifies with that of every set.
            a.of.is_none() || b.of.is_none() || known(&a.of, &b.of)
        }
        (Type::Function(a), Type::Function(b)) => {
            a.args.len() == b.args.len() && a.args.iter().zip(&b.args).all(|(a, b)| known(a, b))
        }
        (a, b) => a.rank() == b.rank(),
    }
}

fn unify_objects(meter: &Meter, a: &Object, b: &Object) -> bool {
    // An entry for which the other object has no type is allowed if one of the two objects can
    // have further entries.
    let open = a.rest_value().is_some() || b.rest_value().is_some();
    let fits = |of: &Object, in_: &Object, again: bool| {
        of.fixed.iter().all(|(key, value)| {
            meter.find(key, if again { in_.fixed.len() } else { 0 });
            if again && in_.fixed.binary_search_by(|(k, _)| k.cmp(key)).is_ok() {
                return true;
            }
            match in_.at(meter, key) {
                None => open,
                other => unifies(meter, value.as_ref(), other),
            }
        })
    };
    // The second call can skip the keys that both objects have, unless a nested type is unknown:
    // an entry with an unknown type counts as missing, so the result can depend on the direction.
    let holes = a.within.holes || b.within.holes;
    fits(a, b, false)
        && fits(b, a, !holes)
        && (a.rest_value().is_none()
            || b.rest_value().is_none()
            || unifies(meter, a.rest_value(), b.rest_value()))
}
