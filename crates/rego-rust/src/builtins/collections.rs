//! Comparison, aggregates, arrays, sets, objects and types.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/aggregates>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/object>

use super::{Context, Failure, Out, array, list, object, set, whole, wrong};
use crate::error::{EvalCode, Fault};
use crate::number::{self, Number};
use crate::plan::Op;
use crate::value::{Repr, Value};
use std::cmp::Ordering;

/// The evaluator compares by itself; this is for a `with` that names one.
fn compared(context: &mut Context, op: Op, args: &[Value]) -> Out {
    context.tick(op.steps(&args[0], &args[1]))?;
    Ok(context.holds(op, &args[0], &args[1])?.into())
}

pub fn equal(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Eq, args)
}
pub fn neq(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Ne, args)
}
pub fn lt(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Lt, args)
}
pub fn lte(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Le, args)
}
pub fn gt(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Gt, args)
}
pub fn gte(context: &mut Context, args: &[Value]) -> Out {
    compared(context, Op::Ge, args)
}

pub fn count(_: &mut Context, args: &[Value]) -> Out {
    let count = match &args[0] {
        Value(Repr::String(text, _)) => text.chars().count(),
        Value(Repr::Object(_)) => object(args, 0)?.len(),
        Value(Repr::Array(_)) | Value(Repr::Set(_)) => list(args, 0)?.len(),
        other => {
            return Err(wrong(0, "one of {array, object, set, string}", other));
        }
    };
    Ok(Value(Repr::Number(count.into())))
}

fn numbers(args: &[Value]) -> Result<Vec<&Number>, Failure> {
    list(args, 0)?
        .iter()
        .map(|item| match item {
            Value(Repr::Number(n)) => Ok(n),
            other => {
                let (all, one) = (args[0].type_name(), other.type_name());
                let message =
                    format!("operand 1 must be {all} of numbers but got {all} containing {one}");
                Err(Failure::Type(message))
            }
        })
        .collect()
}

pub fn sum(context: &mut Context, args: &[Value]) -> Out {
    let sum = number::sum(&numbers(args)?, |steps| context.tick(steps))?;
    Ok(Value(Repr::Number(sum)))
}

pub fn product(context: &mut Context, args: &[Value]) -> Out {
    let product = number::product(&numbers(args)?, |steps| context.tick(steps))?;
    Ok(Value(Repr::Number(product)))
}

/// The steps to count before each of these is looked for among so many: one,
/// and more for a long one.
pub fn finding<'v>(items: impl IntoIterator<Item = &'v Value>, among: usize) -> u64 {
    let each = items.into_iter().map(|item| 1 + item.finding(among));
    each.fold(0, u64::saturating_add)
}

/// The one that no other is beyond. Of equal numbers the last is the greatest, and
/// the last the least too.
fn outermost(context: &mut Context, items: &[Value], before: Ordering) -> Out {
    let (mut best, others) = items.split_first().ok_or(Failure::Nothing)?;
    for item in others {
        let order = context.compare(best, item)?;
        if order == before || order == Ordering::Equal {
            best = item;
        }
    }
    Ok(best.clone())
}

pub fn max(context: &mut Context, args: &[Value]) -> Out {
    let items = list(args, 0)?;
    context.tick(finding(items, 1))?;
    outermost(context, items, Ordering::Less)
}

pub fn min(context: &mut Context, args: &[Value]) -> Out {
    let items = list(args, 0)?;
    context.tick(finding(items, 1))?;
    outermost(context, items, Ordering::Greater)
}

pub fn sort(context: &mut Context, args: &[Value]) -> Out {
    let mut items = list(args, 0)?.to_vec();
    context.tick(items.len() as u64)?;
    context.tick(Value::sorting(items.iter()))?;
    context.sort(&mut items, |item| item)?;
    Ok(Value::array(items))
}

pub fn and(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = (set(args, 0)?, set(args, 1)?);
    // Of two equal numbers OPA keeps the smaller set's.
    let (few, many, among) = if a.len() > b.len() {
        (b, &args[0], a.len())
    } else {
        (a, &args[1], b.len())
    };
    context.tick(finding(few, among))?;
    let mut both = Vec::new();
    for item in few {
        if context.find(many, item)?.is_some() {
            both.push(item.clone());
        }
    }
    Ok(Value::set(both))
}

pub fn or(context: &mut Context, args: &[Value]) -> Out {
    let (a, b) = (set(args, 0)?, set(args, 1)?);
    context.tick(finding(a.iter().chain(b), a.len() + b.len()))?;
    Ok(context.set(a.iter().chain(b).cloned().collect())?)
}

/// The members of each set in a set of sets.
fn sets(args: &[Value]) -> Result<Vec<&Value>, Failure> {
    set(args, 0)?
        .iter()
        .map(|item| match item {
            Value(Repr::Set(_)) => Ok(item),
            other => {
                let one = other.type_name();
                let message = format!("operand 1 must be set of sets but got set containing {one}");
                Err(Failure::Type(message))
            }
        })
        .collect()
}

pub fn union(context: &mut Context, args: &[Value]) -> Out {
    let sets = sets(args)?;
    let count: usize = sets.iter().filter_map(|s| s.items()).map(<[_]>::len).sum();
    context.tick(count as u64)?;
    context.room(count * 24)?;
    let items = sets.iter().filter_map(|s| s.items()).flatten();
    context.tick(finding(items.clone(), count))?;
    Ok(context.set(items.cloned().collect())?)
}

pub fn intersection(context: &mut Context, args: &[Value]) -> Out {
    let sets = sets(args)?;
    let Some((first, others)) = sets.split_first() else {
        return Ok(Value::set(Vec::new()));
    };
    let mut shared = (*first).clone();
    for other in others {
        shared = and(context, &[shared, (*other).clone()])?;
    }
    Ok(shared)
}

/// `x in xs`: false, and not undefined, when `xs` has no members.
pub fn member(context: &mut Context, args: &[Value]) -> Out {
    let found = match &args[1] {
        Value(Repr::Set(_)) => context.is_among(&args[1], &args[0])?,
        Value(Repr::Array(_)) => {
            let items = array(args, 1)?;
            context.tick(items.len() as u64)?;
            context.is_among(&args[1], &args[0])?
        }
        Value(Repr::Object(_)) => {
            let entries = object(args, 1)?;
            context.tick(entries.len() as u64)?;
            context.is_among(&args[1], &args[0])?
        }
        _ => false,
    };
    Ok(found.into())
}

/// `k, v in xs`
pub fn member_pair(context: &mut Context, args: &[Value]) -> Out {
    context.tick(args[0].finding(args[2].count()))?;
    context.tick(args[1].reading())?;
    Ok(match context.find(&args[2], &args[0])? {
        Some(there) => context.same(there, &args[1])?.into(),
        None => false.into(),
    })
}

pub fn array_concat(_: &mut Context, args: &[Value]) -> Out {
    let (a, b) = (array(args, 0)?, array(args, 1)?);
    Ok(Value::array(a.iter().chain(b).cloned().collect()))
}

/// One level: what an array in the array holds takes its place.
pub fn array_flatten(context: &mut Context, args: &[Value]) -> Out {
    let mut out = Vec::new();
    for item in array(args, 0)? {
        match item {
            Value(Repr::Array(_)) => {
                let items = item.items().unwrap_or_default();
                context.tick(items.len() as u64)?;
                context.room((out.len() + items.len()) * 24)?;
                out.extend_from_slice(items);
            }
            other => out.push(other.clone()),
        }
    }
    Ok(Value::array(out))
}

pub fn array_reverse(_: &mut Context, args: &[Value]) -> Out {
    Ok(Value::array(
        array(args, 0)?.iter().rev().cloned().collect(),
    ))
}

/// Ends outside the array are its own ends.
pub fn array_slice(_: &mut Context, args: &[Value]) -> Out {
    let items = array(args, 0)?;
    let end = |at: usize| -> Result<usize, Failure> {
        let place = whole(args, at)?.max(0);
        Ok(usize::try_from(place)
            .unwrap_or(usize::MAX)
            .min(items.len()))
    };
    let (from, to) = (end(1)?, end(2)?);
    Ok(Value::array(items[from.min(to)..to].to_vec()))
}

/// The key may be an array: a path into the object.
pub fn object_get(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let path = match &args[1] {
        Value(Repr::Array(_)) => array(args, 1)?,
        key => std::slice::from_ref(key),
    };
    let mut found = &args[0];
    for key in path {
        context.tick(key.finding(found.count()))?;
        match context.find(found, key)? {
            Some(below) => found = below,
            None => return Ok(args[2].clone()),
        }
    }
    Ok(found.clone())
}

pub fn object_keys(_: &mut Context, args: &[Value]) -> Out {
    let keys = object(args, 0)?.iter().map(|(key, _)| key.clone());
    Ok(Value::set(keys.collect()))
}

/// The entries whose key the second argument names, or those it does not.
fn chosen(context: &mut Context, args: &[Value], keep: bool) -> Out {
    let entries = object(args, 0)?;
    let named: Value = match &args[1] {
        Value(Repr::Array(_)) => {
            let keys = array(args, 1)?;
            context.tick(Value::sorting(keys.iter()))?;
            context.set(keys.to_vec())?
        }
        Value(Repr::Set(_)) | Value(Repr::Object(_)) => args[1].clone(),
        other => return Err(wrong(1, "one of {object, set, array}", other)),
    };
    let keys = entries.iter().map(|(key, _)| key);
    context.tick(finding(keys, named.count()))?;
    let mut kept = Vec::new();
    for entry in entries {
        if context.find(&named, &entry.0)?.is_some() == keep {
            kept.push(entry.clone());
        }
    }
    Ok(Value::object(kept))
}

pub fn object_remove(context: &mut Context, args: &[Value]) -> Out {
    chosen(context, args, false)
}

pub fn object_filter(context: &mut Context, args: &[Value]) -> Out {
    chosen(context, args, true)
}

pub fn object_subset(context: &mut Context, args: &[Value]) -> Out {
    match (&args[0], &args[1]) {
        (Value(Repr::Object(_)), Value(Repr::Object(_)))
        | (Value(Repr::Set(_)) | Value(Repr::Array(_)), Value(Repr::Set(_)))
        | (Value(Repr::Array(_)), Value(Repr::Array(_))) => {
            Ok(subset(context, &args[0], &args[1])?.into())
        }
        _ => Err(Failure::Type(
            "both arguments object.subset must be of the same type or array and set".into(),
        )),
    }
}

fn subset(context: &mut Context, all: &Value, part: &Value) -> Result<bool, Failure> {
    let (items, wanted) = (
        all.items().unwrap_or_default(),
        part.items().unwrap_or_default(),
    );
    Ok(match (all, part) {
        (Value(Repr::Object(_)), Value(Repr::Object(_))) => {
            for (key, value) in part.pairs().unwrap_or_default() {
                context.tick(1 + key.finding(all.count()))?;
                let Some(other) = context.find(all, key)? else {
                    return Ok(false);
                };
                if !subset(context, other, value)? {
                    return Ok(false);
                }
            }
            true
        }
        (Value(Repr::Set(_)), Value(Repr::Set(_))) => {
            context.tick(finding(wanted, items.len()))?;
            for item in wanted {
                if context.find(all, item)?.is_none() {
                    return Ok(false);
                }
            }
            true
        }
        // The part has to be there in one piece.
        (Value(Repr::Array(_)), Value(Repr::Array(_))) => {
            context.tick((items.len() * wanted.len()) as u64)?;
            context.tick(part.reading().saturating_mul(items.len() as u64))?;
            wanted.is_empty() || runs(context, items, wanted)?
        }
        (Value(Repr::Array(_)), Value(Repr::Set(_))) => {
            context.tick((items.len() * wanted.len()) as u64)?;
            context.tick(part.reading().saturating_mul(items.len() as u64))?;
            // As in OPA, an empty array holds no set, not even `set()`.
            for item in wanted {
                if !context.is_among(all, item)? {
                    return Ok(false);
                }
            }
            !items.is_empty()
        }
        _ => {
            context.tick(all.equating(part))?;
            context.same(all, part)?
        }
    })
}

/// Whether the wanted ones are there one after another.
fn runs(context: &mut Context, items: &[Value], wanted: &[Value]) -> Result<bool, Failure> {
    for run in items.windows(wanted.len()) {
        let mut pairs = run.iter().zip(wanted);
        let same = loop {
            let Some((item, one)) = pairs.next() else {
                break true;
            };
            context.pulse(1)?;
            if !context.same(item, one)? {
                break false;
            }
        };
        if same {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `b` over `a`: objects both have are joined in the same way. Of two keys that
/// are equal numbers `first` keeps `a`'s, as `object.union` does.
fn over(context: &mut Context, a: &Value, b: &Value, first: bool) -> Out {
    let (Some(left), Some(right)) = (a.pairs(), b.pairs()) else {
        return Ok(b.clone());
    };
    let count = left.len() + right.len();
    context.tick(count as u64)?;
    context.grow(count as u64 * 48)?;
    let keys = left.iter().chain(right).map(|(key, _)| key);
    context.tick(finding(keys, count))?;
    let mut out = Vec::with_capacity(count);
    for entry in left {
        if context.find(b, &entry.0)?.is_none() {
            out.push(entry.clone());
        }
    }
    for (key, value) in right {
        out.push(match left.binary_search_by(|(k, _)| k.cmp(key)) {
            Ok(at) => {
                let (before, under) = &left[at];
                let key = if first { before } else { key };
                (key.clone(), over(context, under, value, first)?)
            }
            Err(_) => (key.clone(), value.clone()),
        });
    }
    Ok(context.object(out)?)
}

pub fn object_union(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    object(args, 1)?;
    over(context, &args[0], &args[1], true)
}

pub fn object_union_n(context: &mut Context, args: &[Value]) -> Out {
    let mut out = Value::object(Vec::new());
    for item in array(args, 0)? {
        if item.pairs().is_none() {
            let one = item.type_name();
            let message =
                format!("operand 1 must be array of objects but got array containing {one}");
            return Err(Failure::Type(message));
        }
        out = over(context, &out, item, false)?;
    }
    Ok(out)
}

pub fn is_array(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Array(_))).into())
}
pub fn is_boolean(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Bool(_))).into())
}
pub fn is_null(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Null)).into())
}
pub fn is_number(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Number(_))).into())
}
pub fn is_object(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Object(_))).into())
}
pub fn is_set(_: &mut Context, args: &[Value]) -> Out {
    Ok(matches!(args[0], Value(Repr::Set(_))).into())
}
pub fn is_string(_: &mut Context, args: &[Value]) -> Out {
    Ok(args[0].as_bytes().is_some().into())
}

pub fn type_name(_: &mut Context, args: &[Value]) -> Out {
    Ok(args[0].type_name().into())
}

/// OPA adds a note to its trace; here there is none to add to.
pub fn trace(_: &mut Context, args: &[Value]) -> Out {
    super::raw::bytes(args, 0)?;
    Ok(true.into())
}

/// The evaluator goes through `walk`'s values itself.
pub fn walk(_: &mut Context, _: &[Value]) -> Out {
    Err(Fault::new(
        EvalCode::Internal,
        "walk cannot take another function's place",
    )
    .into())
}
