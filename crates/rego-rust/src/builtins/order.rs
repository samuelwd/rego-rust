//! Comparisons, sorting, and searches that can be stopped while they run.
//!
//! The caller counts the steps before the work begins, so these functions count
//! none, except where they say so. If nothing can stop the evaluation, each
//! function does its work in one piece.

use super::{Context, TURN};
use crate::error::Fault;
use crate::plan::Op;
use crate::stack::with_room;
use crate::value::{Repr, Source, Value};
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

impl Context {
    /// Returns whether work of so many steps must check for a stop while it
    /// runs.
    #[inline]
    pub fn is_long(&self, steps: u64) -> bool {
        steps > TURN && self.is_watched()
    }

    /// Returns `a.cmp(b)`.
    pub fn compare(&mut self, a: &Value, b: &Value) -> Result<Ordering, Fault> {
        if !self.is_watched() {
            return Ok(a.cmp(b));
        }
        let work = a.comparing(b);
        self.pulse(1 + work)?;
        if work <= TURN {
            return Ok(a.cmp(b));
        }
        with_room(|| self.members_compared(a, b))
    }

    fn members_compared(&mut self, a: &Value, b: &Value) -> Result<Ordering, Fault> {
        if let (Some(left), Some(right)) = (a.pairs(), b.pairs()) {
            for (one, other) in left.iter().zip(right) {
                let keys = self.compare(&one.0, &other.0)?;
                let order = match keys {
                    Ordering::Equal => self.compare(&one.1, &other.1)?,
                    keys => keys,
                };
                if order != Ordering::Equal {
                    return Ok(order);
                }
            }
            return Ok(left.len().cmp(&right.len()));
        }
        // Comparing values of different types takes no steps, so such values
        // don't get here.
        let (Some(left), Some(right)) = (a.items(), b.items()) else {
            return Ok(a.cmp(b));
        };
        for (one, other) in left.iter().zip(right) {
            let order = self.compare(one, other)?;
            if order != Ordering::Equal {
                return Ok(order);
            }
        }
        Ok(left.len().cmp(&right.len()))
    }

    /// Returns `a == b`.
    pub fn same(&mut self, a: &Value, b: &Value) -> Result<bool, Fault> {
        let work = a.equating(b);
        if self.is_long(work) {
            return Ok(self.compare(a, b)? == Ordering::Equal);
        }
        self.pulse(work)?;
        Ok(a == b)
    }

    /// Does the same as `value.hash(into)`.
    pub fn hash(&mut self, value: &Value, into: &mut impl Hasher) -> Result<(), Fault> {
        let work = value.reading();
        self.pulse(1 + work)?;
        if !self.is_long(work) {
            value.hash(into);
            return Ok(());
        }
        with_room(|| {
            let (items, entries) = (value.items(), value.pairs());
            if items.is_none() && entries.is_none() {
                value.hash(into);
                return Ok(());
            }
            value.hash_start(into);
            for item in items.unwrap_or_default() {
                self.hash(item, into)?;
            }
            for (key, value) in entries.unwrap_or_default() {
                self.hash(key, into)?;
                self.hash(value, into)?;
            }
            Ok(())
        })
    }

    /// Returns `op.holds(a, b)`.
    pub fn holds(&mut self, op: Op, a: &Value, b: &Value) -> Result<bool, Fault> {
        let work = op.steps(a, b);
        if !self.is_long(work) {
            self.pulse(work)?;
            return Ok(op.holds(a, b));
        }
        Ok(op.fits(self.compare(a, b)?))
    }

    /// Returns `value.step(key, from)`, and counts the steps for it.
    #[inline]
    pub fn step<'v>(
        &mut self,
        value: &'v Value,
        key: &'v Value,
        from: Source,
    ) -> Result<Option<&'v Value>, Fault> {
        let work = key.finding(value.count());
        self.tick(work)?;
        // [`Value::step`] treats a number as a key of the data differently, and
        // `find` doesn't.
        if !self.is_long(work) || matches!(key, Value(Repr::Number(_))) {
            return Ok(value.step(key, from));
        }
        let found = self.find(value, key)?;
        // For a set, the result is the key as the reference writes it.
        Ok(match value {
            Value(Repr::Set(_)) => found.map(|_| key),
            Value(Repr::Array(_)) => value.step(key, from),
            _ => found,
        })
    }

    /// Returns `value.get(key)`.
    pub fn find<'v>(&mut self, value: &'v Value, key: &Value) -> Result<Option<&'v Value>, Fault> {
        let work = key.finding(value.count());
        if !self.is_long(work) || matches!(value, Value(Repr::Array(_))) {
            self.pulse(work)?;
            return Ok(value.get(key));
        }
        let (mut from, mut to) = (0, value.count());
        let (items, entries) = (value.items(), value.pairs());
        while from < to {
            let middle = from.midpoint(to);
            let (name, found) = match (items, entries) {
                (Some(items), _) => (&items[middle], &items[middle]),
                (_, Some(entries)) => (&entries[middle].0, &entries[middle].1),
                _ => return Ok(None),
            };
            match self.compare(name, key)? {
                Ordering::Less => from = middle + 1,
                Ordering::Greater => to = middle,
                Ordering::Equal => return Ok(Some(found)),
            }
        }
        Ok(None)
    }

    /// Returns whether an array or a set contains the value, or whether an
    /// object has it as the value of an entry.
    pub fn is_among(&mut self, list: &Value, wanted: &Value) -> Result<bool, Fault> {
        if let Value(Repr::Set(_)) = list {
            return Ok(self.find(list, wanted)?.is_some());
        }
        let (items, entries) = (
            list.items().unwrap_or_default(),
            list.pairs().unwrap_or_default(),
        );
        for member in items.iter().chain(entries.iter().map(|(_, value)| value)) {
            self.pulse(1)?;
            if self.same(member, wanted)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Sorts a list by the values that `key` returns. Equal items keep their order.
    pub fn sort<T>(
        &mut self,
        list: &mut Vec<T>,
        key: impl Fn(&T) -> &Value + Copy,
    ) -> Result<(), Fault> {
        let work = list.len() as u64;
        if !self.is_watched() || !self.is_long(work + Value::sorting(list.iter().map(key))) {
            self.pulse(work)?;
            list.sort_by(|a, b| key(a).cmp(key(b)));
            return Ok(());
        }
        if list.len() < 2 {
            return Ok(());
        }
        // A merge sort: each half is sorted in the same way.
        let mut second = list.split_off(list.len() / 2);
        self.sort(list, key)?;
        self.sort(&mut second, key)?;
        let mut out = Vec::with_capacity(list.len() + second.len());
        let mut left = std::mem::take(list).into_iter().peekable();
        let mut right = second.into_iter().peekable();
        while let (Some(a), Some(b)) = (left.peek(), right.peek()) {
            let next = match self.compare(key(a), key(b))? {
                Ordering::Greater => &mut right,
                _ => &mut left,
            };
            out.extend(next.next());
        }
        out.extend(left.chain(right));
        *list = out;
        Ok(())
    }

    /// Returns `Value::set(list)`.
    pub fn set(&mut self, mut list: Vec<Value>) -> Result<Value, Fault> {
        if !self.is_watched() || !self.is_long(list.len() as u64 + Value::sorting(list.iter())) {
            self.pulse(list.len() as u64)?;
            return Ok(Value::set(list));
        }
        self.sort(&mut list, |item| item)?;
        let mut out: Vec<Value> = Vec::with_capacity(list.len());
        for item in list {
            if let Some(last) = out.last()
                && self.compare(last, &item)? == Ordering::Equal
            {
                continue;
            }
            out.push(item);
        }
        Ok(Value::set_in_order(out))
    }

    /// Returns `Value::object(list)`.
    pub fn object(&mut self, mut list: Vec<(Value, Value)>) -> Result<Value, Fault> {
        let keys = list.iter().map(|(key, _)| key);
        if !self.is_watched() || !self.is_long(list.len() as u64 + Value::sorting(keys)) {
            self.pulse(list.len() as u64)?;
            return Ok(Value::object(list));
        }
        self.sort(&mut list, |(key, _)| key)?;
        let mut out: Vec<(Value, Value)> = Vec::with_capacity(list.len());
        for (key, value) in list {
            if let Some(last) = out.last_mut()
                && self.compare(&last.0, &key)? == Ordering::Equal
            {
                last.1 = value;
                continue;
            }
            out.push((key, value));
        }
        Ok(Value::object_in_order(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::kept::Exact;
    use crate::json;
    use crate::{Cancel, EvalCode, Options};
    use std::hash::DefaultHasher;
    use std::sync::Arc;

    fn context(cancel: &Cancel) -> Context {
        let options = Options::default().with_cancel(cancel.clone());
        Context::new(&options, Arc::default())
    }

    /// Returns unsorted numbers, some of them equal but written in two ways.
    fn mixed(count: i64) -> Vec<Value> {
        let number = |n: i64| {
            let text = if n % 3 == 0 { ".0" } else { "" };
            crate::json::parse(&format!("{}{text}", n * 7919 % (count / 2))).expect("a number")
        };
        (0..count).map(number).collect()
    }

    /// Returns nested arrays that each contain the next one twice. The value is far
    /// larger than the memory it takes.
    fn doubled(levels: usize, last: i64) -> Value {
        (0..levels).fold(Value::int(last), |v, _| Value::array(vec![v.clone(), v]))
    }

    #[test]
    fn it_gives_what_the_short_way_gives() {
        let mut watched = context(&Cancel::new());
        let list = mixed(50_000);
        let written = |v: &Value| v.to_string();

        let mut sorted = list.clone();
        watched.sort(&mut sorted, |item| item).expect("time");
        let mut wanted = list.clone();
        wanted.sort();
        assert_eq!(
            written(&Value::array(sorted)),
            written(&Value::array(wanted))
        );

        let set = watched.set(list.clone()).expect("time");
        assert_eq!(written(&set), written(&Value::set(list.clone())));

        let entries: Vec<_> = list.iter().cloned().zip((0..).map(Value::int)).collect();
        let object = watched.object(entries.clone()).expect("time");
        assert_eq!(written(&object), written(&Value::object(entries)));
    }

    #[test]
    fn large_values_compare_as_they_do_at_once() {
        let mut watched = context(&Cancel::new());
        let (a, b, c) = (doubled(20, 1), doubled(20, 1), doubled(20, 2));
        assert!(watched.is_long(a.comparing(&b)));
        assert!(watched.same(&a, &b).expect("time"));
        assert!(!watched.same(&a, &c).expect("time"));
        assert!(watched.holds(Op::Lt, &a, &c).expect("time"));
        assert!(watched.holds(Op::Le, &a, &b).expect("time"));
        assert!(!watched.holds(Op::Gt, &a, &c).expect("time"));
        let set = Value::set(vec![a.clone(), c.clone()]);
        assert!(watched.find(&set, &c).expect("time").is_some());
        assert!(watched.find(&set, &doubled(20, 3)).expect("time").is_none());
        let object = Value::object(vec![(c, 7.into()), (a.clone(), 8.into())]);
        assert_eq!(watched.find(&object, &b).expect("time"), Some(&8.into()));
        // Hashing in parts must give the same hash as hashing the whole value.
        for value in [&a, &b, &set, &object] {
            let (mut whole, mut turns) = (DefaultHasher::new(), DefaultHasher::new());
            value.hash(&mut whole);
            watched.hash(value, &mut turns).expect("time");
            assert_eq!(whole.finish(), turns.finish());
        }
        let (one, point) = (json::parse("1").unwrap(), json::parse("1.0").unwrap());
        let long = |last: &Value| {
            let all = Value::array(vec![doubled(20, 1), last.clone()]);
            Value::object(vec![("a".into(), all)])
        };
        assert!(watched.same(&long(&one), &long(&point)).expect("time"));
        assert!(!Exact::same(&mut watched, &long(&one), &long(&point)).expect("time"));
        assert!(Exact::same(&mut watched, &long(&point), &long(&point)).expect("time"));
    }

    #[test]
    fn each_ends_when_it_is_told_to() {
        let cancel = Cancel::new();
        cancel.cancel();
        let mut told = context(&cancel);
        // Without a stop, comparing these values would take years.
        let (a, b) = (doubled(60, 1), doubled(60, 1));
        let ended = |result: Result<bool, Fault>| {
            assert_eq!(result.expect_err("an end").code, EvalCode::Cancelled);
        };
        ended(told.same(&a, &b));
        ended(told.holds(Op::Lt, &a, &b));
        ended(told.set(vec![a.clone(), b.clone()]).map(|_| true));
        ended(
            told.object(vec![(a.clone(), 1.into()), (b.clone(), 1.into())])
                .map(|_| true),
        );
        ended(told.find(&Value::set(vec![a.clone()]), &b).map(|_| true));
        ended(told.set(mixed(50_000)).map(|_| true));
        ended(told.hash(&b, &mut DefaultHasher::new()).map(|()| true));
        ended(Exact::same(&mut told, &a, &b));
    }
}
