//! Visits every slot in a part of a plan, to count the uses of slots or to renumber them.

use crate::plan::{
    CallBy, Change, Compr, Expr, Iter, Key, Pattern, Root, Rule, Slot, Step, TextPart,
};
use std::collections::HashMap;

/// The function that is called for each slot.
type Do<'d> = &'d mut dyn FnMut(&mut Slot);

/// Renumbers a rule's slots from 0 in the order in which they appear, so that slots that
/// `inline.rs` made unnecessary leave no gaps. Returns the number of slots.
pub fn renumber(rule: &mut Rule) -> usize {
    let mut known: HashMap<Slot, Slot> = HashMap::new();
    let mut number = |slot: &mut Slot| {
        let next = Slot::try_from(known.len()).unwrap_or(Slot::MAX);
        *slot = *known.entry(*slot).or_insert(next);
    };
    each(&mut rule.args, &mut number, pattern);
    for branch in &mut rule.branches {
        steps(&mut branch.steps, &mut number);
        each(&mut branch.tail, &mut number, expr);
        expr(&mut branch.value, &mut number);
    }
    known.len()
}

fn each<T>(list: &mut [T], run: Do, of: fn(&mut T, Do)) {
    list.iter_mut().for_each(|item| of(item, run));
}

pub fn steps(list: &mut [Step], run: Do) {
    each(list, run, step);
}

pub fn step(step: &mut Step, run: Do) {
    match step {
        Step::Test(value) | Step::Defined(value) => expr(value, run),
        Step::Match(out, value) | Step::Walk(value, out) => {
            expr(value, run);
            pattern(out, run);
        }
        Step::Iter(it) => iter(it, run),
        Step::Every(every) => {
            expr(&mut every.domain, run);
            every.key.iter_mut().for_each(&mut *run);
            every.value.iter_mut().for_each(&mut *run);
            steps(&mut every.steps, run);
        }
        Step::Not(inner) | Step::Once(inner) => steps(inner, run),
        Step::Or(a, b) => {
            steps(a, run);
            steps(b, run);
        }
        Step::With(changes, inner) => {
            each(changes, run, change);
            steps(inner, run);
        }
        Step::Print(print) => each(&mut print.args, run, compr),
        Step::Fail => {}
    }
}

fn change(change: &mut Change, run: Do) {
    match change {
        Change::Input(_, value) | Change::Data(_, value) => expr(value, run),
        Change::Call(_, CallBy::Value(value) | CallBy::Late(value)) => expr(value, run),
        Change::Call(_, CallBy::Call(_)) => {}
    }
}

fn iter(iter: &mut Iter, run: Do) {
    let Iter {
        root: start,
        path,
        guards,
        out,
        find,
    } = iter;
    root(start, run);
    for key in path {
        match key {
            Key::At(value) => expr(value, run),
            Key::Each(each) => pattern(each, run),
        }
    }
    guards.iter_mut().for_each(|g| expr(&mut g.other, run));
    pattern(out, run);
    if let Some(find) = find {
        find.key.iter_mut().for_each(|key| expr(key, run));
        each(&mut find.values, run, expr);
        find.late.iter_mut().for_each(|l| expr(&mut l.value, run));
    }
}

fn root(root: &mut Root, run: Do) {
    match root {
        Root::Slot(slot) => run(slot),
        Root::Expr(value) => expr(value, run),
        Root::Input | Root::Data | Root::Node(_) => {}
    }
}

fn pattern(pattern_: &mut Pattern, run: Do) {
    match pattern_ {
        Pattern::Any => {}
        Pattern::Bind(slot) => run(slot),
        Pattern::Eq(value) => expr(value, run),
        Pattern::Array(items) => each(items, run, pattern),
        Pattern::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
            expr(key, run);
            pattern(value, run);
        }),
    }
}

fn compr(compr: &mut Compr, run: Do) {
    steps(&mut compr.steps, run);
    compr.key.iter_mut().for_each(|key| expr(key, run));
    expr(&mut compr.head, run);
}

pub fn expr(value: &mut Expr, run: Do) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match value {
        Expr::Const(_) => {}
        Expr::Slot(slot) => run(slot),
        Expr::Ref(reference) => {
            root(&mut reference.0, run);
            each(&mut reference.1, run, expr);
        }
        Expr::Array(items) | Expr::Set(items) => each(items, run, expr),
        Expr::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
            expr(key, run);
            expr(value, run);
        }),
        Expr::ArrayCompr(inner) | Expr::SetCompr(inner) | Expr::ObjectCompr(inner) => {
            compr(inner, run);
        }
        Expr::Compare(_, sides) => {
            expr(&mut sides.0, run);
            expr(&mut sides.1, run);
        }
        Expr::Call(call) => each(&mut call.args, run, expr),
        Expr::Template(parts) => parts.iter_mut().for_each(|part| match part {
            TextPart::Text(_) => {}
            TextPart::Term(inner) => compr(inner, run),
        }),
    });
}
