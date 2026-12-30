//! Moves intermediate values back into the steps that use them.
//!
//! OPA evaluates every call, reference, and comprehension in a statement as a statement of
//! its own, in a certain order, and `expand.rs` splits statements in the same way. Most of
//! the resulting intermediate values don't need a variable. Such a value is moved into the
//! step that uses it if that can't change the result: the value must be interchangeable
//! with everything that is evaluated between its old place and its new one.
//!
//! Two evaluations are interchangeable if neither can end in an error (a conflict between
//! rules, or an error of a built-in function in strict mode), or if one of them always has
//! a value and never an error. Otherwise, one evaluation could be undefined and stop the
//! body before the other one ends in an error, so their order would matter.
//!
//! Limits aren't considered, because they depend on the work that is actually done.

use super::slots;
use crate::ir::Callee;
use crate::plan::{CallBy, Change, Expr, Iter, Key, Pattern, Root, Slot, Step, may_clash};
use crate::stop::Watch;
use std::collections::HashMap;

/// `REACH` is the maximum number of following steps that are searched for the use of a
/// value. `ROOM` is the maximum number of values that are moved into one step, or into the
/// heads. Hand-written policies don't exceed these limits. The limits bound the load time
/// of a policy that is written to load slowly.
const REACH: usize = 16;
const ROOM: usize = 64;

/// What an evaluation can do other than return a value.
#[derive(Clone, Copy, Default)]
struct Effect {
    /// The evaluation can end in an error.
    noisy: bool,
    /// The evaluation can be undefined, which stops the body.
    partial: bool,
}

impl Effect {
    const ALL: Effect = Effect {
        noisy: true,
        partial: true,
    };

    fn add(&mut self, other: Effect) {
        self.noisy |= other.noisy;
        self.partial |= other.partial;
    }

    fn inert(self) -> bool {
        !self.noisy && !self.partial
    }

    /// Returns whether two evaluations with these effects are interchangeable.
    fn swaps(self, other: Effect) -> bool {
        !(self.noisy || other.noisy) || self.inert() || other.inert()
    }
}

/// Moves intermediate values into the steps that use them, or into the `heads`, which are
/// evaluated after the steps, where possible. Ends early if the watch says so. The caller
/// then discards the result.
pub fn inline(
    mut steps: Vec<Step>,
    heads: &mut [Expr],
    between: &[bool],
    watch: &Watch,
) -> Vec<Step> {
    if !steps.iter().any(|step| defines(step, between)) {
        return steps;
    }
    let mut uses: Uses = HashMap::new();
    let mut count = |slot: &mut Slot| {
        if is_between(*slot, between) {
            *uses.entry(*slot).or_default() += 1;
        }
    };
    slots::steps(&mut steps, &mut count);
    heads.iter_mut().for_each(|h| slots::expr(h, &mut count));
    inline_used(steps, heads, &uses, watch)
}

type Uses = HashMap<Slot, usize>;

fn is_between(slot: Slot, between: &[bool]) -> bool {
    between.get(slot as usize).copied().unwrap_or(false)
}

fn defines(step: &Step, between: &[bool]) -> bool {
    match step {
        Step::Match(Pattern::Bind(slot), _) => is_between(*slot, between),
        Step::With(_, inner) => inner.iter().any(|step| defines(step, between)),
        _ => false,
    }
}

fn inline_used(steps: Vec<Step>, heads: &mut [Expr], uses: &Uses, watch: &Watch) -> Vec<Step> {
    let mut steps: Vec<Option<Step>> = steps.into_iter().map(Some).collect();
    let mut taken = vec![0; steps.len()];
    let mut in_heads = 0;
    for at in (0..steps.len()).rev() {
        if watch.is_due() {
            break;
        }
        if let Some(Step::With(_, inner)) = &mut steps[at] {
            *inner = inline_used(std::mem::take(inner), &mut [], uses, watch);
        }
        let slot = match &steps[at] {
            // The count includes the step that sets the slot, so 2 means that the value
            // is used exactly once.
            Some(Step::Match(Pattern::Bind(slot), _)) if uses.get(slot) == Some(&2) => *slot,
            _ => continue,
        };
        let Some(Step::Match(_, value)) = steps[at].take() else {
            continue;
        };
        let mut place = Place {
            slot,
            own: effect(&value),
            cheap: is_cheap(&value),
            value: Some(value),
            before: Effect::default(),
            blocked: false,
        };
        let ahead = steps[at + 1..].iter_mut().zip(&mut taken[at + 1..]);
        let mut ended = true;
        for (step, taken) in ahead.filter(|(s, _)| s.is_some()).take(REACH) {
            let Some(step) = step else { continue };
            if *taken < ROOM {
                place.step(step);
            } else {
                place.blocked = true;
            }
            if place.value.is_none() {
                *taken += 1;
            }
            // After a loop, the value would be evaluated again for each member.
            let again = matches!(step, Step::Iter(_) | Step::Walk(..)) && !place.cheap;
            if place.done() || again {
                ended = false;
                break;
            }
        }
        let more = steps[at + 1..].iter().flatten().nth(REACH).is_some();
        if ended && !more && in_heads < ROOM {
            heads.iter_mut().for_each(|head| place.expr(head, false));
            in_heads += usize::from(place.value.is_none());
        }
        if let Some(value) = place.value {
            steps[at] = Some(Step::Match(Pattern::Bind(slot), value));
        }
    }
    steps.into_iter().flatten().collect()
}

/// The search for the only use of an intermediate value, which is replaced by the value.
struct Place {
    slot: Slot,
    /// The value, or `None` once it was moved.
    value: Option<Expr>,
    own: Effect,
    cheap: bool,
    /// The effect of everything that is evaluated before the current place.
    before: Effect,
    /// Whether the search has to stop: the use was found but the value can't be moved
    /// there, or a step has already taken [`ROOM`] values.
    blocked: bool,
}

impl Place {
    fn done(&self) -> bool {
        self.blocked || self.value.is_none()
    }

    fn step(&mut self, step: &mut Step) {
        match step {
            Step::Test(value) | Step::Defined(value) => {
                self.expr(value, false);
                self.before.partial = true;
            }
            Step::Match(Pattern::Eq(left), right) => {
                self.expr(left, false);
                self.expr(right, false);
                self.before.partial = true;
            }
            Step::Match(out, value) | Step::Walk(value, out) => {
                self.expr(value, false);
                self.pattern(out);
            }
            Step::Iter(iter) => self.iter(iter),
            Step::Every(every) => {
                self.expr(&mut every.domain, false);
                self.add(&every.steps);
            }
            Step::Not(inner) | Step::Once(inner) => self.add(inner),
            Step::Or(a, b) => {
                self.add(a);
                self.add(b);
            }
            Step::With(changes, _) => {
                for change in changes {
                    match change {
                        Change::Input(_, value)
                        | Change::Data(_, value)
                        | Change::Call(_, CallBy::Value(value)) => self.expr(value, false),
                        // An expression that is evaluated later has no variables.
                        Change::Call(_, CallBy::Call(_) | CallBy::Late(_)) => {}
                    }
                }
                self.before = Effect::ALL;
            }
            // A value that is evaluated before a `print` must stay before it, because the
            // value can prevent the message from being written.
            Step::Print(_) => self.before = Effect::ALL,
            Step::Fail => self.before.partial = true,
        }
    }

    /// Adds the effect of nested steps, into which the value can't be moved.
    fn add(&mut self, steps: &[Step]) {
        self.before.noisy |= !steps.iter().all(is_quiet);
        self.before.partial = true;
    }

    fn iter(&mut self, iter: &mut Iter) {
        self.root(&mut iter.root, false);
        for key in &mut iter.path {
            match key {
                Key::At(value) => self.expr(value, true),
                Key::Each(pattern) => self.pattern(pattern),
            }
        }
        match &mut iter.out {
            Pattern::Eq(value) => self.expr(value, true),
            out => self.pattern(out),
        }
        self.before.partial = true;
    }

    fn root(&mut self, root: &mut Root, often: bool) {
        match root {
            Root::Slot(slot) if *slot == self.slot => self.blocked = true,
            Root::Expr(value) => self.expr(value, often),
            // The rules can be evaluated before the keys of the reference.
            Root::Node(_) => self.before = Effect::ALL,
            Root::Input | Root::Data | Root::Slot(_) => {}
        }
    }

    fn pattern(&mut self, pattern: &mut Pattern) {
        let repeats = pattern.may_repeat_a_key();
        match pattern {
            Pattern::Any | Pattern::Bind(_) => {}
            Pattern::Eq(value) => {
                self.expr(value, true);
                self.before.partial = true;
            }
            Pattern::Array(items) => {
                items.iter_mut().for_each(|item| self.pattern(item));
                self.before.partial = true;
            }
            Pattern::Object(entries) => {
                for (key, value) in entries {
                    self.expr(key, true);
                    self.pattern(value);
                }
                self.before.partial = true;
                self.before.noisy |= repeats;
            }
        }
    }

    /// Searches an expression. `often` says whether the expression can be evaluated many
    /// times or never. Only a cheap value is moved into such an expression.
    fn expr(&mut self, expr: &mut Expr, often: bool) {
        if self.done() {
            return;
        }
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match expr {
            Expr::Slot(slot) if *slot == self.slot => {
                if (often && !self.cheap) || !self.own.swaps(self.before) {
                    self.blocked = true;
                } else if let Some(value) = self.value.take() {
                    *expr = value;
                }
            }
            Expr::Const(_) | Expr::Slot(_) => {}
            Expr::Ref(reference) => {
                self.root(&mut reference.0, often);
                reference.1.iter_mut().for_each(|key| self.expr(key, true));
                self.before.partial = true;
            }
            Expr::Array(items) | Expr::Set(items) => {
                items.iter_mut().for_each(|item| self.expr(item, often));
            }
            Expr::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
                self.expr(key, often);
                self.expr(value, often);
                // Two keys of the object can be equal, which can be an error.
                self.before.noisy |= !matches!(key, Expr::Const(_));
            }),
            Expr::Compare(_, sides) => {
                self.expr(&mut sides.0, often);
                self.expr(&mut sides.1, often);
            }
            Expr::Call(call) => {
                call.args.iter_mut().for_each(|arg| self.expr(arg, often));
                self.before.add(called(call.callee));
            }
            Expr::ArrayCompr(_) | Expr::SetCompr(_) | Expr::ObjectCompr(_) | Expr::Template(_) => {
                self.before.add(effect(expr));
            }
        });
    }
}

fn called(callee: Callee) -> Effect {
    match callee {
        // Other built-in functions that never fail can be replaced through `with` by a
        // rule that can fail.
        Callee::Builtin(builtin) if builtin.name.starts_with("internal.member_") => {
            Effect::default()
        }
        _ => Effect::ALL,
    }
}

/// Returns the effect of evaluating the expression.
fn effect(expr: &Expr) -> Effect {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
        let mut all = Effect::default();
        match expr {
            Expr::Const(_) | Expr::Slot(_) => {}
            Expr::Ref(reference) => {
                match &reference.0 {
                    Root::Node(_) => return Effect::ALL,
                    Root::Expr(value) => all.add(effect(value)),
                    Root::Input | Root::Data | Root::Slot(_) => {}
                }
                reference.1.iter().for_each(|key| all.add(effect(key)));
                all.partial = true;
            }
            Expr::Array(items) | Expr::Set(items) => {
                items.iter().for_each(|item| all.add(effect(item)));
            }
            Expr::Object(entries) => {
                all.noisy = may_clash(entries);
                entries.iter().for_each(|(key, value)| {
                    all.add(effect(key));
                    all.add(effect(value));
                });
            }
            Expr::Compare(_, sides) => {
                all.add(effect(&sides.0));
                all.add(effect(&sides.1));
            }
            Expr::Call(call) => {
                call.args.iter().for_each(|arg| all.add(effect(arg)));
                all.add(called(call.callee));
            }
            Expr::ArrayCompr(compr) | Expr::SetCompr(compr) => {
                all.noisy = effect(&compr.head).noisy || !compr.steps.iter().all(is_quiet);
            }
            // These fail if a key, or a part of the template string, gets two values.
            Expr::ObjectCompr(_) | Expr::Template(_) => all.noisy = true,
        }
        all
    })
}

fn is_quiet(step: &Step) -> bool {
    let quiet = |expr: &Expr| !effect(expr).noisy;
    match step {
        Step::Test(value) | Step::Defined(value) => quiet(value),
        Step::Match(pattern, value) | Step::Walk(value, pattern) => {
            quiet(value) && matches(pattern)
        }
        Step::Iter(iter) => {
            let key = |key: &Key| match key {
                Key::At(value) => quiet(value),
                Key::Each(pattern) => matches(pattern),
            };
            let root = match &iter.root {
                Root::Input | Root::Data | Root::Slot(_) => true,
                Root::Expr(value) => quiet(value),
                Root::Node(_) => false,
            };
            root && iter.path.iter().all(key)
                && matches(&iter.out)
                && iter.guards.iter().all(|guard| quiet(&guard.other))
        }
        Step::Every(every) => quiet(&every.domain) && every.steps.iter().all(is_quiet),
        Step::Not(steps) | Step::Once(steps) => steps.iter().all(is_quiet),
        Step::Or(a, b) => a.iter().chain(b).all(is_quiet),
        Step::With(..) | Step::Print(_) => false,
        Step::Fail => true,
    }
}

/// Returns whether matching the pattern can't end in an error.
fn matches(pattern: &Pattern) -> bool {
    match pattern {
        Pattern::Any | Pattern::Bind(_) => true,
        Pattern::Eq(value) => !effect(value).noisy,
        Pattern::Array(items) => items.iter().all(matches),
        Pattern::Object(entries) => {
            if pattern.may_repeat_a_key() {
                return false;
            }
            let entry = |(key, value): &(Expr, Pattern)| !effect(key).noisy && matches(value);
            entries.iter().all(entry)
        }
    }
}

/// Returns whether evaluating the expression costs little more than reading a variable.
fn is_cheap(expr: &Expr) -> bool {
    match expr {
        Expr::Const(_) | Expr::Slot(_) => true,
        Expr::Ref(reference) => {
            matches!(reference.0, Root::Input | Root::Data | Root::Slot(_))
                && reference.1.iter().all(is_cheap)
        }
        _ => false,
    }
}
