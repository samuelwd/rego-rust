//! Puts a body's statements in the order in which OPA evaluates them: each statement comes after
//! those that give its variables their values (`reorderBodyForSafety` in `v1/ast/compile.go`, and
//! `v1/ast/unify.go`).
//!
//! `lower` orders the statements for the evaluation, and refuses a body for which there is no valid
//! order. This module only has to find OPA's order for the type check. Statements that it can't
//! order come last, in the order in which they are written.

use super::Meter;
use super::form::{Given, Head, Is, Kind, Name, Stmt, Term};
use crate::ir::{Callee, Var};
use crate::value::{Repr, Value};
use std::collections::{BTreeSet, HashMap};

/// Orders the statements of a body and of all bodies nested in it. The variables in `given` already
/// have values.
pub fn order(
    meter: &Meter,
    arities: &[usize],
    body: Vec<Stmt>,
    given: &[Var],
    vars: usize,
) -> Vec<Stmt> {
    meter.work(vars as u64 / 16);
    let mut order = Order {
        meter,
        arities,
        known: vec![false; vars],
        trail: Vec::new(),
        seen: vec![0; vars],
        body: 0,
    };
    given.iter().for_each(|var| order.learn(*var));
    order.body(body)
}

struct Order<'a> {
    meter: &'a Meter,
    /// The number of parameters of each of the policy's functions.
    arities: &'a [usize],
    /// Whether each variable has a value.
    known: Vec<bool>,
    /// The variables that have a value, in the order in which they got it.
    trail: Vec<Var>,
    /// For each variable, the number of the last body that uses it directly, outside of nested
    /// bodies.
    seen: Vec<u32>,
    body: u32,
}

/// Which variables `walk` skips: those at the start of references, in comprehensions, in the keys
/// of objects, and in sets.
#[derive(Clone, Copy, Default)]
struct Skip {
    heads: bool,
    inner: bool,
    keys: bool,
    sets: bool,
}

/// Leaves only the variables that can get a value when a pattern is unified.
const GIVEN: Skip = Skip {
    heads: true,
    inner: true,
    keys: true,
    sets: false,
};

/// A statement that hasn't been placed yet.
struct Waiting {
    stmt: Stmt,
    /// The variables without a value that the statement uses. The statement can be placed once each
    /// has a value or gets one from the statement itself.
    needs: Vec<Var>,
    /// All variables that the statement uses directly.
    own: Vec<Var>,
    /// The variables of enclosing bodies that the statement's nested bodies use.
    inner: Vec<Var>,
    /// The number of steps for processing the whole statement once.
    steps: u64,
}

impl Order<'_> {
    fn learn(&mut self, var: Var) {
        if !self.known[var as usize] {
            self.known[var as usize] = true;
            self.trail.push(var);
        }
    }

    fn forget(&mut self, mark: usize) {
        for var in self.trail.drain(mark..) {
            self.known[var as usize] = false;
        }
    }

    fn knows(&self, var: Var) -> bool {
        self.known[var as usize]
    }

    fn body(&mut self, body: Vec<Stmt>) -> Vec<Stmt> {
        let mark = self.trail.len();
        self.body += 1;
        let number = self.body;
        let mut left: Vec<Waiting> = Vec::with_capacity(body.len());
        for stmt in body {
            let (mut own, mut inner) = (Vec::new(), Vec::new());
            own_vars(&stmt, &mut own);
            inner_vars(&stmt, &mut inner);
            let steps = steps(&stmt) + (own.len() + inner.len()) as u64;
            self.meter.work(steps);
            own.iter().for_each(|var| self.seen[*var as usize] = number);
            left.push(Waiting {
                needs: own.iter().copied().filter(|v| !self.knows(*v)).collect(),
                stmt,
                own,
                inner,
                steps,
            });
        }
        // Of the variables that nested bodies use, only those matter that this body uses directly
        // and that don't already have a value.
        for one in &mut left {
            let (seen, known) = (&self.seen, &self.known);
            one.inner
                .retain(|var| seen[*var as usize] == number && !known[*var as usize]);
            one.inner.sort_unstable();
            one.inner.dedup();
        }
        let mut done: Vec<Waiting> = Vec::with_capacity(left.len());
        // Whether a statement was placed although some of its variables have no value yet.
        let mut early = false;
        loop {
            let before = done.len();
            let mut later = Vec::new();
            for mut one in left {
                if !self.meter.work(one.steps + one.needs.len() as u64) {
                    later.push(one);
                    continue;
                }
                let gives = self.gives(&one.stmt);
                if !one.inner.is_empty() {
                    let mut needs = one.inner.clone();
                    if early {
                        let given = self.given_by(&done);
                        self.meter.work((needs.len() * given.len()) as u64 / 16);
                        needs.retain(|var| !given.contains(var));
                    }
                    if !needs.is_empty() {
                        if gives == needs {
                            later.push(one);
                            continue;
                        }
                        one.needs = needs;
                    }
                }
                let known = &self.known;
                one.needs
                    .retain(|var| !known[*var as usize] && gives.binary_search(var).is_err());
                if !one.needs.is_empty() {
                    later.push(one);
                    continue;
                }
                gives.into_iter().for_each(|var| self.learn(var));
                early |= !one.own.iter().all(|var| self.knows(*var));
                done.push(one);
            }
            left = later;
            if left.is_empty() || done.len() == before || self.meter.is_spent() {
                break;
            }
        }
        done.append(&mut left);
        self.forget(mark);
        let mut out = Vec::with_capacity(done.len());
        for mut one in done {
            stacker::maybe_grow(128 * 1024, 1024 * 1024, || self.within(&mut one.stmt));
            one.own.iter().for_each(|var| self.learn(*var));
            out.push(one.stmt);
        }
        self.forget(mark);
        out
    }

    /// Returns the variables without a value that get one from these statements
    /// (`outputVarsForBody`).
    fn given_by(&mut self, done: &[Waiting]) -> Vec<Var> {
        let mark = self.trail.len();
        for one in done {
            if !self.meter.work(one.steps) {
                break;
            }
            let gives = self.gives(&one.stmt);
            gives.into_iter().for_each(|var| self.learn(var));
        }
        let given = self.trail[mark..].to_vec();
        self.forget(mark);
        given
    }

    /// Orders the nested bodies of a statement.
    fn within(&mut self, stmt: &mut Stmt) {
        match &mut stmt.kind {
            Is::Term(term) => self.within_term(term),
            Is::Equal(a, b, _) => {
                self.within_term(a);
                self.within_term(b);
            }
            Is::Call(_, args) => args.iter_mut().for_each(|arg| self.within_term(arg)),
            Is::Every { own, body, .. } => {
                own.iter().for_each(|var| self.learn(*var));
                *body = self.body(std::mem::take(body));
            }
            Is::Not(body, _) => *body = self.body(std::mem::take(body)),
            Is::Two(a, b, _) => {
                *a = self.body(std::mem::take(a));
                *b = self.body(std::mem::take(b));
            }
        }
        // In a query, the value of a `with` in a nested body can itself contain bodies.
        let Some(with) = &stmt.with else { return };
        if !with.ordered.replace(true) {
            for (_, given) in &mut *with.list.borrow_mut() {
                if let Given::Term(term) = given {
                    self.within_term(term);
                }
            }
        }
    }

    fn within_term(&mut self, term: &mut Term) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Const(_) | Term::Var(_) => {}
            Term::Ref(reference) => reference.1.iter_mut().for_each(|k| self.within_term(k)),
            Term::Array(items) | Term::Set(items) => {
                items.iter_mut().for_each(|item| self.within_term(item));
            }
            Term::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
                self.within_term(key);
                self.within_term(value);
            }),
            Term::Compr(compr) => compr.body = self.body(std::mem::take(&mut compr.body)),
        });
    }

    /// Returns the variables that get a value from a statement, sorted (`outputVarsForExpr`).
    fn gives(&self, stmt: &Stmt) -> Vec<Var> {
        let mut out = Vec::new();
        if stmt.negated {
            return out;
        }
        let mut read = Vec::new();
        with_vars(stmt, &mut read);
        if !read.iter().all(|var| self.knows(*var)) {
            return out;
        }
        match &stmt.kind {
            Is::Term(term) => self.keys(term, &mut out),
            Is::Equal(a, b, assigned) => {
                self.keys(a, &mut out);
                self.keys(b, &mut out);
                self.equal(a, b, *assigned, &mut out);
            }
            Is::Call(name, args) => {
                args.iter().for_each(|arg| self.keys(arg, &mut out));
                let arity = self.arity(*name);
                if arity < args.len() {
                    out.sort_unstable();
                    let (args, answer) = args.split_at(arity);
                    let pattern = Skip {
                        sets: true,
                        ..GIVEN
                    };
                    let mut reads = Vec::new();
                    args.iter().for_each(|arg| walk(arg, pattern, &mut reads));
                    if !reads
                        .iter()
                        .all(|v| self.knows(*v) || out.binary_search(v).is_ok())
                    {
                        out.clear();
                        return out;
                    }
                    answer.iter().for_each(|arg| walk(arg, pattern, &mut out));
                }
            }
            Is::Every { domain, .. } => self.keys(domain, &mut out),
            Is::Not(..) | Is::Two(..) => {}
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Adds variables from reference keys to `out` (`outputVarsForTerms`). Skips references
    /// whose head is a variable without a value and skips variable heads within keys.
    fn keys(&self, term: &Term, out: &mut Vec<Var>) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Const(_) | Term::Var(_) | Term::Compr(_) => {}
            Term::Ref(reference) => {
                if let Head::Var(var) = reference.0
                    && !self.knows(var)
                {
                    return;
                }
                let skip = Skip {
                    heads: true,
                    ..Skip::default()
                };
                for key in &reference.1 {
                    walk(key, skip, out);
                    self.keys(key, out);
                }
            }
            Term::Array(items) | Term::Set(items) => {
                items.iter().for_each(|item| self.keys(item, out));
            }
            Term::Object(entries) => entries.iter().for_each(|(key, value)| {
                self.keys(key, out);
                self.keys(value, out);
            }),
        });
    }

    fn equal(&self, a: &Term, b: &Term, assigned: bool, out: &mut Vec<Var>) {
        // The variables to the left of `:=` never have a value before the statement.
        let mut left = Vec::new();
        if assigned {
            walk(a, Skip::default(), &mut left);
        }
        let mut unifier = Unifier {
            order: self,
            before: out.drain(..).collect(),
            left: left.into_iter().collect(),
            unified: BTreeSet::new(),
            unknown: HashMap::new(),
        };
        unifier.unify(a, b);
        out.extend(unifier.before.difference(&unifier.left));
        out.extend(&unifier.unified);
        out.retain(|var| !self.knows(*var));
    }

    fn arity(&self, name: Name) -> usize {
        match name {
            Name::Function(Callee::Builtin(builtin)) => builtin.arity,
            Name::Function(Callee::Func(id)) => self.arities[id],
            Name::Function(Callee::Custom(custom)) => custom.arity.into(),
            Name::Template | Name::Print => 1,
        }
    }
}

/// Finds the variables that get a value from an equation (`Unify`).
struct Unifier<'a> {
    order: &'a Order<'a>,
    /// The variables that get a value in the keys of the equation's references.
    before: BTreeSet<Var>,
    /// The variables to the left of `:=`.
    left: BTreeSet<Var>,
    unified: BTreeSet<Var>,
    /// Each variable depends on all the variables in its list. Giving the variable a value
    /// also gives a value to every variable in its list.
    unknown: HashMap<Var, Vec<Var>>,
}

impl Unifier<'_> {
    /// Returns whether a variable has a value before the two sides are unified.
    fn had(&self, var: Var) -> bool {
        (self.order.knows(var) || self.before.contains(&var)) && !self.left.contains(&var)
    }

    fn has(&self, var: Var) -> bool {
        self.unified.contains(&var) || self.had(var)
    }

    /// Returns whether a term that isn't a pattern can give its value to the other side. Always
    /// `true`, except for a reference that starts with a variable without a value.
    fn is_ready(&self, term: &Term) -> bool {
        match term {
            Term::Ref(reference) => match reference.0 {
                Head::Var(var) => self.had(var),
                Head::Input | Head::Data | Head::Scalar => true,
            },
            _ => true,
        }
    }

    fn unify(&mut self, a: &Term, b: &Term) {
        let (a_parts, b_parts) = (is_pattern(a), is_pattern(b));
        match (a, b) {
            (Term::Var(a), Term::Var(b)) => {
                if self.has(*b) {
                    self.give(*a);
                } else if self.has(*a) {
                    self.give(*b);
                } else {
                    self.unknown.entry(*a).or_default().push(*b);
                    self.unknown.entry(*b).or_default().push(*a);
                }
            }
            (Term::Var(var), pattern) if b_parts => self.unify_all(*var, pattern),
            (pattern, Term::Var(var)) if a_parts => self.unify_all(*var, pattern),
            (Term::Var(var), term) | (term, Term::Var(var)) => {
                if self.is_ready(term) {
                    self.give(*var);
                }
            }
            (Term::Array(a), Term::Array(b)) if a.len() == b.len() => {
                stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
                    a.iter().zip(b).for_each(|(a, b)| self.unify(a, b));
                });
            }
            (Term::Object(a), Term::Object(b)) if a.len() == b.len() => {
                stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
                    let of_b = b.iter().enumerate().rev();
                    let by_value: HashMap<&Value, usize> = of_b
                        .filter_map(|(at, (key, _))| match key {
                            Term::Const(key) => Some((key, at)),
                            _ => None,
                        })
                        .collect();
                    for (key, value) in a {
                        let other = match key {
                            Term::Const(key) => by_value.get(key).copied(),
                            key => {
                                let meter = self.order.meter;
                                b.iter().position(|(other, _)| same(meter, other, key))
                            }
                        };
                        if let Some(at) = other {
                            self.unify(value, &b[at].1);
                        }
                    }
                });
            }
            (Term::Array(_) | Term::Object(_), Term::Array(_) | Term::Object(_)) => {}
            (pattern, Term::Const(value)) | (Term::Const(value), pattern) => {
                self.unify_value(pattern, value);
            }
            (Term::Ref(_), pattern) | (pattern, Term::Ref(_)) if a_parts || b_parts => {
                let term = if a_parts { b } else { a };
                if self.is_ready(term) {
                    self.give_all(pattern);
                }
            }
            (Term::Compr(compr), pattern) => {
                let kind = match pattern {
                    Term::Array(_) => Kind::Array,
                    Term::Object(_) => Kind::Object,
                    _ => return,
                };
                if compr.kind == kind {
                    self.give_all(pattern);
                }
            }
            (pattern @ Term::Array(_), Term::Compr(_)) => self.give_all(pattern),
            _ => {}
        }
    }

    fn unify_value(&mut self, pattern: &Term, value: &Value) {
        match (pattern, value) {
            (Term::Var(var), _) => self.give(*var),
            (Term::Array(items), Value(Repr::Array(_))) => {
                let values = value.items().unwrap_or_default();
                if items.len() == values.len() {
                    let both = items.iter().zip(values);
                    both.for_each(|(item, value)| self.unify_value(item, value));
                }
            }
            (Term::Object(entries), Value(Repr::Object(_))) if entries.len() == value.count() => {
                for (key, item) in entries {
                    if let Term::Const(key) = key
                        && let Some(value) = value.get(key)
                    {
                        self.unify_value(item, value);
                    }
                }
            }
            _ => {}
        }
    }

    fn unify_all(&mut self, var: Var, pattern: &Term) {
        if self.has(var) {
            return self.give_all(pattern);
        }
        let mut of = Vec::new();
        walk(pattern, GIVEN, &mut of);
        of.retain(|var| !self.has(*var));
        of.sort_unstable();
        of.dedup();
        if of.is_empty() {
            self.give(var);
        } else {
            self.unknown.entry(var).or_default().append(&mut of);
        }
    }

    fn give_all(&mut self, pattern: &Term) {
        let mut of = Vec::new();
        walk(pattern, GIVEN, &mut of);
        of.into_iter().for_each(|var| self.give(var));
    }

    fn give(&mut self, var: Var) {
        let mut give = vec![var];
        while let Some(var) = give.pop() {
            self.unified.insert(var);
            give.extend(self.unknown.remove(&var).unwrap_or_default());
            for (other, of) in &mut self.unknown {
                // The search in a list takes time in proportion to the list's length.
                if !self.order.meter.work(1 + of.len() as u64 / 4) {
                    return;
                }
                if of.contains(&var) {
                    of.retain(|one| *one != var);
                    if of.is_empty() {
                        give.push(*other);
                    }
                }
            }
            self.unknown.retain(|_, of| !of.is_empty());
        }
    }
}

/// Returns whether the term is an array or an object, whose parts are unified one by one.
fn is_pattern(term: &Term) -> bool {
    matches!(term, Term::Array(_) | Term::Object(_))
}

/// Returns the number of steps for processing a statement without its nested bodies.
fn steps(stmt: &Stmt) -> u64 {
    let withs = stmt.withs();
    let given = withs.iter().flat_map(|list| list.iter());
    let given = given.map(|(_, given)| match given {
        Given::Term(term) => steps_of(term),
        Given::Function(_) => 1,
    });
    let own = match &stmt.kind {
        Is::Term(term) => steps_of(term),
        Is::Equal(a, b, _) => steps_of(a).saturating_add(steps_of(b)),
        Is::Call(_, args) => args.iter().map(steps_of).sum(),
        Is::Every { domain, .. } => steps_of(domain),
        Is::Not(..) | Is::Two(..) => 1,
    };
    given.sum::<u64>().saturating_add(own).saturating_add(1)
}

fn steps_of(term: &Term) -> u64 {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
        // Unifying objects may require hashing the constant as an object key.
        Term::Const(value) => 1 + value.size() / 256,
        Term::Var(_) => 1,
        Term::Ref(reference) => 1 + reference.1.iter().map(steps_of).sum::<u64>(),
        Term::Array(items) | Term::Set(items) => 1 + items.iter().map(steps_of).sum::<u64>(),
        Term::Object(entries) => {
            let entries = entries.iter().map(|(k, v)| steps_of(k) + steps_of(v));
            1 + entries.sum::<u64>()
        }
        Term::Compr(compr) => 1 + compr.outer.len() as u64,
    })
}

/// Compares constants by value, variables by ID, and references and arrays recursively.
/// Returns `false` for other term pairs or if the meter cannot pay for a comparison.
fn same(meter: &Meter, a: &Term, b: &Term) -> bool {
    if !meter.work(1) {
        return false;
    }
    let same = |a: &Term, b: &Term| same(meter, a, b);
    match (a, b) {
        (Term::Const(a), Term::Const(b)) => {
            meter.work(a.comparing(b));
            a == b
        }
        (Term::Var(a), Term::Var(b)) => a == b,
        (Term::Ref(a), Term::Ref(b)) => {
            let keys = a.1.iter().zip(&b.1);
            a.0 == b.0 && a.1.len() == b.1.len() && keys.fold(true, |all, (a, b)| all && same(a, b))
        }
        (Term::Array(a), Term::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        _ => false,
    }
}

fn walk(term: &Term, skip: Skip, out: &mut Vec<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
        let mut all = |items: &[Term]| items.iter().for_each(|item| walk(item, skip, out));
        match term {
            Term::Const(_) => {}
            Term::Var(var) => out.push(*var),
            Term::Ref(reference) => {
                all(&reference.1);
                if let Head::Var(var) = reference.0
                    && !skip.heads
                {
                    out.push(var);
                }
            }
            Term::Set(_) if skip.sets => {}
            Term::Array(items) | Term::Set(items) => all(items),
            Term::Object(entries) => entries.iter().for_each(|(key, value)| {
                if !skip.keys {
                    walk(key, skip, out);
                }
                walk(value, skip, out);
            }),
            // Only the outer variables are added. The comprehension's own variables are never
            // needed.
            Term::Compr(compr) if !skip.inner => out.extend(&compr.outer),
            Term::Compr(_) => {}
        }
    });
}

/// Adds the variables that a statement uses directly to `out`, without those of nested bodies.
fn own_vars(stmt: &Stmt, out: &mut Vec<Var>) {
    let skip = Skip {
        inner: true,
        ..Skip::default()
    };
    match &stmt.kind {
        Is::Term(term) => walk(term, skip, out),
        Is::Equal(a, b, _) => {
            walk(a, skip, out);
            walk(b, skip, out);
        }
        Is::Call(_, args) => args.iter().for_each(|arg| walk(arg, skip, out)),
        // As in OPA, the `with`s of an `every` aren't included.
        Is::Every { domain, .. } => return walk(domain, skip, out),
        Is::Not(..) | Is::Two(..) => {}
    }
    with_vars(stmt, out);
}

/// Adds variables from `with` replacement terms to `out`, skipping reference heads and
/// comprehensions.
fn with_vars(stmt: &Stmt, out: &mut Vec<Var>) {
    let Some(list) = stmt.withs() else { return };
    let skip = Skip {
        heads: true,
        inner: true,
        ..Skip::default()
    };
    for (_, given) in &*list {
        if let Given::Term(term) = given {
            walk(term, skip, out);
        }
    }
}

/// Adds the variables of enclosing bodies that a statement's nested bodies use to `out`.
fn inner_vars(stmt: &Stmt, out: &mut Vec<Var>) {
    match &stmt.kind {
        Is::Term(term) => compr_vars(term, out),
        Is::Equal(a, b, _) => {
            compr_vars(a, out);
            compr_vars(b, out);
        }
        Is::Call(_, args) => args.iter().for_each(|arg| compr_vars(arg, out)),
        Is::Every { outer, .. } | Is::Not(_, outer) | Is::Two(_, _, outer) => out.extend(outer),
    }
}

fn compr_vars(term: &Term, out: &mut Vec<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
        Term::Const(_) | Term::Var(_) => {}
        Term::Ref(reference) => reference.1.iter().for_each(|key| compr_vars(key, out)),
        Term::Array(items) | Term::Set(items) => items.iter().for_each(|i| compr_vars(i, out)),
        Term::Object(entries) => entries.iter().for_each(|(key, value)| {
            compr_vars(key, out);
            compr_vars(value, out);
        }),
        Term::Compr(compr) => out.extend(&compr.outer),
    });
}
