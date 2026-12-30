//! Finds which rules a rule can read, as OPA does before it orders the rules
//! (`walkRuleDependencies` in `v1/ast/compile.go`). Earlier equations in the rule's outer body
//! can narrow the possible values of a variable key, subject to [`MAX_VALUES`]. For example,
//! after `k := "a"`, `data.t.p[k]` reads only `p.a`.

use super::Meter;
use super::check::constant;
use super::form::{Given, Head, Is, Name, Stmt, Target, Term};
use crate::ir::{Callee, FuncId, Var};
use crate::value::Value;
use std::collections::HashMap;
use std::rc::Rc;

/// The maximum number of possible values of a variable, and of possible paths of a reference, that
/// are tracked. Above the limit, a value or key counts as unknown.
const MAX_VALUES: usize = 64;

/// A path in `data`, with `None` for an unknown key.
pub type Path = Vec<Option<Value>>;

#[derive(Default)]
pub struct Reads {
    pub paths: Vec<Path>,
    pub calls: Vec<FuncId>,
}

/// The possible values of each variable that has at most [`MAX_VALUES`] of them.
type Few = HashMap<Var, Vec<Value>>;

impl Reads {
    /// Adds everything that a rule's body reads. The statements must still be in the order in which
    /// they are written.
    pub fn add(&mut self, meter: &Meter, body: &[Stmt]) {
        let mut few = Few::new();
        for stmt in body {
            self.stmt(meter, &few, stmt, None);
            if let Is::Equal(a, b, _) = &stmt.kind
                && !stmt.negated
                && stmt.with.is_none()
                && let Some((var, of)) = binding(meter, &few, a, b)
            {
                few.entry(var).or_insert(of);
            }
        }
    }

    fn body(&mut self, meter: &Meter, few: &Few, body: &[Stmt]) {
        stacker::maybe_grow(128 * 1024, 1024 * 1024, || {
            let mut last = None;
            for stmt in body {
                self.stmt(meter, few, stmt, last);
                last = Some(stmt);
            }
        });
    }

    fn stmt(&mut self, meter: &Meter, few: &Few, stmt: &Stmt, last: Option<&Stmt>) {
        meter.work(1);
        match &stmt.kind {
            Is::Term(term) => self.term(meter, few, term),
            Is::Equal(a, b, _) => {
                self.term(meter, few, a);
                self.term(meter, few, b);
            }
            Is::Call(name, args) => {
                if let Name::Function(callee) = name {
                    self.call(callee);
                }
                args.iter().for_each(|arg| self.term(meter, few, arg));
            }
            Is::Every { domain, body, .. } => {
                self.term(meter, few, domain);
                self.body(meter, few, body);
            }
            Is::Not(body, _) => self.body(meter, few, body),
            Is::Two(a, b, _) => {
                self.body(meter, few, a);
                self.body(meter, few, b);
            }
        }
        // In a nested body, consecutive statements extracted from the same statement share
        // their `with` clauses. Count the reads from those clauses only for the first statement.
        let same = |a: &Stmt| {
            let both = a.with.as_ref().zip(stmt.with.as_ref());
            both.is_some_and(|(a, b)| Rc::ptr_eq(a, b))
        };
        if last.is_some_and(same) {
            return;
        }
        for (target, given) in stmt.withs().iter().flat_map(|list| list.iter()) {
            meter.work(1);
            match target {
                Target::Input(_) => {}
                Target::Data(path) => self.paths.push(path.iter().cloned().map(Some).collect()),
                Target::Function(callee) => self.call(callee),
            }
            match given {
                Given::Term(term) => self.term(meter, few, term),
                Given::Function(callee) => self.call(callee),
            }
        }
    }

    fn call(&mut self, callee: &Callee) {
        if let Callee::Func(id) = callee {
            self.calls.push(*id);
        }
    }

    fn term(&mut self, meter: &Meter, few: &Few, term: &Term) {
        meter.work(1);
        match term {
            Term::Const(_) | Term::Var(_) => {}
            Term::Ref(reference) => {
                let (head, keys) = &**reference;
                if *head == Head::Data {
                    self.reference(meter, few, keys);
                }
                keys.iter().for_each(|key| self.term(meter, few, key));
            }
            Term::Array(items) | Term::Set(items) => {
                items.iter().for_each(|item| self.term(meter, few, item));
            }
            Term::Object(entries) => entries.iter().for_each(|(key, value)| {
                self.term(meter, few, key);
                self.term(meter, few, value);
            }),
            Term::Compr(compr) => self.body(meter, few, &compr.body),
        }
    }

    /// Adds the paths that a reference can have (`expandRefVars`).
    fn reference(&mut self, meter: &Meter, few: &Few, keys: &[Term]) {
        let mut paths: Vec<Path> = vec![Vec::with_capacity(keys.len())];
        for key in keys {
            let known = match constant(meter, key) {
                Some(key) => vec![key],
                None => values(meter, few, key).unwrap_or_default(),
            };
            meter.make(paths.len() * known.len().max(1), 0);
            if known.is_empty() || paths.len() * known.len() > MAX_VALUES {
                paths.iter_mut().for_each(|path| path.push(None));
                continue;
            }
            if let [key] = &known[..] {
                paths
                    .iter_mut()
                    .for_each(|path| path.push(Some(key.clone())));
                continue;
            }
            // Each path is copied for each possible key.
            let held = paths.iter().map(Vec::len).sum::<usize>();
            meter.make(held * known.len(), 0);
            let longer = |path: Path| {
                let known = known.iter();
                known.map(move |key| {
                    let mut path = path.clone();
                    path.push(Some(key.clone()));
                    path
                })
            };
            paths = paths.into_iter().flat_map(longer).collect();
        }
        self.paths.append(&mut paths);
    }
}

/// Returns the variable to which an equation assigns a value, and the possible values
/// (`varBinding`). Returns `None` if there is no such variable, or if the values are unknown.
fn binding(meter: &Meter, few: &Few, a: &Term, b: &Term) -> Option<(Var, Vec<Value>)> {
    [(a, b), (b, a)]
        .into_iter()
        .find_map(|(var, of)| match var {
            Term::Var(var) => Some((*var, values(meter, few, of)?)),
            _ => None,
        })
}

/// Returns the possible values of a term (`termValues`), or `None` if they are unknown or more than
/// [`MAX_VALUES`].
fn values(meter: &Meter, few: &Few, term: &Term) -> Option<Vec<Value>> {
    let (head, keys) = match term {
        Term::Var(var) => return few.get(var).cloned(),
        Term::Ref(reference) => &**reference,
        term => return constant(meter, term).map(|value| vec![value]),
    };
    let Head::Var(var) = head else { return None };
    let mut values = few.get(var)?.clone();
    for key in keys {
        let mut next = Vec::new();
        for value in &values {
            meter.work(1);
            if let Some(key) = constant(meter, key) {
                meter.find(&key, value.count());
                next.extend(value.get(&key).cloned());
            } else if let Some(items) = value.items() {
                next.extend(items.iter().take(MAX_VALUES + 1).cloned());
            } else {
                let entries = value.pairs()?.iter().take(MAX_VALUES + 1);
                next.extend(entries.map(|(_, value)| value.clone()));
            }
        }
        if next.len() > MAX_VALUES {
            return None;
        }
        values = next;
    }
    Some(values)
}
