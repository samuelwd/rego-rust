//! Collects the names that a body uses and declares, before they are resolved.

use crate::ast::{Name, Stmt, StmtKind, TemplatePart, Term, TermKind};
use crate::builtins;
use crate::function::{self, Function};
use crate::value::{Repr, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// Returns the parts of a term that is only a name, such as `io.jwt.decode`, or `None` for any
/// other term.
pub fn written(term: &Term) -> Option<Vec<Name>> {
    match &term.kind {
        TermKind::Var(name) => Some(vec![name.clone()]),
        TermKind::Ref(head, path) => {
            let TermKind::Var(first) = &head.kind else {
                return None;
            };
            let mut name = vec![first.clone()];
            for key in path {
                let TermKind::Const(Value(Repr::String(key, _))) = &key.kind else {
                    return None;
                };
                name.push(key.clone());
            }
            Some(name)
        }
        _ => None,
    }
}

/// Which names are collected.
#[derive(Clone, Copy)]
pub enum Reach<'a> {
    /// Only names outside of nested bodies.
    Direct(&'a [Function]),
    /// Also the names in nested bodies, such as those of comprehensions and `every`.
    All(&'a [Function]),
    /// Also the names in nested bodies, except for those that the nested bodies declare.
    Free(&'a Hidden<'a>),
}

impl<'a> Reach<'a> {
    /// Returns the functions that the host adds. Their names aren't variables.
    fn added(self) -> &'a [Function] {
        match self {
            Reach::Direct(added) | Reach::All(added) => added,
            Reach::Free(hidden) => hidden.known.added,
        }
    }

    /// Returns whether the name is that of a built-in function or of one that the host adds.
    fn is_function(self, name: &str) -> bool {
        builtins::find(name).is_some()
            || builtins::unsupported(name).is_some()
            || function::find(self.added(), name).is_some()
    }
}

/// A cache of the names that each `some … in` declares, by the statement's address. Each
/// enclosing body asks for these names. Caching avoids searching the whole domain each time.
pub struct Known<'a> {
    declared: RefCell<HashMap<*const Stmt, Vec<Name>>>,
    added: &'a [Function],
}

impl Known<'_> {
    pub fn new(added: &[Function]) -> Known<'_> {
        let declared = RefCell::default();
        Known { declared, added }
    }
}

/// The names that are declared by the bodies around the current place in a search, with the
/// number of declarations of each.
pub struct Hidden<'a> {
    names: RefCell<HashMap<Name, usize>>,
    known: &'a Known<'a>,
}

impl Hidden<'_> {
    pub fn new<'a>(known: &'a Known<'a>) -> Hidden<'a> {
        let names = RefCell::default();
        Hidden { names, known }
    }

    fn add(&self, names: &[Name]) {
        let mut all = self.names.borrow_mut();
        names
            .iter()
            .for_each(|name| *all.entry(name.clone()).or_default() += 1);
    }

    fn remove(&self, names: &[Name]) {
        let mut all = self.names.borrow_mut();
        for name in names {
            if let Some(times) = all.get_mut(name) {
                *times -= 1;
            }
        }
    }

    fn has(&self, name: &Name) -> bool {
        self.names
            .borrow()
            .get(name)
            .is_some_and(|times| *times > 0)
    }
}

/// Returns the names that a term uses, as a set.
pub fn set_of_term(term: &Term, reach: Reach) -> HashSet<Name> {
    let mut names = Vec::new();
    of_term(term, reach, &mut names);
    names.into_iter().collect()
}

/// Adds the names that a term uses to `out`, including `_`.
pub fn of_term(term: &Term, reach: Reach, out: &mut Vec<Name>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match &term.kind {
        TermKind::Const(_) => {}
        TermKind::Var(name) if matches!(reach, Reach::Free(hidden) if hidden.has(name)) => {}
        TermKind::Var(name) => out.push(name.clone()),
        TermKind::Wildcard => out.push("_".into()),
        TermKind::Ref(head, path) => {
            of_term(head, reach, out);
            path.iter().for_each(|t| of_term(t, reach, out));
        }
        TermKind::Call(_, items) | TermKind::Array(items) | TermKind::Set(items) => {
            items.iter().for_each(|t| of_term(t, reach, out));
        }
        TermKind::Object(entries) => entries.iter().for_each(|(k, v)| {
            of_term(k, reach, out);
            of_term(v, reach, out);
        }),
        _ if matches!(reach, Reach::Direct(_)) => {}
        TermKind::ArrayCompr(head, body) | TermKind::SetCompr(head, body) => {
            of_nested(&[head], body, Vec::new(), reach, out);
        }
        TermKind::ObjectCompr(head, body) => {
            of_nested(&[&head.0, &head.1], body, Vec::new(), reach, out);
        }
        TermKind::Template(parts) => parts.iter().for_each(|part| match part {
            TemplatePart::Text(_) => {}
            TemplatePart::Term(term, with) => {
                of_term(term, reach, out);
                with.iter().for_each(|(_, v)| of_term(v, reach, out));
            }
        }),
    });
}

/// Adds the names that a nested body and its heads use to `out`. `own` are the names that the
/// body has from the start, such as the key and value of an `every`.
fn of_nested(heads: &[&Term], body: &[Stmt], own: Vec<Name>, reach: Reach, out: &mut Vec<Name>) {
    let Reach::Free(hidden) = reach else {
        heads.iter().for_each(|head| of_term(head, reach, out));
        body.iter().for_each(|stmt| of_stmt(stmt, reach, out));
        return;
    };
    // A name refers to an outer variable if the same statement or a later one declares it, as in
    // `y := [1 | x > 0]; x := 1` and `x := [1 | x > 0]`. A name is therefore hidden only from
    // its declaration on.
    hidden.add(&own);
    let mut all = own;
    for stmt in body {
        if let StmtKind::Assign(_, value) = &stmt.kind {
            of_term(value, reach, out);
        }
        let before = all.len();
        declared(stmt, hidden.known, &mut all);
        hidden.add(&all[before..]);
        of_stmt(stmt, reach, out);
    }
    heads.iter().for_each(|head| of_term(head, reach, out));
    hidden.remove(&all);
}

/// Adds the names that a statement uses to `out`.
pub fn of_stmt(stmt: &Stmt, reach: Reach, out: &mut Vec<Name>) {
    match &stmt.kind {
        StmtKind::Term(t) => of_term(t, reach, out),
        StmtKind::Assign(a, b) | StmtKind::Unify(a, b) => {
            of_term(a, reach, out);
            of_term(b, reach, out);
        }
        StmtKind::SomeIn(key, value, domain) => {
            key.iter().for_each(|k| of_term(k, reach, out));
            of_term(value, reach, out);
            of_term(domain, reach, out);
        }
        StmtKind::Every(key, value, domain, body) => {
            of_term(domain, reach, out);
            let mut own = Vec::new();
            for name in key.iter().chain([value]) {
                of_term(name, Reach::Direct(reach.added()), &mut own);
            }
            match reach {
                Reach::Direct(_) => {}
                Reach::Free(_) => of_nested(&[], body, own, reach, out),
                Reach::All(_) => {
                    out.extend(own);
                    of_nested(&[], body, Vec::new(), reach, out);
                }
            }
        }
        StmtKind::Not(body, false) => body.iter().for_each(|s| of_stmt(s, reach, out)),
        StmtKind::Some(names) if matches!(reach, Reach::All(_)) => {
            out.extend(names.iter().map(|(name, _)| name.clone()));
        }
        StmtKind::Not(body, true) if !matches!(reach, Reach::Direct(_)) => {
            of_nested(&[], body, Vec::new(), reach, out);
        }
        StmtKind::And(a, b) | StmtKind::Or(a, b) if !matches!(reach, Reach::Direct(_)) => {
            of_nested(&[], a, Vec::new(), reach, out);
            of_nested(&[], b, Vec::new(), reach, out);
        }
        StmtKind::Some(_) | StmtKind::Not(_, true) | StmtKind::And(..) | StmtKind::Or(..) => {}
    }
    for (target, value) in &stmt.with {
        // A target that is only a name is a path or a function, and not a variable.
        if written(target).is_none() {
            of_term(target, reach, out);
        }
        // In `with f as count`, the value is the name of a function.
        if !written(value).is_some_and(|name| reach.is_function(&name.join("."))) {
            of_term(value, reach, out);
        }
    }
}

/// Adds the names that a statement declares to `out`.
pub fn declared(stmt: &Stmt, known: &Known, out: &mut Vec<Name>) {
    fn pattern(term: &Term, out: &mut Vec<Name>) {
        match &term.kind {
            TermKind::Var(name) => out.push(name.clone()),
            TermKind::Array(items) => items.iter().for_each(|t| pattern(t, out)),
            TermKind::Object(entries) => entries.iter().for_each(|(_, v)| pattern(v, out)),
            _ => {}
        }
    }
    match &stmt.kind {
        StmtKind::Assign(left, _) => pattern(left, out),
        StmtKind::Some(names) => out.extend(names.iter().map(|(name, _)| name.clone())),
        StmtKind::SomeIn(key, value, domain) => {
            if let Some(names) = known.declared.borrow().get(&std::ptr::from_ref(stmt)) {
                return out.extend_from_slice(names);
            }
            let mut names = Vec::new();
            key.iter().for_each(|k| pattern(k, &mut names));
            pattern(value, &mut names);
            let read = set_of_term(domain, Reach::All(known.added));
            // A name that the domain also has isn't declared. See `Resolver::some_in`.
            names.retain(|name| !read.contains(name));
            out.extend_from_slice(&names);
            known.declared.borrow_mut().insert(stmt, names);
        }
        _ => {}
    }
}

/// Adds the names that can't refer to a rule or import anywhere in the body of this statement
/// to `out`. These are all names in the pattern of a `:=` or a `some … in`, whether the pattern
/// declares them or not (`declaredVars` in OPA's `v1/ast/compile.go`). For example,
/// `some input.xs[k] in ys` iterates over the keys of `input.xs`, even if there is a rule `k`.
pub fn hidden(stmt: &Stmt, added: &[Function], out: &mut Vec<Name>) {
    match &stmt.kind {
        StmtKind::Assign(left, _) => of_term(left, Reach::All(added), out),
        StmtKind::Some(names) => out.extend(names.iter().map(|(name, _)| name.clone())),
        StmtKind::SomeIn(key, value, _) => {
            key.iter().for_each(|k| of_term(k, Reach::All(added), out));
            of_term(value, Reach::All(added), out);
        }
        // This includes the names that a nested body declares for itself. If the body of an
        // `every` has `y := 1`, `y` doesn't refer to a rule in the outer body either.
        StmtKind::Every(_, _, _, body) | StmtKind::Not(body, _) => {
            body.iter().for_each(|s| hidden(s, added, out));
        }
        StmtKind::And(a, b) | StmtKind::Or(a, b) => {
            a.iter().chain(b).for_each(|s| hidden(s, added, out));
        }
        _ => {}
    }
}

/// Adds the names that the pattern of a `some … in` can give a value to `out`. These are all
/// names outside of nested bodies, except for those in the keys of objects and at the start of
/// references.
pub fn given(term: &Term, out: &mut Vec<Name>) {
    match &term.kind {
        TermKind::Var(name) => out.push(name.clone()),
        TermKind::Ref(_, items)
        | TermKind::Call(_, items)
        | TermKind::Array(items)
        | TermKind::Set(items) => items.iter().for_each(|item| given(item, out)),
        TermKind::Object(entries) => entries.iter().for_each(|(_, value)| given(value, out)),
        _ => {}
    }
}

/// Adds the references in the pattern of a `some … in` to `out`, each as the name at its start
/// and the names in its keys.
pub fn references(term: &Term, added: &[Function], out: &mut Vec<(Name, Vec<Name>)>) {
    match &term.kind {
        TermKind::Ref(head, path) => {
            if let TermKind::Var(head) = &head.kind {
                let mut names = Vec::new();
                path.iter()
                    .for_each(|key| of_term(key, Reach::Direct(added), &mut names));
                out.push((head.clone(), names));
            }
            path.iter().for_each(|key| references(key, added, out));
        }
        TermKind::Call(_, items) | TermKind::Array(items) | TermKind::Set(items) => {
            items.iter().for_each(|item| references(item, added, out));
        }
        TermKind::Object(entries) => entries.iter().for_each(|(key, value)| {
            references(key, added, out);
            references(value, added, out);
        }),
        _ => {}
    }
}
