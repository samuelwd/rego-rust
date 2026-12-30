//! Checks the types of a body's statements, like `CheckBody` in `v1/ast/check.go`, and infers the
//! types of its variables.
//!
//! Each statement is checked in the same order as in OPA: first its comprehensions, then its
//! references, and then the statement itself if it is a call or an equation.

use super::form::{Compr, Given, Head, Is, Kept, Kind, Name, Stmt, Target, Term, Withs};
use super::rules::Policy;
use super::tree::Tree;
use super::write::{SHOWN, short};
use super::{
    Function, Known, Meter, Object, Type, as_key, compare, declared, keys, or, select, unifies,
    unknown, values,
};
use crate::error::{LoadCode, LoadError, Location, cut};
use crate::ir::{Callee, Var};
use crate::program::path_text;
use crate::stack;
use crate::value::{Repr, Value};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

type Result<T> = std::result::Result<T, LoadError>;

/// What is known about the type of a variable.
#[derive(Clone, Debug)]
pub enum Slot {
    Unset,
    /// The variable was assigned an unknown type. OPA distinguishes this from a variable to
    /// which no type was assigned.
    Given,
    Is(Type),
}

/// The types of `input` and `data` for a statement. Each layer has the types that a `with`
/// changes. Later layers take precedence over earlier ones, and all layers over the types of the
/// rules.
#[derive(Clone, Default)]
pub struct Env {
    id: u32,
    layers: Vec<Rc<Tree>>,
}

/// A term, or a value nested in a constant term.
#[derive(Clone, Copy)]
enum Part<'t> {
    Term(&'t Term),
    Value(&'t Value),
}

pub struct Checker<'a> {
    meter: &'a Meter,
    policy: &'a Policy<'a>,
    tree: &'a Tree,
    names: &'a [crate::ast::Name],
    slots: Vec<Slot>,
    /// The previous types of changed variables, so that the changes can be undone.
    trail: Vec<(Var, Slot)>,
    envs: u32,
}

impl<'a> Checker<'a> {
    pub fn new(
        policy: &'a Policy<'a>,
        tree: &'a Tree,
        names: &'a [crate::ast::Name],
        vars: usize,
    ) -> Checker<'a> {
        policy.meter.make(vars / 8, 0);
        Checker {
            meter: policy.meter,
            policy,
            tree,
            names,
            slots: vec![Slot::Unset; vars],
            trail: Vec::new(),
            envs: 0,
        }
    }

    fn undo(&mut self, mark: usize) {
        while self.trail.len() > mark {
            if let Some((var, slot)) = self.trail.pop() {
                self.slots[var as usize] = slot;
            }
        }
    }

    pub fn set(&mut self, var: Var, one: Known) {
        self.meter.work(1);
        let slot = one.map_or(Slot::Given, Slot::Is);
        let before = std::mem::replace(&mut self.slots[var as usize], slot);
        self.trail.push((var, before));
    }

    pub fn var(&self, var: Var) -> Option<&Type> {
        match &self.slots[var as usize] {
            Slot::Is(one) => Some(one),
            _ => None,
        }
    }

    pub fn body(&mut self, env: &Env, body: &[Stmt]) -> Result<()> {
        for stmt in body {
            if !self.meter.work(1) {
                return Ok(());
            }
            let own = stmt.with.as_ref().map(|with| self.env(env, with));
            let env = own.as_ref().unwrap_or(env);
            self.bodies(env, stmt)?;
            self.references(env, stmt)?;
            self.replaced(env, stmt)?;
            match &stmt.kind {
                Is::Equal(a, b, _) => self.equal(env, a, b, &stmt.at)?,
                Is::Call(name, args) => self.call(env, *name, args, &stmt.at)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Checks every comprehension in a statement. As in OPA (`checkClosures`), the checker
    /// revisits nested comprehensions outside their enclosing comprehension, without the
    /// types that the enclosing comprehension gives its variables. `gives` can reuse a cached
    /// result when the environment and outer variable types match.
    fn bodies(&mut self, env: &Env, stmt: &Stmt) -> Result<()> {
        let all = |s: &mut Self, body: &[Stmt]| -> Result<()> {
            body.iter().try_for_each(|stmt| s.bodies(env, stmt))
        };
        if !self.meter.work(1) {
            return Ok(());
        }
        for (_, given) in stmt.withs().iter().flat_map(|list| list.iter()) {
            if let Given::Term(term) = given {
                self.bodies_of(env, term, &stmt.at)?;
            }
        }
        match &stmt.kind {
            Is::Term(term) => self.bodies_of(env, term, &stmt.at),
            Is::Equal(a, b, _) => {
                self.bodies_of(env, a, &stmt.at)?;
                self.bodies_of(env, b, &stmt.at)
            }
            Is::Call(_, args) => args
                .iter()
                .try_for_each(|arg| self.bodies_of(env, arg, &stmt.at)),
            Is::Every { body, .. } | Is::Not(body, _) => stack::with_room(|| all(self, body)),
            Is::Two(a, b, _) => stack::with_room(|| {
                all(self, a)?;
                all(self, b)
            }),
        }
    }

    fn bodies_of(&mut self, env: &Env, term: &Term, at: &Location) -> Result<()> {
        if !self.meter.work(1) {
            return Ok(());
        }
        match term {
            Term::Const(_) | Term::Var(_) => Ok(()),
            Term::Ref(reference) => reference
                .1
                .iter()
                .try_for_each(|key| self.bodies_of(env, key, at)),
            Term::Array(items) | Term::Set(items) => items
                .iter()
                .try_for_each(|item| self.bodies_of(env, item, at)),
            Term::Object(entries) => entries.iter().try_for_each(|(key, value)| {
                self.bodies_of(env, key, at)?;
                self.bodies_of(env, value, at)
            }),
            Term::Compr(compr) => stack::with_room(|| {
                self.gives(env, compr, at)?;
                compr
                    .body
                    .iter()
                    .try_for_each(|stmt| self.bodies(env, stmt))
            }),
        }
    }

    /// Checks a comprehension, and returns the types of its head's terms: one type, or those of
    /// the key and the value of an object comprehension.
    fn gives(&mut self, env: &Env, compr: &Compr, at: &Location) -> Result<Vec<Known>> {
        self.meter.work(1 + compr.outer.len() as u64);
        for kept in compr.kept.borrow().iter() {
            let mut outer = kept.outer.iter().zip(&compr.outer);
            if kept.env == env.id && outer.all(|(slot, var)| self.is_as(*var, slot)) {
                let failed = || LoadError::new(LoadCode::Type, at, "match error");
                return kept.gives.clone().ok_or_else(failed);
            }
        }
        let slot = |var: &Var| self.slots[*var as usize].clone();
        let outer: Vec<Slot> = compr.outer.iter().map(slot).collect();
        self.meter.make(outer.len() + 4, 0);
        let mark = self.trail.len();
        let checked = stack::with_room(|| {
            self.body(env, &compr.body)?;
            let gives = compr.gives.iter();
            Ok(gives.map(|term| self.kind(env, term)).collect::<Vec<_>>())
        });
        self.undo(mark);
        compr.kept.borrow_mut().push(Kept {
            env: env.id,
            outer,
            gives: checked.as_ref().ok().cloned(),
        });
        checked
    }

    fn is_as(&self, var: Var, slot: &Slot) -> bool {
        self.meter.work(1);
        match (&self.slots[var as usize], slot) {
            (Slot::Unset, Slot::Unset) | (Slot::Given, Slot::Given) => true,
            (Slot::Is(a), Slot::Is(b)) => compare(self.meter, Some(a), Some(b)).is_eq(),
            _ => false,
        }
    }

    /// Returns the type of a term, or `None` if it is unknown (`GetByValue`).
    pub fn kind(&mut self, env: &Env, term: &Term) -> Known {
        if !self.meter.work(1) {
            return None;
        }
        match term {
            Term::Const(value) => Some(Type::of(self.meter, value)),
            Term::Var(var) => self.var(*var).cloned(),
            Term::Array(items) => {
                let items = items.iter().map(|item| self.kind(env, item)).collect();
                Some(Type::array(self.meter, items, None))
            }
            Term::Set(items) => {
                let mut of = None;
                for item in items {
                    let item = self.kind(env, item);
                    of = or(self.meter, of, item);
                }
                Some(Type::set(self.meter, of))
            }
            Term::Object(entries) => Some(self.object(env, entries)),
            Term::Ref(reference) => self.found(env, reference.0, &reference.1),
            Term::Compr(compr) => {
                let gives = self.gives(env, compr, &Location::default()).ok()?;
                let mut gives = gives.into_iter();
                let (first, second) = (gives.next().flatten(), gives.next().flatten());
                Some(match compr.kind {
                    Kind::Array => Type::array(self.meter, Vec::new(), first),
                    Kind::Set => Type::set(self.meter, first),
                    Kind::Object => Type::object(self.meter, Vec::new(), Some((first, second))),
                })
            }
        }
    }

    /// Returns the type of an object term. Entries with constant keys have their own types. For
    /// all other entries together, OPA uses the type of the last one. Which entry is the last
    /// depends on the variable names that OPA generates, so this function uses the union of
    /// their types instead.
    fn object(&mut self, env: &Env, entries: &[(Term, Term)]) -> Type {
        let mut fixed = Vec::with_capacity(entries.len());
        let mut rest: Option<(Known, Known)> = None;
        for (key, value) in entries {
            let value = self.kind(env, value);
            match constant(self.meter, key) {
                Some(key) => fixed.push((as_key(self.meter, &key).into_owned(), value)),
                None => {
                    let key = self.kind(env, key);
                    rest = Some(match rest {
                        None => (key, value),
                        Some((keys, values)) => {
                            (or(self.meter, keys, key), or(self.meter, values, value))
                        }
                    });
                }
            }
        }
        Type::object(self.meter, fixed, rest)
    }

    /// Returns the trees of types in the order in which they are searched.
    fn trees<'e>(&self, env: &'e Env) -> impl Iterator<Item = &'e Tree> + use<'e, 'a>
    where
        'a: 'e,
    {
        let layers = env.layers.iter().rev().map(|tree| &**tree);
        layers.chain([self.tree])
    }

    /// Returns the type of a reference's value (`GetByRef`).
    fn found(&self, env: &Env, head: Head, path: &[Term]) -> Known {
        if let Head::Var(var) = head {
            return match &self.slots[var as usize] {
                Slot::Unset => None,
                Slot::Is(one) => self.along(Some(one.clone()), path),
                Slot::Given => match path.first().map(|key| constant(self.meter, key)) {
                    Some(None) => self.along(Some(Type::document(self.meter, Vec::new())), path),
                    _ => None,
                },
            };
        }
        if head == Head::Scalar {
            return None;
        }
        for tree in self.trees(env) {
            self.meter.work(1);
            let Some(mut at) = tree.start(head) else {
                continue;
            };
            let mut nth = 0;
            loop {
                self.meter.work(1);
                let Some(key) = path.get(nth) else {
                    return Some(tree.all(self.meter, at));
                };
                let child = match key {
                    Term::Const(key) => tree.child(self.meter, at, key),
                    _ => None,
                };
                if let Some(child) = child {
                    (at, nth) = (child, nth + 1);
                    continue;
                }
                if tree.whole(at).is_none() {
                    if constant(self.meter, key).is_some() {
                        break;
                    }
                    return self.along(tree.sides(self.meter, at).1, &path[nth + 1..]);
                }
                return self.along(Some(tree.all(self.meter, at)), &path[nth..]);
            }
        }
        Some(Type::Any)
    }

    /// Returns the type of the value at a path in a value of type `one` (`selectRef`).
    fn along(&self, mut one: Known, path: &[Term]) -> Known {
        for key in path {
            let of = one?;
            one = match scalar(key) {
                Some(key) => select(self.meter, &of, key),
                // The value is always empty, so there is nothing to iterate over.
                None if of.is_empty() => return Some(Type::Any),
                None => values(self.meter, &of),
            };
        }
        one
    }

    /// Returns the type of a function.
    fn function(&self, env: &Env, name: Name) -> Known {
        match name {
            Name::Template => declared::builtin("internal.template_string").cloned(),
            Name::Print => declared::builtin("internal.print").cloned(),
            Name::Function(Callee::Builtin(builtin)) => declared::builtin(builtin.name).cloned(),
            Name::Function(Callee::Func(id)) => {
                self.document(env, Head::Data, self.policy.function(id))
            }
            Name::Function(Callee::Custom(custom)) => {
                let added = self.policy.added.get(usize::from(custom.id));
                added.map(|(_, kind)| kind.clone())
            }
        }
    }

    fn document(&self, env: &Env, head: Head, path: &[Value]) -> Known {
        let mut found = self.trees(env).map(|tree| {
            self.meter.work(1);
            tree.at(self.meter, head, path)
        });
        found.find_map(|found| found).unwrap_or(Some(Type::Any))
    }

    /// Returns the types of `input` and `data` with the changes from a statement's `with`s
    /// (`withEnv`).
    fn env(&mut self, env: &Env, with: &Withs) -> Env {
        self.meter.make(env.layers.len(), 0);
        let mut layers = env.layers.clone();
        let mut puts: Vec<(Head, &[Value], Type)> = Vec::new();
        let list = with.list.borrow();
        for (target, given) in &*list {
            let (head, path) = match target {
                Target::Input(path) => (Head::Input, &path[..]),
                Target::Data(path) => (Head::Data, &path[..]),
                Target::Function(Callee::Func(id)) => (Head::Data, self.policy.function(*id)),
                Target::Function(_) => continue,
            };
            let before = self.document(env, head, path);
            // The type of a function isn't changed, because it is needed to check whether the
            // replacement fits.
            let function = matches!(before, Some(Type::Function(_)));
            if head == Head::Data {
                layers.extend(self.policy.readers(path, function));
            }
            if function {
                continue;
            }
            let given = match given {
                Given::Term(term) => self.kind(env, term),
                Given::Function(callee) => self.function(env, Name::Function(*callee)),
            };
            let either = match (before, given) {
                (Some(before), Some(given)) => or(self.meter, Some(before), Some(given)),
                _ => None,
            };
            puts.push((head, path, either.unwrap_or(Type::Any)));
        }
        if let Some((from, kinds, kept)) = &*with.kept.borrow()
            && *from == env.id
            && kept.layers.len() == layers.len() + usize::from(!puts.is_empty())
            && kinds.len() == puts.len()
            && kinds
                .iter()
                .zip(&puts)
                .all(|(a, b)| compare(self.meter, a.as_ref(), Some(&b.2)).is_eq())
        {
            return kept.clone();
        }
        let kinds = puts.iter().map(|(_, _, one)| Some(one.clone())).collect();
        if !puts.is_empty() {
            let mut tree = Tree::default();
            for (head, path, one) in puts {
                tree.put(self.meter, head, path, one);
            }
            layers.push(Rc::new(tree));
        }
        self.envs += 1;
        let made = Env {
            id: self.envs,
            layers,
        };
        *with.kept.borrow_mut() = Some((env.id, kinds, made.clone()));
        made
    }

    /// Refuses a `with` that replaces a function by one whose arguments don't match.
    fn replaced(&self, env: &Env, stmt: &Stmt) -> Result<()> {
        for (target, given) in stmt.withs().iter().flat_map(|list| list.iter()) {
            if let (Target::Function(target), Given::Function(given)) = (target, given) {
                let wants = self.function(env, Name::Function(*target));
                let has = self.function(env, Name::Function(*given));
                if let (Some(Type::Function(_)), Some(Type::Function(_))) = (&wants, &has)
                    && !unifies(self.meter, wants.as_ref(), has.as_ref())
                {
                    let message = format!(
                        "{}: arity mismatch: it takes {} and what replaces it takes {}",
                        self.name(Name::Function(*target)),
                        short(wants.as_ref()),
                        short(has.as_ref())
                    );
                    return Err(LoadError::new(LoadCode::Type, &stmt.at, message));
                }
            }
        }
        Ok(())
    }

    fn name(&self, name: Name) -> String {
        match name {
            Name::Template => "template string".into(),
            Name::Print => "print".into(),
            Name::Function(Callee::Builtin(builtin)) => builtin.name.into(),
            Name::Function(Callee::Func(id)) => path_text(self.policy.function(id)),
            Name::Function(Callee::Custom(custom)) => {
                let added = self.policy.added.get(usize::from(custom.id));
                added.map_or_else(String::new, |(name, _)| name.clone())
            }
        }
    }

    /// Checks the references in a statement, except for those in comprehensions, and infers the
    /// types of the variables in their keys.
    fn references(&mut self, env: &Env, stmt: &Stmt) -> Result<()> {
        if !self.meter.work(1) {
            return Ok(());
        }
        let at = &stmt.at;
        match &stmt.kind {
            Is::Term(term) => self.references_of(env, term, at),
            Is::Equal(a, b, _) => {
                self.references_of(env, a, at)?;
                self.references_of(env, b, at)
            }
            Is::Call(_, args) => args
                .iter()
                .try_for_each(|arg| self.references_of(env, arg, at)),
            Is::Not(body, _) => {
                stack::with_room(|| body.iter().try_for_each(|stmt| self.references(env, stmt)))
            }
            // As in OPA, the `with`s are checked here only for `every`, `and`, and `or`.
            Is::Every { domain, body, .. } => {
                self.references_of(env, domain, at)?;
                stack::with_room(|| body.iter().try_for_each(|stmt| self.references(env, stmt)))?;
                self.targets(env, stmt)
            }
            Is::Two(a, b, _) => {
                stack::with_room(|| {
                    let mut both = a.iter().chain(b);
                    both.try_for_each(|stmt| self.references(env, stmt))
                })?;
                self.targets(env, stmt)
            }
        }
    }

    fn targets(&mut self, env: &Env, stmt: &Stmt) -> Result<()> {
        for (target, given) in stmt.withs().iter().flat_map(|list| list.iter()) {
            let (head, path) = match target {
                Target::Input(path) => (Head::Input, path),
                Target::Data(path) => (Head::Data, path),
                Target::Function(callee) => {
                    return self.is_function(Name::Function(*callee), &stmt.at);
                }
            };
            self.meter.work(path.len() as u64);
            let keys: Vec<Term> = path.iter().cloned().map(Term::Const).collect();
            self.reference(env, head, &keys, &stmt.at)?;
            match given {
                Given::Term(term) => self.references_of(env, term, &stmt.at)?,
                Given::Function(callee) => {
                    return self.is_function(Name::Function(*callee), &stmt.at);
                }
            }
        }
        Ok(())
    }

    fn is_function(&self, name: Name, at: &Location) -> Result<()> {
        let message = format!("undefined ref: {} is a function", self.name(name));
        Err(LoadError::new(LoadCode::Type, at, message))
    }

    fn references_of(&mut self, env: &Env, term: &Term, at: &Location) -> Result<()> {
        if !self.meter.work(1) {
            return Ok(());
        }
        match term {
            Term::Const(_) | Term::Var(_) | Term::Compr(_) => Ok(()),
            Term::Ref(reference) => {
                let (head, keys) = &**reference;
                self.reference(env, *head, keys, at)?;
                keys.iter()
                    .try_for_each(|key| self.references_of(env, key, at))
            }
            Term::Array(items) | Term::Set(items) => items
                .iter()
                .try_for_each(|item| self.references_of(env, item, at)),
            Term::Object(entries) => entries.iter().try_for_each(|(key, value)| {
                self.references_of(env, key, at)?;
                self.references_of(env, value, at)
            }),
        }
    }

    /// Checks a single reference (`checkApply` and `checkRef`).
    fn reference(&mut self, env: &Env, head: Head, path: &[Term], at: &Location) -> Result<()> {
        let refuse = |s: &Self, upto: usize, why: String| {
            let name = s.path(head, &path[..upto]);
            let message = format!("undefined ref: {name}: {why}");
            Err(LoadError::new(LoadCode::Type, at, message))
        };
        if let Some(function @ Type::Function(_)) = self.found(env, head, path) {
            let why = format!("a function {} is no value", short(Some(&function)));
            return refuse(self, path.len(), why);
        }
        if let Head::Var(var) = head {
            let one = match self.slots[var as usize].clone() {
                Slot::Is(one) => one,
                slot => {
                    if let (Slot::Given, Some(key)) = (slot, path.first()) {
                        self.text_key(env, key)
                            .or_else(|why| refuse(self, 1, why))?;
                    }
                    self.set(var, Some(Type::Any));
                    Type::Any
                }
            };
            return self
                .steps(env, Some(one), path)
                .or_else(|(nth, why)| refuse(self, nth, why));
        }
        let trees: Vec<&Tree> = self.trees(env).collect();
        self.meter.work(trees.len() as u64);
        for tree in trees {
            let Some(mut place) = tree.start(head) else {
                continue;
            };
            let mut nth = 0;
            loop {
                if let Some(whole) = tree.whole(place) {
                    return self
                        .steps(env, Some(whole.clone()), &path[nth..])
                        .or_else(|(more, why)| refuse(self, nth + more, why));
                }
                let Some(key) = path.get(nth) else {
                    return Ok(());
                };
                self.meter.work(1);
                if nth < 2 && !matches!(key, Term::Var(_) | Term::Const(Value(Repr::String(..)))) {
                    let key = self.kind(env, key);
                    let why = format!("expected a string, found {}", short(key.as_ref()));
                    return refuse(self, nth + 1, why);
                }
                let child = match key {
                    Term::Var(var) => {
                        let wants = tree.sides(self.meter, place).0;
                        match self.var(*var) {
                            Some(has) if !unifies(self.meter, wants.as_ref(), Some(has)) => {
                                let why = other_key(Some(has), wants.as_ref());
                                return refuse(self, nth + 1, why);
                            }
                            Some(_) => {}
                            None => self.set(*var, wants),
                        }
                        None
                    }
                    Term::Const(key) => tree.child(self.meter, place, key),
                    _ => None,
                };
                match child {
                    Some(child) => (place, nth) = (child, nth + 1),
                    None => break,
                }
            }
        }
        // No tree supplied a definite type for this path. A variable key can still select a
        // rule, so check the path starting with `Any`.
        self.steps(env, Some(Type::Any), path)
            .or_else(|(nth, why)| refuse(self, nth, why))
    }

    /// Checks that the first key of a reference can be a string. This is required if the
    /// reference starts with a variable that was assigned an unknown type ([`Slot::Given`]).
    fn text_key(&mut self, env: &Env, key: &Term) -> std::result::Result<(), String> {
        let has = match key {
            Term::Var(var) => match self.var(*var) {
                Some(has) => Some(has.clone()),
                None => {
                    self.set(*var, Some(Type::String));
                    return Ok(());
                }
            },
            key => self.kind(env, key),
        };
        match unifies(self.meter, has.as_ref(), Some(&Type::String)) {
            true => Ok(()),
            false => Err(other_key(has.as_ref(), Some(&Type::String))),
        }
    }

    /// Checks the keys of a path one by one, starting at a value of type `one` (`checkRefLeaf`).
    /// An error includes the number of keys up to the place of the error.
    fn steps(
        &mut self,
        env: &Env,
        mut one: Known,
        path: &[Term],
    ) -> std::result::Result<(), (usize, String)> {
        for (nth, key) in path.iter().enumerate() {
            let fail = |why: String| Err((nth + 1, why));
            if !self.meter.work(1) {
                return Ok(());
            }
            if let Some(of) = one.as_ref().filter(|one| one.is_empty()) {
                // Iteration over an empty value is allowed. A scalar constant key always fails,
                // and a variable with an incompatible key type can still fail.
                if scalar(key).is_some() {
                    return fail("it's always empty".into());
                }
                let Term::Var(var) = key else {
                    return Ok(());
                };
                let wants = keys(self.meter, of);
                match self.var(*var) {
                    None => self.set(*var, Some(Type::Any)),
                    Some(has) => {
                        if wants.is_some() && !unifies(self.meter, Some(has), wants.as_ref()) {
                            return fail(other_key(Some(has), wants.as_ref()));
                        }
                    }
                }
                return Ok(());
            }
            let wants = one.as_ref().and_then(|one| keys(self.meter, one));
            let (Some(of), Some(wants)) = (one, wants) else {
                return Err((nth, "it isn't an array, an object or a set".into()));
            };
            if let Some(key) = scalar(key) {
                let next = select(self.meter, &of, key);
                if next.is_none() {
                    return fail(no_key(&of));
                }
                one = next;
                continue;
            }
            match key {
                Term::Var(var) => match self.var(*var) {
                    Some(has) => {
                        if !unifies(self.meter, Some(has), Some(&wants)) {
                            return fail(other_key(Some(has), Some(&wants)));
                        }
                    }
                    None => self.set(*var, Some(wants)),
                },
                key => {
                    if !self.unify_one(env, Part::Term(key), Some(&wants), false) {
                        let has = self.kind(env, key);
                        return fail(other_key(has.as_ref(), Some(&wants)));
                    }
                }
            }
            one = values(self.meter, &of);
        }
        Ok(())
    }

    /// Returns the text of a reference, for an error message.
    fn path(&self, head: Head, path: &[Term]) -> String {
        let name = |var: &Var| self.names.get(*var as usize).map_or("_", |name| name);
        let mut out = match &head {
            Head::Input => "input",
            Head::Data => "data",
            Head::Scalar => "_",
            Head::Var(var) => name(var),
        }
        .to_string();
        for key in path {
            match key {
                Term::Const(key) => {
                    let whole = path_text(std::slice::from_ref(key));
                    out.push_str(whole.strip_prefix("data").unwrap_or(&whole));
                }
                Term::Var(var) => out.push_str(&format!("[{}]", name(var))),
                _ => out.push_str("[_]"),
            }
        }
        cut(out, SHOWN)
    }

    fn equal(&mut self, env: &Env, a: &Term, b: &Term, at: &Location) -> Result<()> {
        let (left, right) = (self.kind(env, a), self.kind(env, b));
        if self.unify_two(env, Part::Term(a), &left, Part::Term(b), &right) {
            return Ok(());
        }
        Err(no_match(left.as_ref(), right.as_ref(), at))
    }

    fn call(&mut self, env: &Env, name: Name, args: &[Term], at: &Location) -> Result<()> {
        if let Name::Function(Callee::Builtin(builtin)) = name
            && let "internal.member_2" | "internal.member_3" = builtin.name
        {
            self.member(env, args, builtin.arity, at)?;
        }
        let fail = |s: &Self, why: String| {
            let message = format!("{}: {why}", s.name(name));
            Err(LoadError::new(LoadCode::Type, at, message))
        };
        let function: Arc<Function> = match self.function(env, name) {
            Some(Type::Function(function)) => function,
            // The function's rules have an error, or read something that a `with` replaces.
            Some(Type::Any) => return Ok(()),
            _ => return fail(self, "undefined function".into()),
        };
        let takes = function.args.len() + usize::from(function.result.is_some());
        if args.len() > takes && function.more.is_none() {
            let why = format!("too many arguments: takes {takes}, has {}", args.len());
            return fail(self, why);
        }
        if args.len() < function.args.len() {
            let why = format!("too few arguments: takes {takes}, has {}", args.len());
            return fail(self, why);
        }
        let had: Vec<Known> = args.iter().map(|arg| self.kind(env, arg)).collect();
        let results = [&function.result];
        let wants = function
            .args
            .iter()
            .chain(results.into_iter().filter(|r| r.is_some()));
        let wants = wants.chain(std::iter::repeat(&function.more));
        for (nth, ((arg, had), wants)) in args.iter().zip(&had).zip(wants).enumerate() {
            let known = !unknown(had.as_ref());
            if (known && !unifies(self.meter, had.as_ref(), wants.as_ref()))
                || !self.unify_one(env, Part::Term(arg), wants.as_ref(), false)
            {
                let has = match known {
                    true => had.clone(),
                    false => self.kind(env, arg),
                };
                let what = match nth == function.args.len() {
                    true => "result".into(),
                    false => format!("argument {}", nth + 1),
                };
                let (wants, has) = (short(wants.as_ref()), short(has.as_ref()));
                return fail(
                    self,
                    format!("invalid argument(s): {what}: expected {wants}, found {has}"),
                );
            }
        }
        Ok(())
    }

    /// Checks `x in xs` and `k, x in xs` (`checkExprMember`).
    fn member(&mut self, env: &Env, args: &[Term], arity: usize, at: &Location) -> Result<()> {
        let Some(all) = args.get(arity - 1).and_then(|all| self.kind(env, all)) else {
            return Ok(());
        };
        let Some(of) = values(self.meter, &all) else {
            return Ok(());
        };
        if arity == 3 {
            let keys = keys(self.meter, &all);
            self.operand(env, &args[0], keys, at)?;
        }
        self.operand(env, &args[arity - 2], Some(of), at)
    }

    fn operand(&mut self, env: &Env, term: &Term, wants: Known, at: &Location) -> Result<()> {
        if unknown(wants.as_ref()) {
            return Ok(());
        }
        let has = self.kind(env, term);
        if (!unknown(has.as_ref()) && !unifies(self.meter, has.as_ref(), wants.as_ref()))
            || !self.unify_one(env, Part::Term(term), wants.as_ref(), false)
        {
            return Err(no_match(has.as_ref(), wants.as_ref(), at));
        }
        Ok(())
    }

    fn part(&mut self, env: &Env, part: Part) -> Known {
        match part {
            Part::Term(term) => self.kind(env, term),
            Part::Value(value) => Some(Type::of(self.meter, value)),
        }
    }

    /// Returns whether two terms can be equal (`unify2`). Infers the types of the variables in
    /// each term from the other term.
    fn unify_two(&mut self, env: &Env, a: Part, left: &Known, b: Part, right: &Known) -> bool {
        if !self.meter.work(1) {
            return true;
        }
        match (unknown(left.as_ref()), unknown(right.as_ref())) {
            (true, false) => return self.unify_one(env, a, right.as_ref(), false),
            (false, true) => return self.unify_one(env, b, left.as_ref(), false),
            (false, false) => return unifies(self.meter, left.as_ref(), right.as_ref()),
            (true, true) => {}
        }
        let (var_a, var_b) = (a.var(), b.var());
        match (var_a, var_b) {
            (Some(_), Some(_)) => return self.unify_free(env, a, b),
            (Some(_), None) if b.is_pattern() => return self.unify_free(env, b, a),
            (None, Some(_)) if a.is_pattern() => return self.unify_free(env, a, b),
            (Some(var), None) | (None, Some(var)) => {
                let other = if var_a.is_some() { b } else { a };
                if matches!(other, Part::Term(Term::Ref(_))) {
                    return self.unify_one(
                        env,
                        Part::Term(&Term::Var(var)),
                        Some(&Type::Any),
                        false,
                    );
                }
            }
            (None, None) => {
                if a.is_pattern() {
                    return stack::with_room(|| self.unify_parts(env, a, b));
                }
            }
        }
        if var_a.is_some() && left.is_none() && right.is_some() {
            return self.unify_one(env, a, right.as_ref(), false);
        }
        if var_b.is_some() && right.is_none() && left.is_some() {
            return self.unify_one(env, b, left.as_ref(), false);
        }
        false
    }

    /// Unifies a pattern that has unknown types with a variable of unknown type. All variables in
    /// the pattern get the type `Any`.
    fn unify_free(&mut self, env: &Env, pattern: Part, var: Part) -> bool {
        if !self.unify_one(env, pattern, Some(&Type::Any), false) {
            return false;
        }
        let kind = self.part(env, pattern);
        self.unify_one(env, var, kind.as_ref(), false)
    }

    fn unify_parts<'t>(&mut self, env: &Env, a: Part<'t>, b: Part<'t>) -> bool {
        let pairs: Vec<(Part, Part)> = match (
            a.items(self.meter),
            b.items(self.meter),
            a.entries(self.meter),
            b.entries(self.meter),
        ) {
            (Some(a), Some(b), _, _) => {
                if a.len() != b.len() {
                    return false;
                }
                a.into_iter().zip(b).collect()
            }
            (_, _, Some(a), Some(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                self.meter.work(a.len() as u64);
                let meter = self.meter;
                let names = |(key, value): (Part<'t>, Part<'t>)| Some((key.name(meter)?, value));
                let b: HashMap<Key, Part> = b.into_iter().rev().filter_map(names).collect();
                let pair =
                    |(key, value): (Part<'t>, Part<'t>)| Some((value, *b.get(&key.name(meter)?)?));
                match a.into_iter().map(pair).collect() {
                    Some(pairs) => pairs,
                    None => return false,
                }
            }
            _ => return false,
        };
        pairs.into_iter().all(|(a, b)| {
            let left = self.part(env, a);
            let right = self.part(env, b);
            self.unify_two(env, a, &left, b, &right)
        })
    }

    /// Returns whether a term can have a type (`unify1`). Infers the types of the term's
    /// variables. If `either` is true, a variable that already has a type gets the union of that
    /// type and the new one.
    fn unify_one(&mut self, env: &Env, part: Part, wants: Option<&Type>, either: bool) -> bool {
        if !self.meter.work(1) {
            return true;
        }
        let term = match part {
            Part::Term(Term::Var(var)) => {
                if either {
                    let had = self.var(*var).cloned();
                    let one = or(self.meter, had, wants.cloned());
                    self.set(*var, one);
                    return true;
                }
                return match self.var(*var) {
                    Some(has) => unifies(self.meter, Some(has), wants),
                    None => {
                        self.set(*var, wants.cloned());
                        true
                    }
                };
            }
            Part::Term(term @ (Term::Ref(_) | Term::Compr(_))) => {
                let has = self.kind(env, term);
                return unifies(self.meter, has.as_ref(), wants);
            }
            part => part,
        };
        let (items, entries, set) = (
            term.items(self.meter),
            term.entries(self.meter),
            term.members(self.meter),
        );
        if items.is_none() && entries.is_none() && set.is_none() {
            let has = self.part(env, term);
            return unifies(self.meter, has.as_ref(), wants);
        }
        match wants {
            Some(Type::Any) => {
                let parts = items.or(set).unwrap_or_default().into_iter();
                let entries = entries.unwrap_or_default().into_iter();
                let parts: Vec<Part> = parts.chain(entries.flat_map(|(k, v)| [k, v])).collect();
                stack::with_room(|| {
                    for part in parts {
                        self.unify_one(env, part, Some(&Type::Any), true);
                    }
                });
                true
            }
            Some(Type::OneOf(one)) => {
                let mut fits = false;
                for one in &one.of {
                    fits |= self.unify_one(env, term, Some(one), true);
                }
                fits
            }
            Some(Type::Array(array)) => {
                let Some(items) = items else { return false };
                if items.len() != array.fixed.len() && array.rest.is_none() {
                    return false;
                }
                stack::with_room(|| {
                    let mut items = items.into_iter().enumerate();
                    items.all(|(nth, item)| self.unify_one(env, item, array.at(nth), either))
                })
            }
            Some(Type::Object(object)) => {
                let Some(entries) = entries else {
                    return false;
                };
                stack::with_room(|| self.unify_object(env, &entries, object, either))
            }
            Some(Type::Set(set_of)) => {
                let Some(items) = set else { return false };
                stack::with_room(|| {
                    let of = set_of.of.as_ref();
                    let mut items = items.into_iter();
                    items.all(|item| self.unify_one(env, item, of, either))
                })
            }
            _ => false,
        }
    }

    fn unify_object(
        &mut self,
        env: &Env,
        entries: &[(Part, Part)],
        object: &Arc<Object>,
        either: bool,
    ) -> bool {
        if entries.len() != object.fixed.len() && object.rest_value().is_none() {
            return false;
        }
        entries.iter().all(|(key, value)| {
            let key = match key {
                Part::Value(key) => Some((*key).clone()),
                Part::Term(key) => constant(self.meter, key),
            };
            match key {
                Some(key) => {
                    let one = select(
                        self.meter,
                        &Type::Object(Arc::clone(object)),
                        &as_key(self.meter, &key),
                    );
                    one.is_some() && self.unify_one(env, *value, one.as_ref(), either)
                }
                None => {
                    self.unify_one(env, *value, Some(&Type::Any), either);
                    true
                }
            }
        })
    }
}

impl<'t> Part<'t> {
    fn var(self) -> Option<Var> {
        match self {
            Part::Term(Term::Var(var)) => Some(*var),
            _ => None,
        }
    }

    /// Returns whether the part is an array or an object.
    fn is_pattern(self) -> bool {
        matches!(
            self,
            Part::Term(
                Term::Array(_)
                    | Term::Object(_)
                    | Term::Const(Value(Repr::Array(_) | Repr::Object(_)))
            ) | Part::Value(Value(Repr::Array(_) | Repr::Object(_)))
        )
    }

    /// Returns the value of a constant part.
    fn value(self) -> Option<&'t Value> {
        match self {
            Part::Value(value) | Part::Term(Term::Const(value)) => Some(value),
            Part::Term(_) => None,
        }
    }

    fn items(self, meter: &Meter) -> Option<Vec<Part<'t>>> {
        if let Part::Term(Term::Array(items)) = self {
            return Some(listed(meter, items.iter().map(Part::Term)));
        }
        let list = self.value().filter(|v| matches!(v.0, Repr::Array(_)));
        Some(listed(meter, list?.items()?.iter().map(Part::Value)))
    }

    fn members(self, meter: &Meter) -> Option<Vec<Part<'t>>> {
        if let Part::Term(Term::Set(items)) = self {
            return Some(listed(meter, items.iter().map(Part::Term)));
        }
        let list = self.value().filter(|v| matches!(v.0, Repr::Set(_)));
        Some(listed(meter, list?.items()?.iter().map(Part::Value)))
    }

    fn entries(self, meter: &Meter) -> Option<Vec<(Part<'t>, Part<'t>)>> {
        if let Part::Term(Term::Object(entries)) = self {
            let entries = entries.iter();
            let entries = entries.map(|(k, v)| (Part::Term(k), Part::Term(v)));
            return Some(listed(meter, entries));
        }
        let pairs = self.value()?.pairs()?.iter();
        let pairs = pairs.map(|(k, v)| (Part::Value(k), Part::Value(v)));
        Some(listed(meter, pairs))
    }

    /// Returns the form in which this part is compared with other keys, or `None` if it isn't a
    /// variable or a constant.
    fn name(self, meter: &Meter) -> Option<Key> {
        match self {
            Part::Value(value) => {
                // The caller calculates the hash of the key, which reads the whole value.
                meter.read(value);
                Some(Key::Value(value.clone()))
            }
            Part::Term(Term::Var(var)) => Some(Key::Var(*var)),
            Part::Term(term) => {
                let value = constant(meter, term)?;
                meter.read(&value);
                Some(Key::Value(value))
            }
        }
    }
}

/// Collects the parts of a term in a list. This counts one step for every eight parts.
pub fn listed<T>(meter: &Meter, parts: impl ExactSizeIterator<Item = T>) -> Vec<T> {
    meter.work(parts.len() as u64 / 8);
    parts.collect()
}

/// A key of an object term, for a comparison with other keys.
#[derive(PartialEq, Eq, Hash)]
enum Key {
    Var(Var),
    Value(Value),
}

/// Returns the value of a term that is a scalar constant.
fn scalar(term: &Term) -> Option<&Value> {
    match term {
        Term::Const(value) if super::form::is_scalar(value) => Some(value),
        _ => None,
    }
}

/// Returns the value of a term that has only constants, or `None` for any other term.
pub fn constant(meter: &Meter, term: &Term) -> Option<Value> {
    let one = |term: &Term| constant(meter, term);
    let all = |items: &[Term]| items.iter().map(one).collect::<Option<Vec<Value>>>();
    meter.work(1);
    let made = match term {
        Term::Const(value) => return Some(value.clone()),
        Term::Array(items) => Value::array(all(items)?),
        Term::Set(items) => Value::set(all(items)?),
        Term::Object(entries) => {
            let entries = entries.iter();
            let entries = entries.map(|(key, value)| Some((one(key)?, one(value)?)));
            Value::object(entries.collect::<Option<_>>()?)
        }
        Term::Var(_) | Term::Ref(_) | Term::Compr(_) => return None,
    };
    // Sets and objects are sorted, which compares their members. The steps for that are
    // counted as for a copy.
    meter.copy(&made);
    Some(made)
}

fn no_match(left: Option<&Type>, right: Option<&Type>, at: &Location) -> LoadError {
    let message = format!("match error: {} never equals {}", short(left), short(right));
    LoadError::new(LoadCode::Type, at, message)
}

fn other_key(has: Option<&Type>, wants: Option<&Type>) -> String {
    format!("expected {} as the key, found {}", short(wants), short(has))
}

fn no_key(of: &Type) -> String {
    /// The maximum number of keys in an error message.
    const NAMED: usize = 10;
    if let Type::Object(object) = of
        && !object.fixed.is_empty()
        && object.rest.is_none()
    {
        let keys = object
            .fixed
            .iter()
            .map(|(key, _)| cut(key.to_string(), SHOWN));
        let mut keys: Vec<String> = keys.take(NAMED + 1).collect();
        if keys.len() > NAMED {
            keys[NAMED] = "...".into();
        }
        return format!("there is no such key; it has {}", keys.join(", "));
    }
    format!("there is no such key in {}", short(Some(of)))
}
