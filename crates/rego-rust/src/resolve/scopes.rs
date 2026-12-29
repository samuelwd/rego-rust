//! The scopes of a rule: which names its bodies declare, and what each stands for.

use super::{Name, Reach, Resolver, Result, Scope, Var, fail, names, unsafe_var};
use crate::ast::{self, StmtKind, TermKind};
use crate::error::Location;
use crate::ir::Body;
use std::collections::HashSet;

impl Resolver<'_> {
    /// An operand of `and`, `or` or the new `not`. One without braces has no
    /// variables of its own: the statements around it must give them values.
    pub(super) fn operand(&mut self, stmts: &[ast::Stmt]) -> Result<Body> {
        if let [stmt] = stmts
            && stmt.operand
        {
            if matches!(stmt.kind, StmtKind::Assign(..)) {
                return fail(
                    &stmt.location,
                    "cannot assign vars in an operand without braces",
                );
            }
            let (mut used, mut declared) = (Vec::new(), Vec::new());
            names::of_stmt(stmt, Reach::Direct(self.added()), &mut used);
            names::declared(stmt, &self.known, &mut declared);
            let declared: HashSet<Name> = declared.into_iter().collect();
            for name in used.iter().filter(|name| !declared.contains(*name)) {
                if self.find(name).is_none() && self.global(name).is_none() {
                    return unsafe_var(name, &stmt.location);
                }
            }
        }
        self.body(stmts)
    }

    pub(super) fn declare(&mut self, name: &Name) -> Var {
        let var = Var::try_from(self.vars.len()).unwrap_or(Var::MAX);
        self.vars.push(name.clone());
        if let Some(scope) = self.scopes.last_mut() {
            scope.pending.remove(name);
            scope.names.insert(name.clone(), var);
        }
        var
    }

    /// Notes that a statement of this body declares the name.
    pub(super) fn saw(&mut self, name: &Name) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.seen.insert(name.clone());
            scope.declared.insert(name.clone());
        }
    }

    /// Notes that a pattern uses the name without declaring it.
    pub(super) fn keep(&mut self, name: &Name) {
        if self.find(name).is_none() {
            self.declare(name);
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.kept.insert(name.clone());
        }
    }

    /// Refuses a name that this body declares further down. It may stand for
    /// that of a body around this one, where a statement has it already:
    /// `y := [x | x := x + 1]`.
    pub(super) fn not_above(&self, name: &Name, at: &Location) -> Result<()> {
        match self.scopes.last() {
            Some(scope) if scope.pending.contains(name) && !self.is_seen(name) => {
                fail(at, format!("var {name} referenced above"))
            }
            _ => Ok(()),
        }
    }

    /// Refuses `every x in x` unless something declared the `x` in the domain:
    /// it is the new one, as in OPA, which has no value there. So is what the
    /// body declares, as in `every x in input.l[i] { i := x }`.
    pub(super) fn apart(
        &self,
        key: Option<&ast::Term>,
        value: &ast::Term,
        domain: &ast::Term,
        body: &[ast::Stmt],
    ) -> Result<()> {
        let mut new = Vec::new();
        let known = &self.known;
        body.iter()
            .for_each(|stmt| names::declared(stmt, known, &mut new));
        // Of no other name is anything asked.
        let mut asked: HashSet<&Name> = new.iter().collect();
        for term in key.into_iter().chain([value]) {
            if let TermKind::Var(name) = &term.kind {
                asked.insert(name);
            }
        }
        // What a comprehension of the domain has for itself stays its own.
        let hidden = names::Hidden::new(known);
        let mut read = names::set_of_term(domain, Reach::Free(&hidden));
        read.retain(|name| {
            asked.contains(name) && (self.find(name).is_some() || self.global(name).is_some())
        });
        read.extend(names::set_of_term(domain, Reach::Direct(self.added())));
        let own = self.scopes.get(self.own..).unwrap_or_default();
        let declared = |name: &Name| own.iter().any(|s| s.declared.contains(name));
        for name in &new {
            if read.contains(name) && !declared(name) {
                return unsafe_var(name, &domain.location);
            }
        }
        for term in key.into_iter().chain([value]) {
            if let TermKind::Var(name) = &term.kind
                && read.contains(name)
                && !declared(name)
            {
                return unsafe_var(name, &term.location);
            }
        }
        Ok(())
    }

    /// Starts a body's scope, with the variables it uses without declaring.
    pub(super) fn enter(&mut self, stmts: &[ast::Stmt], heads: &[&ast::Term]) -> Result<()> {
        let mut used = Vec::new();
        let mut pending = Vec::new();
        let mut hidden = Vec::new();
        for stmt in stmts {
            self.watch.check()?;
            names::hidden(stmt, self.added(), &mut hidden);
            names::of_stmt(stmt, Reach::Direct(self.added()), &mut used);
            names::declared(stmt, &self.known, &mut pending);
            self.key_names(stmt, &mut pending);
        }
        for head in heads {
            names::of_term(head, Reach::Direct(self.added()), &mut used);
        }
        let pending: HashSet<Name> = pending.into_iter().collect();
        self.scopes.push(Scope {
            hidden: hidden.into_iter().collect(),
            ..Scope::default()
        });
        used.retain(|name| {
            &**name != "_"
                && !pending.contains(name)
                && self.find(name).is_none()
                && self.global(name).is_none()
        });
        if let Some(scope) = self.scopes.last_mut() {
            scope.pending = pending;
        }
        for name in used {
            // In the body of an `every` and of a `not`, the `y` of the
            // comprehension in `z := [y | y = 1]; y := 2` is that of the body,
            // as in OPA, and has no value yet.
            let pairs = self.scopes.iter().zip(self.scopes.iter().skip(1));
            if let Some(stmt) = stmts.first()
                && pairs
                    .rev()
                    .any(|(marks, body)| marks.every && body.pending.contains(&name))
            {
                return unsafe_var(&name, &stmt.location);
            }
            if self
                .scopes
                .last()
                .is_some_and(|s| !s.names.contains_key(&name))
            {
                self.declare(&name);
            }
        }
        Ok(())
    }

    /// The names that the keys in the pattern of a `some … in` declare, as
    /// `declare_keys` does when it comes to the statement.
    fn key_names(&self, stmt: &ast::Stmt, out: &mut Vec<Name>) {
        let ast::StmtKind::SomeIn(key, value, domain) = &stmt.kind else {
            return;
        };
        let start = |name: &Name| match (self.find(name), self.global(name)) {
            (None, Some((true, _))) => Name::from("input"),
            (None, Some((false, _))) => Name::from("data"),
            _ => name.clone(),
        };
        let mut references = Vec::new();
        for term in key.iter().chain([value]) {
            names::references(term, self.added(), &mut references);
        }
        if references.is_empty() {
            return;
        }
        let around = names::set_of_term(domain, Reach::All(self.added()));
        let starts: HashSet<Name> = around.iter().map(start).collect();
        for (head, keys) in references {
            if starts.contains(&start(&head)) {
                let new = |name: &Name| &**name != "_" && !around.contains(name);
                out.extend(keys.into_iter().filter(new));
            }
        }
    }

    pub(super) fn leave(&mut self) -> Result<()> {
        let scope = self.scopes.pop().unwrap_or_default();
        // The first as it is written, so that a policy always gets the same error.
        let place = |(name, at): &(&Name, &Location)| (at.row, at.col, (*name).clone());
        match scope.unused.iter().min_by_key(place) {
            Some((name, location)) => fail(location, format!("declared var {name} unused")),
            None => Ok(()),
        }
    }

    /// The scope a name is in, and its number.
    pub(super) fn find(&self, name: &Name) -> Option<(usize, Var)> {
        let mut scopes = self.scopes.iter().enumerate().rev();
        scopes.find_map(|(at, scope)| Some((at, *scope.names.get(name)?)))
    }

    /// Where a reference that begins with this name starts: at `input`, at
    /// `data` or at a variable.
    pub(super) fn root(&self, name: &Name) -> Option<(u8, Var)> {
        match (self.find(name), self.global(name)) {
            (Some((_, var)), _) => Some((2, var)),
            (None, Some((input, _))) => Some((u8::from(input), 0)),
            (None, None) => None,
        }
    }

    /// Whether a statement of a body has used or declared the name before, for a
    /// variable that there is.
    pub(super) fn is_seen(&self, name: &Name) -> bool {
        let mut scopes = self.scopes.iter().skip(self.own);
        self.find(name).is_some() && scopes.any(|scope| scope.seen.contains(name))
    }
}
