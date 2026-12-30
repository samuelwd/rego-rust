//! Resolves the functions that are called, and the targets and values of `with`.

use super::names::{self, Reach};
use super::{Domain, Resolver, Result, fail};
use crate::ast::{self, Name, StmtKind, TermKind};
use crate::builtins;
use crate::error::{LoadCode, LoadError, Location};
use crate::function;
use crate::ir::{Callee, Custom, Head, Kind, Replacement, Target, Term, With};
use crate::lower::undeclared;
use crate::program::path_text;
use crate::value::{Repr, Value};
use std::collections::HashSet;

impl Resolver<'_> {
    /// Returns the function with this name, and its number of parameters.
    ///
    /// A variable, rule, or import hides every built-in function whose name starts with the
    /// same part. This includes the functions of operators. After `startswith := false`, the
    /// call `startswith("a", "a")` is an error, and after `lt := 1`, so is `1 < 2`.
    pub(super) fn callee(&self, name: &[Name], at: &Location) -> Result<(Callee, usize)> {
        let undefined = |name: String| {
            let message = format!("undefined function {name}");
            Err(LoadError::new(LoadCode::Type, at, message))
        };
        if self
            .scopes
            .last()
            .is_some_and(|s| s.pending.contains(&name[0]))
        {
            return fail(at, format!("var {} referenced above", name[0]));
        }
        if self.find(&name[0]).is_some() {
            return undefined(name.join("."));
        }
        if let Some((input, mut path)) = self.global(&name[0]) {
            path.extend(name[1..].iter().cloned().map(Value::string));
            let function = self.symbols.functions.get(&path).filter(|_| !input);
            return match function {
                Some((id, arity)) => Ok((Callee::Func(*id), *arity)),
                None if input => undefined(name.join(".")),
                None => undefined(path_text(&path)),
            };
        }
        let name = name.join(".");
        self.is_allowed(&name, at)?;
        self.refuse_off(&name, at)?;
        if let Some(builtin) = builtins::find(&name) {
            return Ok((Callee::Builtin(builtin), builtin.arity));
        }
        let functions = self.added();
        if let Some(id) = function::find(functions, &name) {
            let arity = functions[id].signature.parameters.len();
            let small = |of: usize| u16::try_from(of).unwrap_or(u16::MAX);
            let custom = Custom {
                id: small(id),
                arity: small(arity),
                after: small(builtins::before(&name)),
                varies: functions[id].nondeterministic,
            };
            return Ok((Callee::Custom(custom), arity));
        }
        refuse_unsupported(&name, at)?;
        undefined(name)
    }

    /// Refuses `=` or `:=` if a rule, import, or variable has the name of the operator's
    /// function (`eq` or `assign`).
    pub(super) fn is_free(&self, name: &str, at: &Location) -> Result<()> {
        let name: Name = name.into();
        if self.find(&name).is_some() || self.global(&name).is_some() {
            let message = format!("undefined function {name}");
            return Err(LoadError::new(LoadCode::Type, at, message));
        }
        Ok(())
    }

    /// Refuses a built-in function that `Host::allowed_builtins` doesn't have,
    /// with the error that OPA returns for an unknown function. Functions that
    /// the program added are always allowed.
    pub(super) fn is_allowed(&self, name: &str, at: &Location) -> Result<()> {
        if self.symbols.host.allows(name) || function::find(self.added(), name).is_some() {
            return Ok(());
        }
        let message = format!("undefined function {name}");
        Err(LoadError::new(LoadCode::Type, at, message))
    }

    /// Returns the location and arguments of a built-in `print` call, either on its own or
    /// under Rego v1 `not`. As in OPA, that `not` and any `with` have no effect. The statement
    /// always holds.
    pub(super) fn print<'t>(&self, stmt: &'t ast::Stmt) -> Option<(&'t Location, &'t [ast::Term])> {
        match &stmt.kind {
            StmtKind::Term(term) => match &term.kind {
                TermKind::Call(name, args)
                    if name.len() == 1
                        && &*name[0] == "print"
                        && self.global(&name[0]).is_none() =>
                {
                    Some((&term.location, args))
                }
                _ => None,
            },
            StmtKind::Not(body, false) => match &body[..] {
                [one] => self.print(one),
                _ => None,
            },
            _ => None,
        }
    }

    /// Resolves the arguments of `print`, each as the set of its values. Fails if an argument
    /// has a `_` outside a nested body, or a variable that can't have a value there
    /// (`is_from_before`).
    pub(super) fn printed(&mut self, args: &[ast::Term], at: &Location) -> Result<Kind> {
        for arg in args {
            let mut used = Vec::new();
            names::of_term(arg, Reach::Direct(self.added()), &mut used);
            let unknown = |name: &&Name| &***name == "_" || self.is_from_before(name);
            if let Some(name) = used.iter().find(unknown) {
                return Err(undeclared(name, &arg.location));
            }
        }
        let sets = args.iter().map(|arg| self.values_of(arg, &[], at));
        Ok(Kind::Print(sets.collect::<Result<_>>()?))
    }

    /// Records the variables that a call of `print` uses, even if the call is then removed. As
    /// in OPA, this can be the only use of a variable that `some` or `every` declares. Fails if
    /// a later statement of the body declares one of the variables.
    pub(super) fn used_by_print(&mut self, args: &[ast::Term], at: &Location) -> Result<()> {
        let mut direct = Vec::new();
        args.iter()
            .for_each(|arg| names::of_term(arg, Reach::Direct(self.added()), &mut direct));
        for name in &direct {
            self.not_above(name, at)?;
        }
        let mut used = Vec::new();
        let hidden = names::Hidden::new(&self.known);
        args.iter()
            .for_each(|arg| names::of_term(arg, Reach::Free(&hidden), &mut used));
        for name in &used {
            if let Some((scope, _)) = self.find(name) {
                self.scopes[scope].unused.remove(name);
            }
        }
        Ok(())
    }

    /// Resolves the domain of an `every`.
    pub(super) fn domain(&mut self, term: &ast::Term) -> Result<Term> {
        let inner = Domain {
            from: self.scopes.len(),
            read: HashSet::new(),
        };
        let around = self.domain.replace(inner);
        let term = self.term(term);
        let inner = std::mem::replace(&mut self.domain, around);
        if let (Some(around), Some(inner)) = (&mut self.domain, inner) {
            around.read.extend(inner.read);
        }
        term
    }

    /// Returns whether the name is a variable from outside the domain of the current `every`,
    /// and isn't an argument of the rule or already read in the current comprehension. In a
    /// comprehension of the domain, OPA refuses such a variable in a call of `print`
    /// (`rewritePrintCalls` in `v1/ast/compile.go` processes the domain separately from the
    /// statements before the `every`).
    fn is_from_before(&self, name: &Name) -> bool {
        let (Some(domain), Some((scope, var))) = (&self.domain, self.find(name)) else {
            return false;
        };
        (1..domain.from).contains(&scope) && !domain.read.contains(&var)
    }

    /// Resolves `with target as value`.
    /// <https://www.openpolicyagent.org/docs/policy-reference/keywords/with>
    pub(super) fn with(&mut self, (target, value): &(ast::Term, ast::Term)) -> Result<With> {
        let at = &target.location;
        let name = match names::written(target) {
            Some(name) if !matches!(&*name[0], "input") => name,
            _ => Vec::new(),
        };
        // The target is a function, which is replaced by another function or a value.
        if !name.is_empty()
            && let Some(callee) = self.function(&name)
        {
            if let Callee::Builtin(builtin) = callee.0 {
                let own = builtin.name.starts_with("internal.");
                if own || matches!(builtin.name, "rego.metadata.chain" | "rego.metadata.rule") {
                    let message = format!("with keyword cannot replace {}", builtin.name);
                    return fail(at, message);
                }
            }
            let named = names::written(value).filter(|name| self.find(&name[0]).is_none());
            let by = named.as_ref().and_then(|name| self.function(name));
            if by.is_none()
                && let Some(name) = named
            {
                let is_builtin = self.global(&name[0]).is_none();
                let name = name.join(".");
                if is_builtin && builtins::is_known(&name) {
                    self.is_allowed(&name, at)?;
                }
                self.refuse_off(&name, at)?;
                refuse_unsupported(&name, at)?;
            }
            let value = match by {
                Some((by, arity)) => {
                    if arity != callee.1 {
                        let message = format!(
                            "{}: arity mismatch: it takes {} arguments and what replaces it takes {arity}",
                            name.join("."),
                            callee.1
                        );
                        return Err(LoadError::new(LoadCode::Type, at, message));
                    }
                    Replacement::Call(by)
                }
                None => Replacement::Term(self.term(value)?),
            };
            return Ok(With {
                target: Target::Call(callee.0),
                value,
            });
        }
        let is_builtin = name
            .first()
            .is_some_and(|first| self.global(first).is_none());
        let name = name.join(".");
        if is_builtin && builtins::is_known(&name) {
            self.is_allowed(&name, at)?;
        }
        self.refuse_off(&name, at)?;
        refuse_unsupported(&name, at)?;
        let Term::Ref(reference) = self.term(target)? else {
            return fail(
                at,
                "with keyword target must reference existing input, data, or a function",
            );
        };
        let (head, path) = *reference;
        let path = path
            .into_iter()
            .map(|key| match key {
                Term::Const(key @ Value(Repr::String(..))) => Ok(key),
                Term::Const(_) => fail(at, "with keyword target must have texts as its keys"),
                _ => fail(at, "with keyword target must not contain variables"),
            })
            .collect::<Result<Vec<Value>>>()?;
        let target = match head {
            Head::Input => Target::Input(path),
            Head::Data => Target::Data(path),
            Head::Term(_) => {
                return fail(at, "with keyword target must be input, data or a function");
            }
        };
        Ok(With {
            target,
            value: Replacement::Term(self.term(value)?),
        })
    }

    /// Refuses a built-in function that the host hasn't enabled.
    fn refuse_off(&self, name: &str, at: &Location) -> Result<()> {
        match builtins::off(name, &self.symbols.host) {
            Some(why) => refuse(name, why, at),
            None => Ok(()),
        }
    }

    fn function(&self, name: &[Name]) -> Option<(Callee, usize)> {
        self.callee(name, &Location::default()).ok()
    }
}

/// Refuses a built-in function of OPA that this engine doesn't support.
fn refuse_unsupported(name: &str, at: &Location) -> Result<()> {
    match builtins::unsupported(name) {
        Some(why) => refuse(name, why, at),
        None => Ok(()),
    }
}

fn refuse(name: &str, why: &str, at: &Location) -> Result<()> {
    let message = format!("built-in function {name}: {why}");
    Err(LoadError::new(LoadCode::Unsupported, at, message))
}
