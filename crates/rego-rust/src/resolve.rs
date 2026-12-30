//! Looks up every name: variables in their scopes, rules, imports, functions.
//!
//! A variable declared with `:=`, `some` or `every` belongs to the body it is
//! declared in. One that is only used belongs to the outermost body that uses
//! it directly, and the bodies nested in that one share it.
//! <https://www.openpolicyagent.org/docs/policy-language#variables>

mod calls;
mod names;
mod scopes;

use crate::ast::{self, Name, StmtKind, TemplatePart, TermKind};
use crate::error::{LoadCode, LoadError, Location, NOWHERE, Places};
use crate::function::Function;
use crate::host::Host;
use crate::ir::{Body, Branch, Callee, FuncId, Head, Kind, Part, Rule, Stmt, Term, Var};
use crate::stop::Watch;
use crate::value::{Repr, Value};
use names::Reach;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// A query's own variables by name.
type Named = Vec<(Name, Var)>;

type Result<T> = std::result::Result<T, LoadError>;

/// The names every module may use, gathered before any rule is read.
#[derive(Default)]
pub struct Symbols {
    /// Each package's rule names, by the package's path.
    pub packages: HashMap<Vec<Value>, HashSet<Name>>,
    /// Each function by its whole path, with how many arguments it takes.
    pub functions: HashMap<Vec<Value>, (FuncId, usize)>,
    /// What turns some built-ins on.
    pub host: Host,
}

/// What a module's imports name.
pub struct Imports {
    names: HashMap<Name, (bool, Vec<Value>)>,
}

impl Imports {
    /// An import hides a rule of the same name.
    pub fn new(module: &ast::Module) -> Result<Imports> {
        let mut names = HashMap::new();
        for import in &module.imports {
            let refuse = |why: String| fail(&import.location, why);
            if matches!(&*import.alias, "input" | "data") && !import.path.is_empty() {
                return refuse(format!("imports must not shadow {}", import.alias));
            }
            let target = (import.input, import.path.clone());
            if names.insert(import.alias.clone(), target).is_some() {
                return refuse(format!("import must not shadow import {}", import.alias));
            }
        }
        // `import rego.v1` has the name `v1`, which nothing else may have.
        let mut taken: HashSet<&Name> = names.keys().collect();
        for (location, name) in &module.keywords {
            if !taken.insert(name) {
                return fail(location, format!("import must not shadow import {name}"));
            }
        }
        Ok(Imports { names })
    }

    pub fn none() -> Imports {
        Imports {
            names: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct Scope {
    names: HashMap<Name, Var>,
    /// Names this body declares further down.
    pending: HashSet<Name>,
    /// Names that stand for no rule or import here.
    hidden: HashSet<Name>,
    /// Names of this body that a statement so far has used or declared.
    seen: HashSet<Name>,
    /// Those of them that were declared.
    declared: HashSet<Name>,
    /// Names of the pattern of the `some … in` that is read, that it has
    /// declared or doesn't declare.
    kept: HashSet<Name>,
    /// Names declared by a bare `some`, until they are used.
    unused: HashMap<Name, Location>,
    /// Whether it is the key and the value of an `every`, whose body may not
    /// declare them again. Before the body of a `not` with braces there is one
    /// with no names.
    every: bool,
}

struct Closure {
    /// The scopes from this index on are inside it.
    from: usize,
    outer: BTreeSet<Var>,
}

pub struct Resolver<'a> {
    package: &'a [Value],
    symbols: &'a Symbols,
    imports: &'a Imports,
    scopes: Vec<Scope>,
    /// The scopes from this index on belong to what is read now: all of them,
    /// but for the value of a rule, which OPA reads apart from the rule's body.
    own: usize,
    closures: Vec<Closure>,
    known: names::Known<'a>,
    places: &'a mut Places,
    /// The domain of the innermost `every` around what is read now.
    domain: Option<Domain>,
    pub vars: Vec<Name>,
    pub watch: Watch,
}

/// The domain of an `every`, for the calls of `print` in its comprehensions.
struct Domain {
    /// The scopes from this index on are inside it.
    from: usize,
    /// The variables that its outermost comprehension has read so far.
    read: HashSet<Var>,
}

fn unsafe_var<T>(name: &Name, at: &Location) -> Result<T> {
    let message = format!("var {name} is unsafe");
    Err(LoadError::new(LoadCode::UnsafeVar, at, message))
}

fn fail<T>(location: &Location, message: impl Into<String>) -> Result<T> {
    Err(LoadError::new(LoadCode::Compile, location, message))
}

impl<'a> Resolver<'a> {
    pub fn new(
        package: &'a [Value],
        symbols: &'a Symbols,
        imports: &'a Imports,
        places: &'a mut Places,
    ) -> Resolver<'a> {
        Resolver {
            package,
            symbols,
            imports,
            scopes: Vec::new(),
            own: 0,
            closures: Vec::new(),
            known: names::Known::new(&symbols.host.functions),
            places,
            domain: None,
            vars: Vec::new(),
            watch: Watch::default(),
        }
    }

    /// The functions that the host adds.
    fn added(&self) -> &'a [Function] {
        &self.symbols.host.functions
    }

    /// A query: its statements, and its own variables by name.
    pub fn query(&mut self, stmts: &[ast::Stmt]) -> Result<(Vec<Stmt>, Named)> {
        self.enter(stmts, &[])?;
        let out = self.stmts(stmts)?;
        let scope = self.scopes.pop().unwrap_or_default();
        let mut names: Vec<(Name, Var)> = scope.names.into_iter().collect();
        names.sort();
        Ok((out, names))
    }

    /// A rule. `prefix` is how many of the head's keys are part of its place
    /// in the tree of rules.
    pub fn rule(&mut self, rule: &ast::Rule, prefix: usize) -> Result<Rule> {
        // The arguments' variables are the outermost scope, and hide any rule
        // or import of the same name.
        let mut names = Vec::new();
        let args = rule.args.as_deref().unwrap_or_default();
        for arg in args {
            head_arg(arg)?;
            let before = names.len();
            names::of_term(arg, Reach::Direct(self.added()), &mut names);
            if let Some(name) = names[before..]
                .iter()
                .find(|n| matches!(&***n, "input" | "data"))
            {
                return fail(&rule.location, format!("args must not shadow {name}"));
            }
            // `f($"{x}")`: the body gives `x` its value.
            if let TermKind::Template(parts) = &arg.kind {
                for part in parts {
                    if let ast::TemplatePart::Term(term, _) = part {
                        names::of_term(term, Reach::Direct(self.added()), &mut names);
                    }
                }
            }
        }
        names.retain(|name| !matches!(&**name, "_" | "input" | "data"));
        self.scopes.push(Scope::default());
        for name in names {
            self.declare(&name);
            self.saw(&name);
        }
        let args = args.iter().map(|a| self.term(a)).collect::<Result<_>>()?;

        let tail = &rule.path[prefix..];
        let mut heads: Vec<&ast::Term> = tail.iter().collect();
        heads.extend(&rule.member);
        heads.extend(&rule.value);
        self.enter(&rule.body, &heads)?;
        let stmts = self.stmts(&rule.body)?;
        let tail = tail.iter().map(|t| self.term(t)).collect::<Result<_>>()?;
        let member = rule.member.as_ref().map(|m| self.of_head(m)).transpose()?;
        let value = self.head_value(rule.value.as_ref())?;
        self.leave()?;
        let at = self.places.add(&rule.location);
        let mut branches = vec![Branch { at, value, stmts }];

        for branch in &rule.elses {
            let heads: Vec<&ast::Term> = branch.value.iter().collect();
            self.enter(&branch.body, &heads)?;
            let stmts = self.stmts(&branch.body)?;
            let value = self.head_value(branch.value.as_ref())?;
            self.leave()?;
            let at = self.places.add(&branch.location);
            branches.push(Branch { at, value, stmts });
        }
        Ok(Rule {
            location: rule.location.clone(),
            tail,
            member,
            args,
            branches,
        })
    }

    fn head_value(&mut self, value: Option<&ast::Term>) -> Result<Term> {
        value.map_or(Ok(Term::Const(Value(Repr::Bool(true)))), |v| {
            self.of_head(v)
        })
    }

    /// What a rule gives. In `p := [x | x := x] if { x := 1 }` nothing before
    /// the last `x` of the comprehension has it, as in OPA.
    fn of_head(&mut self, term: &ast::Term) -> Result<Term> {
        let own = std::mem::replace(&mut self.own, self.scopes.len());
        let term = self.term(term);
        self.own = own;
        term
    }

    /// A body nested in this one, with `heads` in its scope.
    fn closure<T>(
        &mut self,
        stmts: &[ast::Stmt],
        heads: &[&ast::Term],
        resolve_heads: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<(T, Body)> {
        self.closures.push(Closure {
            from: self.scopes.len(),
            outer: BTreeSet::new(),
        });
        if let Some(domain) = &mut self.domain
            && domain.from == self.scopes.len()
        {
            domain.read.clear();
        }
        self.enter(stmts, heads)?;
        let out = self.stmts(stmts)?;
        let heads = resolve_heads(self)?;
        self.leave()?;
        let outer = self.closures.pop().map(|c| c.outer).unwrap_or_default();
        let body = Body {
            stmts: Rc::new(out),
            outer: outer.into_iter().collect(),
            at: NOWHERE,
        };
        Ok((heads, body))
    }

    fn body(&mut self, stmts: &[ast::Stmt]) -> Result<Body> {
        Ok(self.closure(stmts, &[], |_| Ok(()))?.1)
    }

    /// What a name that is no variable stands for: `input` or `data`, and a path.
    fn global(&self, name: &Name) -> Option<(bool, Vec<Value>)> {
        match &**name {
            "input" => return Some((true, Vec::new())),
            "data" => return Some((false, Vec::new())),
            _ => {}
        }
        if self.scopes.iter().any(|scope| scope.hidden.contains(name)) {
            return None;
        }
        if let Some(target) = self.imports.names.get(name) {
            return Some(target.clone());
        }
        let rules = self.symbols.packages.get(self.package)?;
        rules.contains(name).then(|| {
            let mut path = self.package.to_vec();
            path.push(Value::string(name.clone()));
            (false, path)
        })
    }

    fn stmts(&mut self, stmts: &[ast::Stmt]) -> Result<Vec<Stmt>> {
        let mut out = Vec::new();
        for stmt in stmts {
            if let Some((at, args)) = self.print(stmt) {
                // Without a host that takes the messages nothing is left of it, as
                // in OPA.
                self.used_by_print(args, at)?;
                if self.symbols.host.print.is_some() {
                    self.is_allowed("internal.print", at)?;
                    out.push(Stmt {
                        location: at.clone(),
                        kind: self.printed(args, at)?,
                        with: Vec::new(),
                    });
                }
                continue;
            }
            if let Some(kind) = self.stmt(stmt)? {
                let with = stmt
                    .with
                    .iter()
                    .map(|w| self.with(w))
                    .collect::<Result<_>>()?;
                out.push(Stmt {
                    location: stmt.location.clone(),
                    kind,
                    with,
                });
            }
        }
        Ok(out)
    }

    /// `some key, value in domain`.
    fn some_in(
        &mut self,
        key: Option<&ast::Term>,
        value: &ast::Term,
        domain: &ast::Term,
        at: &Location,
    ) -> Result<Kind> {
        let mut given = Vec::new();
        key.into_iter()
            .chain([value])
            .for_each(|term| names::given(term, &mut given));
        let read = names::set_of_term(domain, Reach::Direct(self.added()));
        if let Some(name) = given.iter().find(|name| read.contains(*name)) {
            return fail(at, format!("var {name} assigned before"));
        }
        let around = names::set_of_term(domain, Reach::All(self.added()));
        // The pattern doesn't declare a name that a comprehension of the domain
        // has too, even as its own. It stands for the variable from around, if
        // there is one: `x := 5; y := [x | some x in [x | x := 2]]` is empty.
        for name in given.iter().filter(|name| around.contains(*name)) {
            self.keep(name);
        }
        drop(read);
        if let Some(key) = key {
            self.declare_pattern(key, at, "declared")?;
        }
        self.declare_pattern(value, at, "declared")?;
        self.declare_keys(key, value, &around, at)?;
        drop(around);
        if let Some(scope) = self.scopes.last_mut() {
            scope.kept.clear();
        }
        // In OPA's order: a name may only be declared in the domain where
        // nothing before has it.
        let value = self.term(value)?;
        let domain = self.term(domain)?;
        let key = match key {
            Some(key) => self.term(key)?,
            None => Term::Wildcard,
        };
        let member = Term::Ref(Box::new((Head::Term(domain), vec![key])));
        Ok(Kind::Unify(value, member))
    }

    /// `every key, value in domain { … }`.
    fn every(
        &mut self,
        key: Option<&ast::Term>,
        value: &ast::Term,
        domain: &ast::Term,
        body: &[ast::Stmt],
        at: &Location,
    ) -> Result<Kind> {
        self.apart(key, value, domain, body)?;
        let domain = self.domain(domain)?;
        self.scopes.push(Scope {
            every: true,
            ..Scope::default()
        });
        let mut name = |term: &ast::Term| match &term.kind {
            TermKind::Var(name) if matches!(&**name, "input" | "data") => {
                fail(at, format!("variables must not shadow {name}"))
            }
            TermKind::Var(name) => {
                let clash = self
                    .scopes
                    .last()
                    .is_some_and(|s| s.names.contains_key(name));
                if clash {
                    return fail(at, format!("var {name} declared above"));
                }
                let var = self.declare(name);
                self.saw(name);
                if let Some(scope) = self.scopes.last_mut() {
                    scope.unused.insert(name.clone(), at.clone());
                }
                Ok(Some(var))
            }
            TermKind::Wildcard => Ok(None),
            _ => fail(at, "expected a variable after `every`"),
        };
        let key = key.map(&mut name).transpose()?.flatten();
        let value = name(value)?;
        let body = self.body(body)?;
        self.leave()?;
        Ok(Kind::Every {
            key,
            value,
            domain,
            body,
        })
    }

    fn stmt(&mut self, stmt: &ast::Stmt) -> Result<Option<Kind>> {
        let at = &stmt.location;
        Ok(Some(match &stmt.kind {
            StmtKind::Term(term) => {
                let mut made = self.term(term)?;
                // A call in parentheses begins where they do, but only as a statement.
                if let Term::Call(_, _, place) = &mut made
                    && term.location != *at
                {
                    *place = self.places.add(at);
                }
                Kind::Term(made)
            }
            StmtKind::Unify(a, b) => {
                self.is_free("eq", at)?;
                self.is_allowed("eq", at)?;
                Kind::Unify(self.term(a)?, self.term(b)?)
            }
            StmtKind::Assign(pattern, value) => {
                self.is_free("assign", at)?;
                self.is_allowed("eq", at)?;
                let value = self.term(value)?;
                self.declare_pattern(pattern, at, "assigned")?;
                Kind::Assign(self.term(pattern)?, value)
            }
            StmtKind::Some(names) => {
                for (name, location) in names {
                    self.watch.check()?;
                    self.declare_new(name, location, "declared")?;
                    if let Some(scope) = self.scopes.last_mut() {
                        scope.unused.insert(name.clone(), location.clone());
                    }
                }
                return Ok(None);
            }
            StmtKind::SomeIn(key, value, domain) => {
                self.is_allowed("eq", at)?;
                self.some_in(key.as_ref(), value, domain, at)?
            }
            StmtKind::Every(key, value, domain, body) => {
                self.is_allowed("eq", at)?;
                self.every(key.as_ref(), value, domain, body, at)?
            }
            StmtKind::Not(body, true) if matches!(&body[..], [stmt] if stmt.operand) => {
                let mut body = self.operand(body)?;
                if let Some([inner]) = Rc::get_mut(&mut body.stmts).map(Vec::as_mut_slice) {
                    self.negate(inner, at);
                }
                Kind::NotBody(body)
            }
            StmtKind::Not(body, true) => {
                self.scopes.push(Scope {
                    every: true,
                    ..Scope::default()
                });
                let body = self.body(body)?;
                self.leave()?;
                Kind::NotBody(body)
            }
            StmtKind::Not(body, false) => {
                let mut inner = self.stmts(body)?;
                if inner.is_empty() {
                    return Ok(None);
                }
                let mut inner = inner.remove(0);
                self.negate(&mut inner, at);
                Kind::NotExpr(Box::new(inner))
            }
            StmtKind::And(a, b) | StmtKind::Or(a, b) => {
                if [a, b]
                    .iter()
                    .any(|body| body.iter().all(|stmt| self.print(stmt).is_some()))
                {
                    let message = "an operand cannot consist only of calls to `print`";
                    return Err(LoadError::new(LoadCode::Parse, at, message));
                }
                let (left, right) = (self.operand(a)?, self.operand(b)?);
                match &stmt.kind {
                    StmtKind::And(..) => Kind::And(left, right),
                    _ => Kind::Or(left, right),
                }
            }
        }))
    }

    /// Gives a call that is negated as a whole the place of its `not`, as OPA does.
    fn negate(&mut self, stmt: &mut Stmt, at: &Location) {
        if let Kind::Term(Term::Call(_, _, place)) = &mut stmt.kind {
            *place = self.places.add(at);
        }
    }

    fn declare_new(&mut self, name: &Name, at: &Location, how: &str) -> Result<()> {
        if matches!(&**name, "input" | "data") {
            return fail(at, format!("variables must not shadow {name}"));
        }
        let scope = self.scopes.last();
        if scope.is_some_and(|s| s.names.contains_key(name)) {
            // An argument may not be declared again in the rule's own body.
            return fail(at, format!("var {name} {how} above"));
        }
        let around = self.scopes.iter().rev().nth(1);
        if around.is_some_and(|s| s.every && s.names.contains_key(name)) {
            return fail(at, format!("var {name} declared above"));
        }
        if self.scopes.len() == 2 && self.scopes[0].names.contains_key(name) {
            return fail(at, format!("arg {name} redeclared"));
        }
        self.declare(name);
        self.saw(name);
        Ok(())
    }

    /// Declares the variables of the left side of a `:=`.
    fn declare_pattern(&mut self, pattern: &ast::Term, at: &Location, how: &str) -> Result<()> {
        match &pattern.kind {
            TermKind::Var(name) if self.scopes.last().is_some_and(|s| s.kept.contains(name)) => {
                Ok(())
            }
            TermKind::Var(name) => {
                self.declare_new(name, at, how)?;
                // `some [x, x] in pairs` declares one `x`.
                if let Some(scope) = self.scopes.last_mut().filter(|_| how == "declared") {
                    scope.kept.insert(name.clone());
                }
                Ok(())
            }
            TermKind::Wildcard => Ok(()),
            TermKind::Array(items) => items
                .iter()
                .try_for_each(|item| self.declare_pattern(item, at, how)),
            TermKind::Object(entries) => entries
                .iter()
                .try_for_each(|(_, value)| self.declare_pattern(value, at, how)),
            // `some 1 in xs`, `some 1 + x in xs`: matched as a value, declares
            // nothing.
            _ if how == "declared" => Ok(()),
            _ => fail(at, "cannot assign to this term"),
        }
    }

    /// Declares what the references in the pattern of a `some … in` go
    /// through. As in OPA (`outputVarsForExprEq`), that is so only of one that
    /// starts where something in the domain does: in others, a variable from
    /// around this body is that variable.
    fn declare_keys(
        &mut self,
        key: Option<&ast::Term>,
        value: &ast::Term,
        around: &HashSet<Name>,
        at: &Location,
    ) -> Result<()> {
        let mut references = Vec::new();
        key.iter()
            .for_each(|key| names::references(key, self.added(), &mut references));
        names::references(value, self.added(), &mut references);
        if references.is_empty() {
            return Ok(());
        }
        let around: HashSet<_> = around.iter().filter_map(|n| self.root(n)).collect();
        for (head, keys) in references {
            if self.root(&head).is_none_or(|root| !around.contains(&root)) {
                continue;
            }
            for name in keys {
                let here = self.scopes.last();
                if here.is_some_and(|scope| scope.kept.contains(&name)) {
                    continue;
                }
                if here.is_some_and(|scope| scope.seen.contains(&name)) {
                    return fail(at, format!("var {name} referenced above"));
                }
                if here.is_some_and(|scope| scope.names.contains_key(&name)) {
                    continue;
                }
                match self.find(&name) {
                    Some((0, _)) if self.scopes.len() == 2 => {
                        return fail(at, format!("arg {name} redeclared"));
                    }
                    _ => drop(self.declare(&name)),
                }
            }
        }
        Ok(())
    }

    fn terms(&mut self, terms: &[ast::Term]) -> Result<Vec<Term>> {
        terms.iter().map(|t| self.term(t)).collect()
    }

    fn term(&mut self, term: &ast::Term) -> Result<Term> {
        self.watch.check()?;
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || self.term_inner(term))
    }

    fn term_inner(&mut self, term: &ast::Term) -> Result<Term> {
        Ok(match &term.kind {
            TermKind::Const(value) => Term::Const(value.clone()),
            TermKind::Wildcard => Term::Wildcard,
            TermKind::Var(name) => self.name(name, &term.location)?,
            TermKind::Ref(head, path) => {
                let head = self.term(head)?;
                let mut keys = self.terms(path)?;
                match head {
                    // A name that stands for a path: one reference.
                    Term::Ref(inner) => {
                        let (head, mut path) = *inner;
                        path.append(&mut keys);
                        Term::Ref(Box::new((head, path)))
                    }
                    head => Term::Ref(Box::new((Head::Term(head), keys))),
                }
            }
            TermKind::Call(name, args) => {
                let (callee, arity) = self.callee(name, &term.location)?;
                // One argument more takes the result: `count(xs, n)`.
                if args.len() != arity && args.len() != arity + 1 {
                    let message = format!(
                        "{}: arity mismatch, wants {arity} and has {}",
                        name.join("."),
                        args.len()
                    );
                    return Err(LoadError::new(LoadCode::Type, &term.location, message));
                }
                let args = self.terms(args)?;
                Term::Call(callee, args, self.places.add(&term.location))
            }
            TermKind::Array(items) => Term::Array(self.terms(items)?),
            TermKind::Set(items) => sorted(Term::Set(self.terms(items)?)),
            TermKind::Object(entries) => sorted(Term::Object(
                entries
                    .iter()
                    .map(|(k, v)| Ok((self.term(k)?, self.term(v)?)))
                    .collect::<Result<_>>()?,
            )),
            TermKind::ArrayCompr(head, body) => {
                let (head, body) = self.closure(body, &[head], |r| r.term(head))?;
                Term::ArrayCompr(Rc::new(head), body)
            }
            TermKind::SetCompr(head, body) => {
                let (head, body) = self.closure(body, &[head], |r| r.term(head))?;
                Term::SetCompr(Rc::new(head), body)
            }
            TermKind::ObjectCompr(head, body) => {
                let (key, value) = &**head;
                let (head, mut body) =
                    self.closure(body, &[key, value], |r| Ok((r.term(key)?, r.term(value)?)))?;
                body.at = self.places.add(&key.location);
                Term::ObjectCompr(Rc::new(head), body)
            }
            TermKind::Template(parts) => Term::Template(self.template(parts, &term.location)?),
        })
    }

    fn template(&mut self, parts: &[TemplatePart], at: &Location) -> Result<Vec<Part>> {
        if !self.symbols.host.allows("internal.template_string") {
            return fail(at, "template-strings are not supported");
        }
        let mut out = Vec::new();
        for part in parts {
            out.push(match part {
                TemplatePart::Text(text) => Part::Text(text.clone()),
                TemplatePart::Term(term, with) => {
                    self.is_one(term)?;
                    let (out, mut body) = self.values_of(term, with, at)?;
                    body.at = self.places.add(&term.location);
                    Part::Term(Rc::new(out), body)
                }
            });
        }
        Ok(out)
    }

    /// `{out | out = term with ...}`
    fn values_of(
        &mut self,
        term: &ast::Term,
        with: &[(ast::Term, ast::Term)],
        at: &Location,
    ) -> Result<(Term, Body)> {
        let ((out, stmt), mut body) = self.closure(&[], &[term], |r| {
            let out = Term::Var(r.declare(&"$out".into()));
            let kind = Kind::Unify(out.clone(), r.term(term)?);
            let with = with.iter().map(|w| r.with(w)).collect::<Result<_>>()?;
            let location = at.clone();
            Ok((
                out,
                Stmt {
                    location,
                    kind,
                    with,
                },
            ))
        })?;
        Rc::make_mut(&mut body.stmts).push(stmt);
        Ok((out, body))
    }

    /// Refuses a part of a text that may have several values.
    fn is_one(&self, term: &ast::Term) -> Result<()> {
        if let TermKind::Call(name, _) = &term.kind
            && matches!(self.callee(name, &term.location)?.0, Callee::Builtin(b) if b.name == "walk")
        {
            return fail(
                &term.location,
                "a call of walk in a text may have several values",
            );
        }
        let mut names = Vec::new();
        names::of_term(term, Reach::Direct(self.added()), &mut names);
        let known = |n: &Name| self.find(n).is_some() || self.global(n).is_some();
        match names.iter().find(|name| &***name == "_" || !known(name)) {
            Some(name) => fail(&term.location, format!("var {name} is undeclared")),
            None => Ok(()),
        }
    }

    /// A name on its own: a variable, or what it stands for as a reference.
    fn name(&mut self, name: &Name, at: &Location) -> Result<Term> {
        self.not_above(name, at)?;
        if let Some((scope, var)) = self.find(name) {
            self.scopes[scope].unused.remove(name);
            // The innermost body notes it, unless one around that has.
            let noted = self.scopes.len() == self.own || self.is_seen(name);
            if let Some(scope) = self.scopes.last_mut().filter(|_| !noted) {
                scope.seen.insert(name.clone());
            }
            for closure in &mut self.closures {
                if closure.from > scope {
                    closure.outer.insert(var);
                }
            }
            if let Some(domain) = &mut self.domain {
                domain.read.insert(var);
            }
            return Ok(Term::Var(var));
        }
        if let Some((input, path)) = self.global(name) {
            let head = if input { Head::Input } else { Head::Data };
            let path = path.into_iter().map(Term::Const).collect();
            return Ok(Term::Ref(Box::new((head, path))));
        }
        unsafe_var(name, at)
    }
}

fn sorted(mut term: Term) -> Term {
    crate::lower::sort(&mut term);
    term
}

/// Refuses an argument in a rule's head that reads something.
fn head_arg(arg: &ast::Term) -> Result<()> {
    match &arg.kind {
        TermKind::Call(..) => fail(&arg.location, "rule arguments cannot contain calls"),
        TermKind::Ref(..) => fail(&arg.location, "rule arguments cannot contain references"),
        TermKind::Array(items) | TermKind::Set(items) => items.iter().try_for_each(head_arg),
        TermKind::Object(entries) => entries
            .iter()
            .try_for_each(|(key, value)| head_arg(key).and_then(|()| head_arg(value))),
        _ => Ok(()),
    }
}
