//! Converts a rule to the form in which OPA checks its types.
//!
//! The type of a variable depends on where the variable is first used, so the check needs the
//! same statements as in OPA, in the same order. OPA's compiler moves calls, and later references
//! and comprehensions, out of the terms that contain them, each to its own statement. It orders
//! the statements between these two steps (`expandExpr`, `rewriteComprehensionTerms`,
//! `rewriteRefsInHead`, `rewriteWithModifiers`, `rewriteDynamics`, and others in
//! `v1/ast/compile.go`). This module does the same. The result is only used for the type check:
//! the evaluation uses the output of `lower`.

use super::check::{Env, constant};
use super::order;
use super::reads::Reads;
use super::{Known, Meter};
use crate::error::Location;
use crate::ir::{self, Callee, Var};
use crate::plan::Node;
use crate::value::{Repr, Value};
use std::cell::{Cell, Ref, RefCell};
use std::rc::Rc;

pub enum Term {
    Const(Value),
    Var(Var),
    Ref(Box<(Head, Vec<Term>)>),
    Array(Vec<Term>),
    Object(Vec<(Term, Term)>),
    Set(Vec<Term>),
    Compr(Box<Compr>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Head {
    Input,
    Data,
    Var(Var),
    /// A scalar, as in `some x in 3`, which contains no other values. In OPA, the type of such a
    /// reference is unknown.
    Scalar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Array,
    Set,
    Object,
}

pub struct Compr {
    pub kind: Kind,
    /// The comprehension's head: one term, or a key and a value.
    pub gives: Vec<Term>,
    pub body: Vec<Stmt>,
    /// The variables of enclosing bodies that the comprehension uses.
    pub outer: Vec<Var>,
    pub kept: RefCell<Vec<Kept>>,
}

/// The cached result of checking a comprehension with certain types of its outer variables.
pub struct Kept {
    pub env: u32,
    pub outer: Vec<super::check::Slot>,
    /// The types of the terms in the head, or `None` if the check failed.
    pub gives: Option<Vec<Known>>,
}

pub struct Stmt {
    pub at: Location,
    pub kind: Is,
    /// Whether the statement is negated by `not`. Such a statement gives no variable a value.
    pub negated: bool,
    pub with: Option<Rc<Withs>>,
}

pub enum Is {
    Term(Term),
    /// `a = b`, or `a := b` if the last field is true.
    Equal(Term, Term, bool),
    Call(Name, Vec<Term>),
    Every {
        own: Vec<Var>,
        domain: Term,
        body: Vec<Stmt>,
        /// The variables of enclosing bodies that the body uses, as in [`Compr`]. `Not` and `Two`
        /// have the same list as their last field.
        outer: Vec<Var>,
    },
    Not(Vec<Stmt>, Vec<Var>),
    /// The two operands of `and` or `or`.
    Two(Vec<Stmt>, Vec<Stmt>, Vec<Var>),
}

#[derive(Clone, Copy)]
pub enum Name {
    Function(Callee),
    /// The function that joins the parts of a template string.
    Template,
    Print,
}

/// The `with`s of a statement. Statements that are extracted from it share them.
pub struct Withs {
    pub list: RefCell<Vec<(Target, Given)>>,
    /// Whether the bodies in the values are already ordered.
    pub ordered: Cell<bool>,
    /// The last result of `Checker::env` for these `with`s, after the ID of the environment and
    /// the types from which it was made.
    pub kept: RefCell<Option<(u32, Vec<Known>, Env)>>,
}

impl Stmt {
    /// Returns the `with`s of the statement, if it has any.
    pub fn withs(&self) -> Option<Ref<'_, Vec<(Target, Given)>>> {
        self.with.as_ref().map(|with| with.list.borrow())
    }
}

pub enum Target {
    /// A path in `input`.
    Input(Vec<Value>),
    Data(Vec<Value>),
    Function(Callee),
}

pub enum Given {
    Term(Term),
    Function(Callee),
}

pub struct Rule {
    pub at: Location,
    /// The names of the rule's own variables, for error messages. Variables that [`Former`] adds
    /// have no name.
    pub names: Vec<crate::ast::Name>,
    pub vars: usize,
    /// The head's keys after the fixed scalar prefix. A computed key can be replaced by a
    /// variable, and the remaining keys can include constants.
    pub tail: Vec<Term>,
    pub branches: Vec<Branch>,
    pub reads: Reads,
}

/// The body and head of a rule or of one of its `else`s.
pub struct Branch {
    pub args: Vec<Term>,
    pub member: Option<Term>,
    pub value: Term,
    pub body: Vec<Stmt>,
}

pub struct Former<'a> {
    pub meter: &'a Meter,
    nodes: &'a [Node],
    /// The number of parameters of each of the policy's functions.
    arities: &'a [usize],
    vars: usize,
    /// Whether this is a rule. In a rule, a two-argument call of `equal` (`==`) used as a
    /// statement is checked as `=`. Queries keep the call.
    same: bool,
    /// The number of nested bodies around the current statement.
    deep: usize,
}

type With = Option<Rc<Withs>>;

impl<'a> Former<'a> {
    pub fn new(
        meter: &'a Meter,
        nodes: &'a [Node],
        arities: &'a [usize],
        vars: usize,
        same: bool,
    ) -> Former<'a> {
        Former {
            meter,
            nodes,
            arities,
            vars,
            same,
            deep: 0,
        }
    }

    pub fn query(mut self, stmts: Vec<ir::Stmt>) -> (Vec<Stmt>, usize) {
        let mut body = Vec::new();
        self.stmts(stmts, &mut body);
        (self.ordered(body, &[]), self.vars)
    }

    /// Converts a rule. `more` has constant keys that come before the rule's `tail`.
    pub fn rule(mut self, rule: ir::Rule, more: Vec<Value>, names: Vec<crate::ast::Name>) -> Rule {
        let at = rule.location;
        let more = more.into_iter().map(ir::Term::Const);
        let mut tail: Vec<ir::Term> = more.chain(rule.tail).collect();
        let mut branches = Vec::new();
        let count = rule.branches.len();
        let mut member = rule.member;
        let mut keys = Vec::new();
        let mut found = Reads::default();
        let mut args = Some(rule.args);
        // The number of steps for converting the arguments once.
        let mut held = 0;
        for (nth, branch) in rule.branches.into_iter().enumerate() {
            // Each branch needs its own copy of the arguments.
            self.meter.make(held, 0);
            if self.meter.is_spent() {
                break;
            }
            let mut body = Vec::new();
            self.stmts(branch.stmts, &mut body);
            for key in tail.drain(..) {
                let scalar = matches!(&key, ir::Term::Const(value) if is_scalar(value));
                let mut term = self.term(key, &mut body, &at, &None);
                if !scalar && !matches!(term, Term::Var(_)) {
                    self.take(&mut term, &mut body, &at, &None);
                }
                keys.push(term);
            }
            let args = match nth + 1 == count {
                true => args.take(),
                false => args.clone(),
            };
            let left = self.meter.left();
            let args = args.unwrap_or_default().into_iter();
            let mut args: Vec<Term> = args
                .map(|arg| self.term(arg, &mut body, &at, &None))
                .collect();
            held = usize::try_from(left - self.meter.left()).unwrap_or(usize::MAX);
            let member = member.take();
            let mut member = member.map(|key| self.term(key, &mut body, &at, &None));
            let mut value = self.term(branch.value, &mut body, &at, &None);
            for head in member.iter_mut().chain([&mut value]).chain(&mut args) {
                if reads(head) {
                    self.take(head, &mut body, &at, &None);
                }
            }
            found.add(self.meter, &body);
            let mut given = Vec::new();
            args.iter().for_each(|arg| vars(arg, &mut given));
            branches.push(Branch {
                body: self.ordered(body, &given),
                args,
                member,
                value,
            });
        }
        Rule {
            at,
            names,
            vars: self.vars,
            tail: keys,
            branches,
            reads: found,
        }
    }

    fn fresh(&mut self) -> Var {
        self.vars += 1;
        Var::try_from(self.vars - 1).unwrap_or(Var::MAX)
    }

    /// Replaces a term by a new variable, and adds a statement that the two are equal.
    fn take(&mut self, term: &mut Term, out: &mut Vec<Stmt>, at: &Location, with: &With) {
        let var = self.fresh();
        let taken = std::mem::replace(term, Term::Var(var));
        self.meter.work(1);
        out.push(Stmt {
            at: at.clone(),
            kind: Is::Equal(Term::Var(var), taken, false),
            negated: false,
            with: with.clone(),
        });
    }

    fn stmts(&mut self, stmts: Vec<ir::Stmt>, out: &mut Vec<Stmt>) {
        for stmt in stmts {
            if !self.meter.work(1) {
                break;
            }
            stacker::maybe_grow(128 * 1024, 1024 * 1024, || self.stmt(stmt, out));
        }
    }

    fn body(&mut self, body: ir::Body) -> Vec<Stmt> {
        let mut out = Vec::new();
        self.deep += 1;
        self.stmts(own(body.stmts), &mut out);
        self.deep -= 1;
        out
    }

    /// Converts a statement to the statements that OPA's compiler makes from it (`expandExpr`).
    fn stmt(&mut self, stmt: ir::Stmt, out: &mut Vec<Stmt>) {
        let ir::Stmt {
            location: at,
            kind,
            with,
        } = stmt;
        let (kind, inner, negated) = match kind {
            ir::Kind::NotExpr(inner) => (inner.kind, inner.with, true),
            kind => (kind, Vec::new(), false),
        };
        let with = self.withs(inner.into_iter().chain(with).collect(), out, &at);
        let kind = match kind {
            ir::Kind::Term(ir::Term::Call(callee, args, _)) => {
                let args = args.into_iter();
                let args = args.map(|arg| self.term(arg, out, &at, &with)).collect();
                Is::Call(Name::Function(callee), args)
            }
            ir::Kind::Term(term) => Is::Term(self.term(term, out, &at, &with)),
            ir::Kind::Unify(a, b) => {
                let a = self.term(a, out, &at, &with);
                Is::Equal(a, self.term(b, out, &at, &with), false)
            }
            ir::Kind::Assign(a, b) => {
                let a = self.term(a, out, &at, &with);
                Is::Equal(a, self.term(b, out, &at, &with), true)
            }
            ir::Kind::Every {
                key,
                value,
                domain,
                body,
            } => {
                let mut domain = self.term(domain, out, &at, &with);
                self.take(&mut domain, out, &at, &with);
                Is::Every {
                    own: key.into_iter().chain(value).collect(),
                    domain,
                    outer: body.outer.clone(),
                    body: self.body(body),
                }
            }
            ir::Kind::NotBody(body) => {
                let outer = body.outer.clone();
                Is::Not(self.body(body), outer)
            }
            ir::Kind::And(a, b) | ir::Kind::Or(a, b) => {
                let outer = a.outer.iter().chain(&b.outer).copied().collect();
                let a = self.body(a);
                Is::Two(a, self.body(b), outer)
            }
            ir::Kind::Print(args) => {
                let set = |(head, body): (ir::Term, ir::Body)| {
                    self.compr(Kind::Set, vec![head], body, &at)
                };
                let sets = args.into_iter().map(set).collect();
                Is::Call(Name::Print, vec![Term::Array(sets)])
            }
            // The operand of a `not` is itself a `not`. It becomes a nested body.
            ir::Kind::NotExpr(inner) => {
                let mut body = Vec::new();
                self.deep += 1;
                self.stmt(*inner, &mut body);
                self.deep -= 1;
                Is::Not(body, Vec::new())
            }
        };
        self.meter.work(1);
        out.push(Stmt {
            at,
            kind,
            negated,
            with,
        });
    }

    fn withs(&mut self, with: Vec<ir::With>, out: &mut Vec<Stmt>, at: &Location) -> With {
        if with.is_empty() {
            return None;
        }
        let mut list = Vec::new();
        for with in with {
            let given = match with.value {
                ir::Replacement::Call(callee) => Given::Function(callee),
                ir::Replacement::Term(term) => Given::Term(self.term(term, out, at, &None)),
            };
            list.push(match with.target {
                ir::Target::Input(path) => (Target::Input(path), given),
                ir::Target::Data(path) => (Target::Data(path), given),
                ir::Target::Call(callee) => (Target::Function(callee), given),
            });
        }
        for (target, given) in &mut list {
            // As in OPA, the values in nested bodies of a query aren't replaced by variables.
            if (self.same || self.deep == 0)
                && let Given::Term(term) = given
                && reads(term)
                && !(matches!(target, Target::Function(_)) && self.is_document(term))
            {
                self.take(term, out, at, &None);
            }
        }
        Some(Rc::new(Withs {
            list: RefCell::new(list),
            ordered: Cell::new(false),
            kept: RefCell::new(None),
        }))
    }

    /// Returns whether a term is the path of a rule or package, with the same condition as in
    /// `lower`.
    fn is_document(&self, term: &Term) -> bool {
        let Term::Ref(reference) = term else {
            return false;
        };
        let (Head::Data, keys) = &**reference else {
            return false;
        };
        let below = |node: usize, key: &Term| match key {
            Term::Const(key) => self.nodes[node].children.get(key).copied(),
            _ => None,
        };
        keys.iter().try_fold(0, below).is_some()
    }

    fn term(&mut self, term: ir::Term, out: &mut Vec<Stmt>, at: &Location, with: &With) -> Term {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || {
            self.meter.work(1);
            self.term_inner(term, out, at, with)
        })
    }

    fn term_inner(
        &mut self,
        term: ir::Term,
        out: &mut Vec<Stmt>,
        at: &Location,
        with: &With,
    ) -> Term {
        let mut all = |s: &mut Self, items: Vec<ir::Term>| -> Vec<Term> {
            let items = items.into_iter();
            items.map(|item| s.term(item, out, at, with)).collect()
        };
        match term {
            ir::Term::Const(value) => Term::Const(value),
            ir::Term::Var(var) => Term::Var(var),
            ir::Term::Wildcard => Term::Var(self.fresh()),
            ir::Term::Array(items) => Term::Array(all(self, items)),
            ir::Term::Set(items) => Term::Set(all(self, items)),
            ir::Term::Object(entries) => {
                let entries = entries.into_iter().map(|(key, value)| {
                    let mut key = self.term(key, out, at, with);
                    // The constant is calculated once here, because it is needed for each type
                    // with which the object is compared.
                    if is_constant_array(&key)
                        && let Some(value) = constant(self.meter, &key)
                    {
                        key = Term::Const(value);
                    }
                    (key, self.term(value, out, at, with))
                });
                Term::Object(entries.collect())
            }
            ir::Term::Ref(reference) => self.reference(*reference, out, at, with),
            ir::Term::Call(callee, args, _) => {
                let args = all(self, args);
                self.call(Name::Function(callee), args, out, at, with)
            }
            ir::Term::Template(parts) => {
                let parts = parts.into_iter().map(|part| self.part(part, at)).collect();
                self.call(Name::Template, vec![Term::Array(parts)], out, at, with)
            }
            ir::Term::ArrayCompr(head, body) => {
                self.compr(Kind::Array, vec![(*head).clone()], body, at)
            }
            ir::Term::SetCompr(head, body) => {
                self.compr(Kind::Set, vec![(*head).clone()], body, at)
            }
            ir::Term::ObjectCompr(head, body) => {
                let (key, value) = (*head).clone();
                self.compr(Kind::Object, vec![key, value], body, at)
            }
        }
    }

    /// Moves a call in a term to its own statement, and returns the variable for the call's
    /// result.
    fn call(
        &mut self,
        name: Name,
        mut args: Vec<Term>,
        out: &mut Vec<Stmt>,
        at: &Location,
        with: &With,
    ) -> Term {
        let answer = self.fresh();
        args.push(Term::Var(answer));
        out.push(Stmt {
            at: at.clone(),
            kind: Is::Call(name, args),
            negated: false,
            with: with.clone(),
        });
        Term::Var(answer)
    }

    fn reference(
        &mut self,
        (mut head, mut keys): (ir::Head, Vec<ir::Term>),
        out: &mut Vec<Stmt>,
        at: &Location,
        with: &With,
    ) -> Term {
        // The head can be a reference itself, as in `some x in a.b`, which iterates over
        // `a.b[_]`. The two are joined into one reference.
        while let ir::Head::Term(ir::Term::Ref(inner)) = head {
            let (start, mut path) = *inner;
            path.append(&mut keys);
            (head, keys) = (start, path);
        }
        let start = match head {
            ir::Head::Input => Ok(Head::Input),
            ir::Head::Data => Ok(Head::Data),
            ir::Head::Term(term) => match self.term(term, out, at, with) {
                Term::Var(var) => Ok(Head::Var(var)),
                term => Err(term),
            },
        };
        let keys = keys.into_iter();
        let keys: Vec<Term> = keys.map(|key| self.term(key, out, at, with)).collect();
        let head = start.unwrap_or_else(|mut term| {
            if matches!(&term, Term::Const(value) if is_scalar(value)) {
                return Head::Scalar;
            }
            self.take(&mut term, out, at, with);
            match term {
                Term::Var(var) => Head::Var(var),
                _ => Head::Data,
            }
        });
        match (head, keys.is_empty()) {
            (Head::Var(var), true) => Term::Var(var),
            (head, _) => Term::Ref(Box::new((head, keys))),
        }
    }

    /// Converts a part of a template string: constant text to a string, and an expression to a set
    /// with the expression's value.
    fn part(&mut self, part: ir::Part, at: &Location) -> Term {
        let (head, body) = match part {
            ir::Part::Text(text) => return Term::Const(Value::string(text)),
            ir::Part::Term(head, body) => (head, body),
        };
        if let [
            ir::Stmt {
                kind: ir::Kind::Unify(_, ir::Term::Var(var)),
                ..
            },
        ] = &body.stmts[..]
        {
            return Term::Set(vec![Term::Var(*var)]);
        }
        self.compr(Kind::Set, vec![(*head).clone()], body, at)
    }

    fn compr(&mut self, kind: Kind, gives: Vec<ir::Term>, body: ir::Body, at: &Location) -> Term {
        let outer = body.outer.clone();
        let mut body = self.body(body);
        let gives = gives.into_iter();
        let mut gives: Vec<Term> = gives
            .map(|term| self.term(term, &mut body, at, &None))
            .collect();
        for term in &mut gives {
            if reads(term) {
                self.take(term, &mut body, at, &None);
            }
        }
        Term::Compr(Box::new(Compr {
            kind,
            gives,
            body,
            outer,
            kept: RefCell::new(Vec::new()),
        }))
    }

    /// Puts a body's statements in OPA's order, and then moves references and comprehensions to
    /// their own statements.
    fn ordered(&mut self, body: Vec<Stmt>, given: &[Var]) -> Vec<Stmt> {
        let body = order::order(self.meter, self.arities, body, given, self.vars);
        self.apart(body)
    }

    /// Moves references and comprehensions that are nested in terms to their own statements
    /// (`rewriteDynamics`).
    fn apart(&mut self, body: Vec<Stmt>) -> Vec<Stmt> {
        let mut out = Vec::with_capacity(body.len());
        for mut stmt in body {
            if !self.meter.work(1) {
                break;
            }
            stacker::maybe_grow(128 * 1024, 1024 * 1024, || {
                let (at, with) = (stmt.at.clone(), stmt.with.clone());
                match &mut stmt.kind {
                    Is::Term(term) => self.within(term, &mut out, &at, &with),
                    Is::Equal(a, b, _) => {
                        self.within(a, &mut out, &at, &with);
                        self.within(b, &mut out, &at, &with);
                    }
                    Is::Call(name, args) => {
                        let equal =
                            matches!(name, Name::Function(Callee::Builtin(b)) if b.name == "equal");
                        if equal && self.same && args.len() == 2 {
                            let b = args.pop().unwrap_or(Term::Array(Vec::new()));
                            let a = args.pop().unwrap_or(Term::Array(Vec::new()));
                            stmt.kind = Is::Equal(a, b, false);
                            if let Is::Equal(a, b, _) = &mut stmt.kind {
                                self.within(a, &mut out, &at, &with);
                                self.within(b, &mut out, &at, &with);
                            }
                        } else {
                            args.iter_mut()
                                .for_each(|arg| self.out_of(arg, &mut out, &at, &with));
                        }
                    }
                    Is::Every { domain, body, .. } => {
                        self.out_of(domain, &mut out, &at, &with);
                        *body = self.apart(std::mem::take(body));
                    }
                    Is::Not(body, _) => *body = self.apart(std::mem::take(body)),
                    Is::Two(a, b, _) => {
                        *a = self.apart(std::mem::take(a));
                        *b = self.apart(std::mem::take(b));
                    }
                }
            });
            out.push(stmt);
        }
        out
    }

    /// Moves nested references and comprehensions out of a term. If the term itself is a reference
    /// or comprehension, it stays in place.
    fn within(&mut self, term: &mut Term, out: &mut Vec<Stmt>, at: &Location, with: &With) {
        match term {
            Term::Ref(reference) => {
                let keys = reference.1.iter_mut();
                keys.for_each(|key| self.out_of(key, out, at, with));
            }
            Term::Compr(compr) => compr.body = self.apart(std::mem::take(&mut compr.body)),
            term => self.out_of(term, out, at, with),
        }
    }

    fn out_of(&mut self, term: &mut Term, out: &mut Vec<Stmt>, at: &Location, with: &With) {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Const(_) | Term::Var(_) => {}
            Term::Ref(_) | Term::Compr(_) => {
                self.within(term, out, at, with);
                self.take(term, out, at, with);
            }
            Term::Array(items) | Term::Set(items) => {
                let items = items.iter_mut();
                items.for_each(|item| self.out_of(item, out, at, with));
            }
            Term::Object(entries) => entries.iter_mut().for_each(|(key, value)| {
                self.out_of(key, out, at, with);
                self.out_of(value, out, at, with);
            }),
        });
    }
}

fn own<T: Clone>(shared: Rc<T>) -> T {
    Rc::try_unwrap(shared).unwrap_or_else(|shared| (*shared).clone())
}

pub fn is_scalar(value: &Value) -> bool {
    !matches!(
        value,
        Value(Repr::Array(_) | Repr::Object(_) | Repr::Set(_))
    )
}

/// Returns whether the term is an array that contains only scalar constants and other such arrays.
/// Arrays with sets or objects aren't included, because `order` depends on how these are written.
fn is_constant_array(term: &Term) -> bool {
    let fits = |item: &Term| match item {
        Term::Const(value) => is_scalar(value),
        item => is_constant_array(item),
    };
    matches!(term, Term::Array(items) if items.iter().all(fits))
}

/// Returns whether the term contains a reference or a comprehension (`requiresEval`).
fn reads(term: &Term) -> bool {
    match term {
        Term::Const(_) | Term::Var(_) => false,
        Term::Ref(_) | Term::Compr(_) => true,
        Term::Array(items) | Term::Set(items) => items.iter().any(reads),
        Term::Object(entries) => entries
            .iter()
            .any(|(key, value)| reads(key) || reads(value)),
    }
}

/// Adds the variables of a rule's argument to `out`. References must already have been replaced by
/// variables.
pub fn vars(term: &Term, out: &mut Vec<Var>) {
    match term {
        Term::Var(var) => out.push(*var),
        Term::Array(items) | Term::Set(items) => items.iter().for_each(|item| vars(item, out)),
        Term::Object(entries) => entries.iter().for_each(|(key, value)| {
            vars(key, out);
            vars(value, out);
        }),
        Term::Const(_) | Term::Ref(_) | Term::Compr(_) => {}
    }
}
