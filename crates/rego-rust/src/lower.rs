//! Lowers rules to steps. This orders the statements of each body so that every variable
//! has a value before it is read.
//!
//! The order is the same as in OPA. The statements are tried repeatedly in the order in
//! which they are written, and each is taken as soon as all variables that it reads have
//! a value. A variable that gets no value in any order is unsafe, and the policy is
//! refused.
//! <https://www.openpolicyagent.org/docs/faq#safety>

mod early;
mod exact;
mod expand;
mod guards;
mod inline;
mod slots;
mod terms;

pub use expand::sort;

use crate::ast::Name;
use crate::error::{LoadCode, LoadError, Location};
use crate::ir::{self, Callee, FuncId, Kind, Replacement, Target, Term, Var};
use crate::plan::{Branch, CallBy, Change, Every, Expr, Node, Pattern, Print, Rule, Step};
use crate::stop::Watch;
use crate::value::{Repr, Value};
use early::Turn;
use expand::Piece;
use std::collections::BTreeSet;

/// The reason why something can't be lowered.
pub enum Fail {
    /// The variable with this name has no value yet. Another statement may give it one,
    /// so the caller can try again later.
    Unsafe(String),
    /// A final error.
    Hard(LoadError),
}

type Res<T> = Result<T, Fail>;

impl From<LoadError> for Fail {
    fn from(error: LoadError) -> Self {
        Fail::Hard(error)
    }
}

/// Returns how many times statements and terms can be tried in a program of
/// this many bytes. A policy with its statements in reverse order is refused
/// instead of being ordered for minutes. If every statement and term is tried
/// once, that's less than one try for each byte.
pub fn most_tries(bytes: usize) -> usize {
    5_000_000 + 2 * bytes
}

/// The number of tries that a call, a `with`, or a reference into `data` counts
/// for. Each takes about the time and memory of this many statements.
const READ: usize = 4;

pub struct Lower<'a> {
    nodes: &'a [Node],
    /// The number of parameters of each function.
    arities: &'a [usize],
    names: Vec<Name>,
    bound: Vec<bool>,
    /// The variables that have a value, in the order in which they got it, so that this
    /// can be undone.
    trail: Vec<Var>,
    /// Which variables hold an intermediate value, and aren't variables of the policy.
    between: Vec<bool>,
    /// Whether the current term is inside a `not`, where no variable can get a value.
    negated: bool,
    /// How many entries of `trail` belong to the bodies around the current one.
    around: usize,
    /// Whether calls and references are being moved from a negated expression to steps
    /// before its `not`.
    lifting: bool,
    /// Whether the current statement can read the variables in `hidden`.
    loose: bool,
    /// Variables with values hidden from ordinary statement ordering. The head
    /// and statements lowered with `loose` can read them (`early.rs`).
    hidden: Vec<bool>,
    /// The hidden variables, in the order in which they were hidden.
    hiding: Vec<Var>,
    location: Location,
    tries: &'a mut usize,
    /// The paths in `data` that the rule reads. `None` stands for a key that isn't a
    /// constant.
    pub reads: Vec<Vec<Option<Value>>>,
    /// The policy's functions that the rule calls.
    pub calls: Vec<FuncId>,
    /// Whether the rule calls a function that can return different values for the same
    /// arguments, or replaces a function with such a function.
    pub varies: bool,
    pub watch: Watch,
}

impl<'a> Lower<'a> {
    pub fn new(
        nodes: &'a [Node],
        arities: &'a [usize],
        names: Vec<Name>,
        location: Location,
        tries: &'a mut usize,
    ) -> Lower<'a> {
        Lower {
            nodes,
            arities,
            bound: vec![false; names.len()],
            between: vec![false; names.len()],
            hidden: vec![false; names.len()],
            names,
            trail: Vec::new(),
            negated: false,
            around: 0,
            lifting: false,
            loose: false,
            hiding: Vec::new(),
            location,
            tries,
            reads: Vec::new(),
            calls: Vec::new(),
            varies: false,
            watch: Watch::default(),
        }
    }

    /// Returns the names of the first `count` variables, which are those that were passed
    /// to [`Lower::new`].
    pub fn names(mut self, count: usize) -> Vec<Name> {
        self.names.truncate(count);
        self.names
    }

    pub fn slots(&self) -> usize {
        self.bound.len()
    }

    fn hard<T>(&self, code: LoadCode, message: impl Into<String>) -> Res<T> {
        Err(Fail::Hard(LoadError::new(code, &self.location, message)))
    }

    /// Returns a new variable for an intermediate value. The variable already counts as
    /// having a value.
    fn fresh(&mut self) -> Var {
        let var = self.between();
        self.bound[var as usize] = true;
        var
    }

    /// Returns a new variable for an intermediate value that a statement still has to
    /// give.
    fn between(&mut self) -> Var {
        let var = Var::try_from(self.bound.len()).unwrap_or(Var::MAX);
        self.bound.push(false);
        self.hidden.push(false);
        self.between.push(true);
        self.names.push("a value in between".into());
        var
    }

    fn is_bound(&self, var: Var) -> bool {
        self.bound[var as usize] || self.loose && self.has_value(var)
    }

    fn bind(&mut self, var: Var) -> Res<()> {
        if self.negated {
            return self.unsafe_var(var);
        }
        if !self.bound[var as usize] {
            self.bound[var as usize] = true;
            self.trail.push(var);
        }
        Ok(())
    }

    fn unsafe_var<T>(&self, var: Var) -> Res<T> {
        Err(Fail::Unsafe(self.names[var as usize].to_string()))
    }

    fn unbind_to(&mut self, mark: usize) {
        while self.trail.len() > mark {
            if let Some(var) = self.trail.pop() {
                self.bound[var as usize] = false;
            }
        }
    }

    /// Counts tries toward the limit. The same work can be repeated for each
    /// surrounding body.
    fn spend(&mut self, work: usize) -> Res<()> {
        match self.tries.checked_sub(work) {
            Some(left) => *self.tries = left,
            None => {
                return self.hard(LoadCode::TooLarge, "the statements take too long to order");
            }
        }
        Ok(())
    }

    /// Runs `lower`. On failure, undoes bindings recorded in `trail`, removes
    /// appended steps, and restores `negated`. Work still counts toward the limit.
    fn attempt<T>(
        &mut self,
        out: &mut Vec<Step>,
        lower: impl FnOnce(&mut Self, &mut Vec<Step>) -> Res<T>,
    ) -> Res<T> {
        self.spend(1)?;
        self.watch.check().map_err(Fail::Hard)?;
        let (mark, length, negated) = (self.trail.len(), out.len(), self.negated);
        let result = lower(self, out);
        if result.is_err() {
            self.unbind_to(mark);
            out.truncate(length);
            self.negated = negated;
        }
        result
    }

    /// Orders and lowers a body's statements.
    fn stmts(&mut self, stmts: Vec<ir::Stmt>, out: &mut Vec<Step>) -> Result<(), LoadError> {
        let mut left = self.expand(stmts);
        self.watch.check()?;
        // If the last step is a `with` of an expanded statement, the number of that
        // statement.
        let mut last = None;
        while !left.is_empty() {
            let before = left.len();
            let mut later = Vec::new();
            let mut missing = None;
            for piece in left {
                self.location = piece.stmt.location.clone();
                let from = out.len();
                match self.attempt(out, |l, out| l.strict(&piece, out)) {
                    Ok(()) => {
                        if last == Some(piece.of) {
                            join(out, from);
                        }
                        let with = matches!(out.last(), Some(Step::With(..)));
                        last = (with && piece.exact).then_some(piece.of);
                    }
                    // The statements before a `print` must give a value to every variable
                    // that it reads, as in OPA (`rewritePrintCalls` in
                    // `v1/ast/compile.go`).
                    Err(Fail::Unsafe(name)) if matches!(piece.stmt.kind, Kind::Print(_)) => {
                        return Err(undeclared(&name, &piece.stmt.location));
                    }
                    Err(Fail::Unsafe(name)) => {
                        missing.get_or_insert((name, piece.stmt.location.clone()));
                        later.push(piece);
                    }
                    Err(Fail::Hard(error)) => return Err(error),
                }
            }
            if later.len() == before {
                match self.one_early(&mut later, out) {
                    Ok(true) => last = None,
                    Ok(false) => {
                        let (name, location) = missing.unwrap_or_default();
                        return Err(unsafe_error(&name, &location));
                    }
                    Err(fail) => return self.settle(Err(fail)),
                }
            }
            left = later;
        }
        Ok(())
    }

    /// Lowers one of the statements that are left when each of them has a
    /// variable without a value, if OPA accepts one (`early.rs`). Returns
    /// whether it did.
    fn one_early(&mut self, left: &mut Vec<Piece>, out: &mut Vec<Step>) -> Res<bool> {
        for turn in [Turn::Equation, Turn::Holds, Turn::Test] {
            for at in 0..left.len() {
                self.location = left[at].stmt.location.clone();
                match self.early(&left[at], turn, out) {
                    Ok(()) => {
                        left.remove(at);
                        return Ok(true);
                    }
                    Err(Fail::Unsafe(_)) => {}
                    hard => hard?,
                }
            }
        }
        Ok(false)
    }

    fn stmt(&mut self, piece: &Piece, out: &mut Vec<Step>) -> Res<()> {
        let stmt = &piece.stmt;
        stacker::maybe_grow(128 * 1024, 1024 * 1024, || {
            let lower = match piece.exact {
                true => Self::exact,
                false => Self::kind,
            };
            if stmt.with.is_empty() {
                let mark = self.trail.len();
                let mut early = Vec::new();
                let done = self.read_within(&stmt.kind, &mut early);
                let done = done.and_then(|()| lower(self, &stmt.kind, out));
                self.not_from_itself(&stmt.kind, &early, done)?;
                return self.not_by_itself(&early, mark);
            }
            let mut changes = Vec::new();
            for with in &stmt.with {
                changes.push(self.change(with, out)?);
            }
            let mut steps = Vec::new();
            let mark = self.trail.len();
            let mut early = Vec::new();
            let done = self.read_within(&stmt.kind, &mut early);
            let done = done.and_then(|()| lower(self, &stmt.kind, &mut steps));
            self.not_from_itself(&stmt.kind, &early, done)?;
            out.push(Step::With(changes, steps));
            self.not_by_itself(&early, mark)
        })
    }

    /// Adds to `early` the outer variables that comprehensions in the statement read and
    /// that have no value yet. Fails if a reference in the statement starts with a
    /// variable that has no value yet.
    fn read_within(&self, kind: &Kind, early: &mut Vec<Var>) -> Res<()> {
        match kind {
            Kind::Unify(a, b) | Kind::Assign(a, b) => {
                let left = self.reads_early(a, early);
                left.and(self.reads_early(b, early))
            }
            Kind::Term(term) => {
                self.reads_early(term, early)?;
                self.keys_alone(term)
            }
            Kind::Every { domain, .. } => {
                self.reads_early(domain, early)?;
                self.keys_alone(domain)
            }
            // These statements don't give a value to any variable.
            Kind::NotExpr(_) | Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) | Kind::Print(_) => {
                Ok(())
            }
        }
    }

    /// Refuses a statement such as `input.g[x] == [x | true]`, whether `x` has a value or
    /// not. OPA assumes that a statement gives a value to the variables in its keys. If
    /// these are exactly the variables that the statement's comprehensions read, OPA
    /// always waits for another statement. Variables that have a value from an enclosing
    /// body don't count.
    fn keys_alone(&self, term: &Term) -> Res<()> {
        let around = &self.trail[..self.around.min(self.trail.len())];
        let (mut read, mut keys) = (BTreeSet::new(), BTreeSet::new());
        within(term, false, &mut read, &mut keys);
        // The same applies to an extra argument that takes the result of a call, as in
        // `f([x | true], x)`.
        if let Term::Call(callee, args, _) = term {
            let answers = args.iter().skip(self.arity(*callee));
            answers.for_each(|answer| exact::given_by(answer, &mut keys));
        }
        read.retain(|var| !around.contains(var));
        match read.first() {
            Some(var) if read == keys => self.unsafe_var(*var),
            _ => Ok(()),
        }
    }

    fn reads_early(&self, term: &Term, early: &mut Vec<Var>) -> Res<()> {
        stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
            Term::Ref(reference) => {
                if let ir::Head::Term(Term::Var(var)) = &reference.0
                    && !self.is_bound(*var)
                {
                    return self.unsafe_var(*var);
                }
                let mut keys = reference.1.iter();
                keys.try_for_each(|key| self.reads_early(key, early))
            }
            Term::Array(items) | Term::Set(items) | Term::Call(_, items, _) => items
                .iter()
                .try_for_each(|item| self.reads_early(item, early)),
            Term::Object(entries) => entries.iter().try_for_each(|(key, value)| {
                self.reads_early(key, early)?;
                self.reads_early(value, early)
            }),
            Term::ArrayCompr(_, body) | Term::SetCompr(_, body) | Term::ObjectCompr(_, body) => {
                early.extend(body.outer.iter().filter(|v| !self.is_bound(**v)));
                Ok(())
            }
            _ => Ok(()),
        })
    }

    /// Refuses a statement such as `[x, y] = [1, [z | z := x]]`, in which a comprehension
    /// reads a variable that the statement itself gives a value. In OPA
    /// (`reorderBodyForSafety` in `v1/ast/compile.go`), a statement can't give values to
    /// its own comprehensions. The error is final if the statement also gives a value to
    /// another variable. Otherwise, the statement waits for another one.
    ///
    /// `early` has the variables that the comprehensions read, and `mark` is the length
    /// of `trail` before the statement.
    fn not_by_itself(&self, early: &[Var], mark: usize) -> Res<()> {
        let Some(var) = early.first() else {
            return Ok(());
        };
        let given = &self.trail[mark..];
        let others = |v: &&Var| !self.between[**v as usize] && !early.contains(v);
        if given.iter().any(|v| others(&v)) {
            let name = &self.names[*var as usize];
            return Err(Fail::Hard(unsafe_error(name, &self.location)));
        }
        self.unsafe_var(*var)
    }

    fn change(&mut self, with: &ir::With, out: &mut Vec<Step>) -> Res<Change> {
        let keys = match &with.target {
            Target::Input(path) | Target::Data(path) => path.len(),
            Target::Call(_) => 0,
        };
        self.spend(READ + keys)?;
        let value = |l: &mut Self, out: &mut Vec<Step>| match &with.value {
            Replacement::Term(term) => l.term(term, out),
            Replacement::Call(_) => {
                l.hard(LoadCode::Compile, "a function may only replace a function")
            }
        };
        Ok(match &with.target {
            Target::Input(path) => Change::Input(path.clone(), value(self, out)?),
            Target::Data(path) => {
                if self.inside_rule(path) {
                    return self.hard(
                        LoadCode::Compile,
                        "with keyword cannot partially replace virtual document(s)",
                    );
                }
                // The replaced path counts as read, so a rule that replaces itself is
                // refused as recursive.
                self.reads.push(path.iter().cloned().map(Some).collect());
                Change::Data(path.clone(), value(self, out)?)
            }
            Target::Call(callee) => {
                if let Callee::Builtin(builtin) = callee
                    && (builtin.name == "walk" || crate::plan::Op::of(builtin.name).is_some())
                {
                    let message =
                        format!("replacing {} using `with` is not supported", builtin.name);
                    return self.hard(LoadCode::Unsupported, message);
                }
                // The replaced function counts as called, like a replaced path in `data`
                // counts as read.
                if let Callee::Func(id) = callee {
                    self.calls.push(*id);
                }
                let by = match &with.value {
                    Replacement::Term(term) => {
                        let late = self.is_document(term);
                        let value = self.term(term, out)?;
                        if late {
                            CallBy::Late(value)
                        } else {
                            CallBy::Value(value)
                        }
                    }
                    Replacement::Call(by) => {
                        if let Callee::Func(id) = by {
                            self.calls.push(*id);
                        }
                        self.varies |= by.varies();
                        CallBy::Call(*by)
                    }
                };
                Change::Call(*callee, by)
            }
        })
    }

    /// Returns whether a term refers to a whole rule or package, and not to a part of a
    /// rule's value. If a `with` replaces a function with such a reference, OPA doesn't
    /// evaluate the reference first (`validateWithFunctionValue` in
    /// `v1/ast/compile.go`).
    fn is_document(&self, term: &Term) -> bool {
        let Term::Ref(reference) = term else {
            return false;
        };
        let (ir::Head::Data, keys) = &**reference else {
            return false;
        };
        let below = |node: usize, key: &Term| match key {
            Term::Const(key) => self.nodes[node].children.get(key).copied(),
            _ => None,
        };
        keys.iter().try_fold(0, below).is_some()
    }

    /// Returns whether a path goes below a rule or function, that is, into its value.
    fn inside_rule(&self, path: &[Value]) -> bool {
        let mut node = 0;
        for key in path {
            if self.nodes[node].rules.is_some() || self.nodes[node].function {
                return true;
            }
            match self.nodes[node].children.get(key) {
                Some(child) => node = *child,
                None => return false,
            }
        }
        false
    }

    fn kind(&mut self, kind: &Kind, out: &mut Vec<Step>) -> Res<()> {
        match kind {
            Kind::Term(Term::Call(callee, args, at)) if args.len() > self.arity(*callee) => {
                // An extra argument after the last parameter takes the result.
                let (result, args) = args.split_last().unwrap_or((&Term::Wildcard, &[]));
                self.unify(result, &Term::Call(*callee, args.to_vec(), *at), out)
            }
            Kind::Term(term) => {
                let expr = self.term(term, out)?;
                match expr {
                    Expr::Const(Value(Repr::Bool(false))) => out.push(Step::Fail),
                    Expr::Const(_) => {}
                    expr => out.push(Step::Test(expr)),
                }
                Ok(())
            }
            Kind::Unify(a, b) => self.unify(a, b, out),
            Kind::Assign(a, b) => self.assign(a, b, out),
            Kind::Every {
                key,
                value,
                domain,
                body,
            } => {
                let domain = self.term(domain, out)?;
                let mark = self.trail.len();
                for var in key.iter().chain(value) {
                    self.bound[*var as usize] = true;
                    self.trail.push(*var);
                }
                let steps = self.closure(body, &[]);
                self.unbind_to(mark);
                out.push(Step::Every(Box::new(Every {
                    domain,
                    key: *key,
                    value: *value,
                    steps: steps?.0,
                })));
                Ok(())
            }
            Kind::NotBody(body) => {
                let steps = self.closure(body, &[])?.0;
                out.push(Step::Not(steps));
                Ok(())
            }
            Kind::And(a, b) => {
                let a = self.closure(a, &[])?.0;
                let b = self.closure(b, &[])?.0;
                out.push(Step::Once(a));
                out.push(Step::Once(b));
                Ok(())
            }
            Kind::Or(a, b) => {
                let a = self.closure(a, &[])?.0;
                let b = self.closure(b, &[])?.0;
                out.push(Step::Or(a, b));
                Ok(())
            }
            Kind::Print(args) => {
                let args = args.iter().map(|(head, body)| self.compr(None, head, body));
                let args = args.collect::<Res<_>>()?;
                let location = self.location.clone();
                out.push(Step::Print(Box::new(Print { location, args })));
                Ok(())
            }
            Kind::NotExpr(_) => self.exact(kind, out),
        }
    }

    /// Lowers a body with a scope of its own, and the `heads`, which are evaluated once
    /// for each solution of the body. All variables of enclosing bodies that the body
    /// uses must have a value. Variables that get a value in the body lose it at the end
    /// of the body.
    fn closure(&mut self, body: &ir::Body, heads: &[&Term]) -> Res<(Vec<Step>, Vec<Expr>)> {
        if let Some(var) = body.outer.iter().find(|v| !self.is_bound(**v)) {
            return self.unsafe_var(*var);
        }
        let mark = self.trail.len();
        let negated = std::mem::replace(&mut self.negated, false);
        let lifting = std::mem::replace(&mut self.lifting, false);
        let loose = std::mem::replace(&mut self.loose, false);
        let location = self.location.clone();
        // An unsafe variable in this body is a final error, because no statement outside
        // the body can give it a value.
        let result = self.body(body.stmts.to_vec(), heads).map_err(Fail::Hard);
        self.unbind_to(mark);
        self.negated = negated;
        self.lifting = lifting;
        self.loose = loose;
        self.location = location;
        result
    }

    /// Lowers statements and the `heads`, which are evaluated after them. As in OPA,
    /// calls and references in the heads become statements after the others, and can give
    /// a value to a variable, such as `i` in `p[i] := input.xs[i]`
    /// (`rewriteExprTermsInHead` and `rewriteRefsInHead` in
    /// `v1/ast/compile.go`).
    fn body(
        &mut self,
        stmts: Vec<ir::Stmt>,
        heads: &[&Term],
    ) -> Result<(Vec<Step>, Vec<Expr>), LoadError> {
        let hiding = self.hiding.len();
        let result = self.body_and_heads(stmts, heads, hiding);
        for var in self.hiding.drain(hiding..) {
            self.hidden[var as usize] = false;
        }
        result
    }

    fn body_and_heads(
        &mut self,
        mut stmts: Vec<ir::Stmt>,
        heads: &[&Term],
        hiding: usize,
    ) -> Result<(Vec<Step>, Vec<Expr>), LoadError> {
        let location = self.location.clone();
        let around = std::mem::replace(&mut self.around, self.trail.len());
        let mut heads: Vec<Term> = heads.iter().map(|&head| head.clone()).collect();
        let mut behind = Vec::new();
        for head in &mut heads {
            self.calls(head, &mut behind);
        }
        for head in &mut heads {
            if expand::reads(head) {
                self.take(head, &mut behind);
            }
        }
        stmts.extend(behind.into_iter().map(|kind| statement(kind, &location)));
        let mut steps = Vec::new();
        self.stmts(stmts, &mut steps)?;
        self.around = around;
        self.location = location;
        for at in hiding..self.hiding.len() {
            let var = self.hiding[at];
            if !self.bound[var as usize] {
                self.bound[var as usize] = true;
                self.trail.push(var);
            }
        }
        let mut values = Vec::new();
        for head in &heads {
            let value = self.term(head, &mut steps);
            values.push(self.settle(value)?);
        }
        self.watch.check()?;
        let steps = inline::inline(steps, &mut values, &self.between, &self.watch);
        self.watch.check()?;
        Ok((guards::fold(steps), values))
    }

    fn final_fail(&self, fail: Fail) -> Fail {
        match fail {
            Fail::Unsafe(name) => Fail::Hard(unsafe_error(&name, &self.location)),
            hard @ Fail::Hard(_) => hard,
        }
    }

    fn settle<T>(&self, result: Res<T>) -> Result<T, LoadError> {
        result.map_err(|fail| match self.final_fail(fail) {
            Fail::Hard(error) => error,
            Fail::Unsafe(name) => unsafe_error(&name, &self.location),
        })
    }

    /// Lowers a whole rule.
    pub fn rule(&mut self, rule: &ir::Rule) -> Result<Rule, LoadError> {
        let mut args = Vec::new();
        // An argument that can't be matched as a simple pattern, for example because it
        // contains a comprehension, takes any value. The body then compares the value.
        let mut extra = Vec::new();
        for arg in &rule.args {
            if is_simple(arg) {
                let pattern = self.pattern(arg, &mut Vec::new());
                args.push(self.settle(pattern)?);
            } else {
                let var = self.fresh();
                args.push(Pattern::Bind(var));
                let kind = Kind::Unify(Term::Var(var), arg.clone());
                extra.push(statement(kind, &rule.location));
            }
        }
        let mark = self.trail.len();
        let mut branches = Vec::new();
        for (at, branch) in rule.branches.iter().enumerate() {
            let mut stmts = branch.stmts.clone();
            // A key that isn't a constant or a variable becomes a statement after the
            // body, before the statements for the value, as in OPA's
            // `rewriteRuleHeadRefs`.
            let mut keys = Vec::new();
            for key in rule.tail.iter().filter(|_| at == 0) {
                keys.push(match key {
                    Term::Const(_) | Term::Var(_) => key.clone(),
                    key => {
                        let var = Term::Var(self.between());
                        let kind = Kind::Unify(var.clone(), key.clone());
                        stmts.push(statement(kind, &rule.location));
                        var
                    }
                });
            }
            stmts.extend(extra.iter().cloned());
            let mut heads: Vec<&Term> = keys.iter().collect();
            heads.push(rule.member.as_ref().unwrap_or(&branch.value));
            self.location = rule.location.clone();
            let (steps, mut tail) = self.body(stmts, &heads)?;
            let value = tail.pop().unwrap_or(Expr::Const(Value(Repr::Null)));
            self.unbind_to(mark);
            branches.push(Branch {
                steps,
                tail,
                at: branch.at,
                member: rule.member.is_some(),
                value,
            });
        }
        let mut rule = Rule {
            slots: 0,
            args,
            branches,
        };
        rule.slots = slots::renumber(&mut rule);
        Ok(rule)
    }

    /// Lowers a query. Each of its variables must get a value, and those with a
    /// name are in its result.
    pub fn query(
        &mut self,
        stmts: &[ir::Stmt],
        names: &[(Name, Var)],
    ) -> Result<Vec<Step>, LoadError> {
        let mut steps = Vec::new();
        self.stmts(stmts.to_vec(), &mut steps)?;
        if let Some((name, _)) = names.iter().find(|(_, var)| !self.bound[*var as usize]) {
            return Err(unsafe_error(name, &self.location));
        }
        self.watch.check()?;
        let steps = inline::inline(steps, &mut [], &self.between, &self.watch);
        self.watch.check()?;
        Ok(guards::fold(steps))
    }
}

/// Adds the outer variables that a term's comprehensions read to `read`, and the
/// variables in the keys of its references to `keys`. `key` says whether the term itself
/// is in such a key.
fn within(term: &Term, key: bool, read: &mut BTreeSet<Var>, keys: &mut BTreeSet<Var>) {
    stacker::maybe_grow(64 * 1024, 1024 * 1024, || match term {
        Term::Var(var) if key => drop(keys.insert(*var)),
        Term::Wildcard if key => drop(keys.insert(exact::ANY)),
        Term::Ref(reference) => {
            let path = reference.1.iter();
            path.for_each(|part| within(part, true, read, keys));
        }
        Term::Array(items) | Term::Set(items) | Term::Call(_, items, _) => {
            items.iter().for_each(|item| within(item, key, read, keys));
        }
        Term::Object(entries) => entries.iter().for_each(|(name, value)| {
            within(name, key, read, keys);
            within(value, key, read, keys);
        }),
        Term::ArrayCompr(_, body) | Term::SetCompr(_, body) | Term::ObjectCompr(_, body) => {
            read.extend(&body.outer);
        }
        _ => {}
    });
}

fn statement(kind: Kind, at: &Location) -> ir::Stmt {
    ir::Stmt {
        location: at.clone(),
        kind,
        with: Vec::new(),
    }
}

/// Moves the steps of the last `with` into the `with` before it. Both come from the same
/// statement and have the same changes. Does nothing if `steps` has anything else than
/// one `with` from position `from` on.
fn join(steps: &mut Vec<Step>, from: usize) {
    if steps.len() != from + 1 || !matches!(steps[from], Step::With(..)) {
        return;
    }
    if let Some(Step::With(_, more)) = steps.pop()
        && let Some(Step::With(_, first)) = steps.last_mut()
    {
        first.extend(more);
    }
}

fn unsafe_error(name: &str, location: &Location) -> LoadError {
    LoadError::new(
        LoadCode::UnsafeVar,
        location,
        format!("var {name} is unsafe"),
    )
}

/// Returns the error for an argument of `print` that uses a variable without a value.
pub fn undeclared(name: &str, location: &Location) -> LoadError {
    let message = format!("var {name} is undeclared");
    LoadError::new(LoadCode::Compile, location, message)
}

/// Returns whether the term can be matched as a pattern without evaluating anything.
fn is_simple(term: &Term) -> bool {
    match term {
        Term::Const(_) | Term::Var(_) | Term::Wildcard => true,
        Term::Array(items) => items.iter().all(is_simple),
        Term::Object(entries) => entries
            .iter()
            .all(|(k, v)| matches!(k, Term::Const(_)) && is_simple(v)),
        _ => false,
    }
}
