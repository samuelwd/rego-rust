//! Puts each body's statements in an order in which every variable has a value
//! before it is read, and turns them into steps.
//!
//! The order is OPA's: again and again the statements in the order written,
//! each taken as soon as what it reads is known. A variable no order gives a
//! value is unsafe, and the policy is refused.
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

/// Why something could not be lowered now.
pub enum Fail {
    /// A variable has no value yet: another statement may give it one.
    Unsafe(String),
    Hard(LoadError),
}

type Res<T> = Result<T, Fail>;

impl From<LoadError> for Fail {
    fn from(error: LoadError) -> Self {
        Fail::Hard(error)
    }
}

/// How often statements and terms may be tried in a program of so many bytes, so
/// that a policy written backwards is refused rather than ordered for minutes.
/// Tried once, a byte takes less than one.
pub fn most_tries(bytes: usize) -> usize {
    5_000_000 + 2 * bytes
}

/// What a call, a `with` or a reference into `data` counts for: it takes about
/// the time and the memory of so many statements.
const READ: usize = 4;

pub struct Lower<'a> {
    nodes: &'a [Node],
    /// How many arguments each function takes.
    arities: &'a [usize],
    names: Vec<Name>,
    bound: Vec<bool>,
    /// The variables in the order they got a value, to take that back.
    trail: Vec<Var>,
    /// Which of them hold a value in between, that no name stands for.
    between: Vec<bool>,
    /// Inside a `not`, where nothing may get a value.
    negated: bool,
    /// How much of `trail` is from around the body that is being lowered.
    around: usize,
    /// While what a `not` negates is taken out of it.
    lifting: bool,
    /// While a statement is lowered with what is `hidden`.
    loose: bool,
    /// Which variables have a value that only the head may use (`early.rs`).
    hidden: Vec<bool>,
    /// Those, in the order they got it.
    hiding: Vec<Var>,
    location: Location,
    tries: &'a mut usize,
    /// The places in `data` this rule reads; `None` is a key not known.
    pub reads: Vec<Vec<Option<Value>>>,
    /// The functions it calls.
    pub calls: Vec<FuncId>,
    /// Whether it calls something that may give another value the next time, or
    /// puts such a function in another's place.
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

    /// The names of its first variables, which are the ones it was made with.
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

    /// A new variable for a value in between, which has it from the start.
    fn fresh(&mut self) -> Var {
        let var = self.between();
        self.bound[var as usize] = true;
        var
    }

    /// The same, which a statement has yet to give its value.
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

    /// Counts work that may be done again for each body around this one.
    fn spend(&mut self, work: usize) -> Res<()> {
        match self.tries.checked_sub(work) {
            Some(left) => *self.tries = left,
            None => {
                return self.hard(LoadCode::TooLarge, "the statements take too long to order");
            }
        }
        Ok(())
    }

    /// Runs `lower`, and takes back what it did when it fails.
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
        // The statement the last step is of, when that is a `with`.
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
                    // The statements above it have to give it all it reads, as in
                    // OPA (`rewritePrintCalls` in `v1/ast/compile.go`).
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

    /// Takes one of the statements that wait for each other or for nothing, if OPA
    /// takes it (`early.rs`).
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

    /// The variables that comprehensions in a statement read from around them
    /// and that have no value yet. A side of an equation may not start with
    /// such a one.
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
            // These give nothing a value.
            Kind::NotExpr(_) | Kind::NotBody(_) | Kind::And(..) | Kind::Or(..) | Kind::Print(_) => {
                Ok(())
            }
        }
    }

    /// Refuses `input.g[x] == [x | true]`, whether `x` has a value or not. OPA
    /// takes the keys of a statement for what it gives, and when those are just
    /// what its comprehensions read, it waits for another without end. What has
    /// a value from around the body is no part of that.
    fn keys_alone(&self, term: &Term) -> Res<()> {
        let around = &self.trail[..self.around.min(self.trail.len())];
        let (mut read, mut keys) = (BTreeSet::new(), BTreeSet::new());
        within(term, false, &mut read, &mut keys);
        // So it does with an argument for the answer: `f([x | true], x)`.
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

    /// Refuses `[x, y] = [1, [z | z := x]]`. As in OPA (`reorderBodyForSafety`
    /// in `v1/ast/compile.go`), a statement gives its own comprehensions
    /// nothing, and one that gives nothing else a value waits for another.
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
                // What it replaces counts as read: a rule may not replace itself.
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
                // What it replaces counts as called, as with a document.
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

    /// Whether a term names a rule or a package, and nothing within a rule's
    /// value. In a function's place, OPA keeps such a reference as it is
    /// (`validateWithFunctionValue` in `v1/ast/compile.go`).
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

    /// Whether a path goes below a rule or a function: into what it makes.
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
                // The argument past the last takes the result.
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

    /// Lowers a body with a scope of its own, and the `heads` that are
    /// evaluated once for each way through it. Everything it uses from around
    /// it must have a value; what it gives a value to ends with it.
    fn closure(&mut self, body: &ir::Body, heads: &[&Term]) -> Res<(Vec<Step>, Vec<Expr>)> {
        if let Some(var) = body.outer.iter().find(|v| !self.is_bound(**v)) {
            return self.unsafe_var(*var);
        }
        let mark = self.trail.len();
        let negated = std::mem::replace(&mut self.negated, false);
        let lifting = std::mem::replace(&mut self.lifting, false);
        let loose = std::mem::replace(&mut self.loose, false);
        let location = self.location.clone();
        // Nothing after this body can make it safe.
        let result = self.body(body.stmts.to_vec(), heads).map_err(Fail::Hard);
        self.unbind_to(mark);
        self.negated = negated;
        self.lifting = lifting;
        self.loose = loose;
        self.location = location;
        result
    }

    /// Lowers statements and what is evaluated behind them. As in OPA, what
    /// the heads read is a statement behind the others, which may give a
    /// variable its value: `p[i] := input.xs[i]`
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
        // An argument with a comprehension in it takes any value, which the
        // body then compares.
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
            // OPA's `rewriteRuleHeadRefs`: a key that is no variable is a
            // statement behind the body, before what the value reads.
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

    /// Lowers a query, all of whose variables must get a value. Those with a
    /// name are its answer.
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

/// The variables that a term's comprehensions read from around them, and those
/// in the keys of its references.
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

/// Puts the steps of the last `with` into the one before it, which is of the
/// same statement and changes the same.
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

/// The error for a variable that `print` is given and that has no value yet.
pub fn undeclared(name: &str, location: &Location) -> LoadError {
    let message = format!("var {name} is undeclared");
    LoadError::new(LoadCode::Compile, location, message)
}

/// Whether matching the term needs nothing evaluated.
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
