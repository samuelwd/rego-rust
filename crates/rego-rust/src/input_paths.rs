//! Determines which paths of `input` a query can read.
//!
//! This traverses the plan, which is all that the evaluator runs. The plan also
//! contains everything that the rule index and the lookups in loops read. Each
//! struct of the plan is destructured without `..`, so that a new field causes
//! a compile error until it's handled here.
//!
//! A path stands for its value and everything below it. A value that was read
//! into a variable, a function argument, or a rule therefore adds no more
//! paths.

use crate::error::{At, Location, NOWHERE};
use crate::ir::Callee;
use crate::plan::{
    Branch, Call, CallBy, Change, Compr, Every, Expr, Guard, Iter, Key, NodeId, Pattern, Print,
    Root, Rule, Step, TextPart,
};
use crate::program::{Program, Query};
use crate::stack::with_room;
use crate::value::Value;
use std::collections::BTreeSet;
use std::fmt;

/// Why [`Engine::input_paths`](crate::Engine::input_paths) couldn't determine
/// the paths.
///
/// Experimental: it can change in a minor version.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownInputPath {
    /// The location of the first such use of `input`: of the function call,
    /// comprehension, or rule that contains it. `None` if the query itself contains
    /// it, outside a call or comprehension.
    pub location: Option<Location>,
    /// The reason, such as `input is used as a whole`. The text can change in any
    /// version.
    pub message: String,
}

impl fmt::Display for UnknownInputPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.location {
            Some(at) => write!(f, "{}:{}:{}: {}", at.file, at.row, at.col, self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for UnknownInputPath {}

const WHOLE: &str = "input is used as a whole";
const COMPUTED: &str = "a path in input has a computed key";
const CHANGED: &str = "input is changed by `with`";

/// Returns the paths that the query can read, or the first use of `input` whose
/// path can't be determined.
pub fn of(program: &Program, query: &Query) -> Result<BTreeSet<Vec<Value>>, UnknownInputPath> {
    if query.program != program.id {
        return Err(UnknownInputPath {
            location: None,
            message: "the query was prepared by another engine".into(),
        });
    }
    let mut reads = Reads {
        program,
        paths: BTreeSet::new(),
        unknown: Vec::new(),
        at: NOWHERE,
        groups: vec![false; program.groups.len()],
        functions: vec![false; program.functions.len()],
        nodes: vec![false; program.nodes.len()],
        waiting: Vec::new(),
    };
    reads.steps(&query.steps);
    while let Some(rule) = reads.waiting.pop() {
        reads.rule(rule);
    }
    let place = |at: At| program.places.get(at).or_else(|| query.places.get(at));
    let unknown = reads.unknown.into_iter().map(|(at, why)| (place(at), why));
    // A use without a location, which is in the query itself, comes first. The
    // others are sorted by file name, position, and message.
    let first = unknown.min_by_key(|(at, why)| (at.map(|at| (&at.file, at.row, at.col)), *why));
    match first {
        None => Ok(reads.paths),
        Some((at, why)) => Err(UnknownInputPath {
            location: at.cloned(),
            message: why.into(),
        }),
    }
}

struct Reads<'p> {
    program: &'p Program,
    paths: BTreeSet<Vec<Value>>,
    unknown: Vec<(At, &'static str)>,
    /// The location of the nearest function call, comprehension, or rule around
    /// the current part.
    at: At,
    /// The groups of rules, functions, and nodes of `data` that were already
    /// visited.
    groups: Vec<bool>,
    functions: Vec<bool>,
    nodes: Vec<bool>,
    /// The rules that still have to be traversed. This is a list and not
    /// recursion, because a chain of rules can have any length and would
    /// overflow the stack.
    waiting: Vec<&'p Rule>,
}

impl<'p> Reads<'p> {
    fn rule(&mut self, rule: &'p Rule) {
        let Rule {
            slots: _,
            args,
            branches,
        } = rule;
        self.at = branches.first().map_or(NOWHERE, |branch| branch.at);
        self.patterns(args);
        for branch in branches {
            let Branch {
                steps,
                tail,
                at,
                member: _,
                value,
            } = branch;
            self.at = *at;
            self.steps(steps);
            self.exprs(tail);
            self.expr(value);
        }
    }

    /// Traverses a part of the plan. If the part has a location, it replaces
    /// `self.at` until `run` returns.
    fn within(&mut self, at: At, run: impl FnOnce(&mut Self)) {
        let at = if at == NOWHERE { self.at } else { at };
        let around = std::mem::replace(&mut self.at, at);
        run(self);
        self.at = around;
    }

    fn steps(&mut self, steps: &'p [Step]) {
        with_room(|| steps.iter().for_each(|step| self.step(step)));
    }

    fn step(&mut self, step: &'p Step) {
        match step {
            Step::Test(expr) | Step::Defined(expr) => self.expr(expr),
            Step::Match(pattern, expr) | Step::Walk(expr, pattern) => {
                self.expr(expr);
                self.pattern(pattern);
            }
            Step::Iter(iter) => self.iter(iter),
            Step::Every(every) => {
                let Every {
                    domain,
                    key: _,
                    value: _,
                    steps,
                } = &**every;
                self.expr(domain);
                self.steps(steps);
            }
            Step::Not(steps) | Step::Once(steps) => self.steps(steps),
            Step::Or(left, right) => {
                self.steps(left);
                self.steps(right);
            }
            Step::With(changes, steps) => {
                changes.iter().for_each(|change| self.change(change));
                self.steps(steps);
            }
            Step::Print(print) => {
                let Print { location: _, args } = &**print;
                args.iter().for_each(|arg| self.compr(arg));
            }
            Step::Fail => {}
        }
    }

    fn change(&mut self, change: &'p Change) {
        match change {
            // Paths that are read below this `with` belong to the changed
            // input.
            Change::Input(_, expr) => {
                self.unknown.push((self.at, CHANGED));
                self.expr(expr);
            }
            Change::Data(_, expr) => self.expr(expr),
            Change::Call(_, CallBy::Call(callee)) => self.callee(*callee),
            Change::Call(_, CallBy::Value(expr) | CallBy::Late(expr)) => self.expr(expr),
        }
    }

    fn iter(&mut self, iter: &'p Iter) {
        // `find` isn't traversed, because what it looks up is also in the
        // guards, `out`, or the steps that follow.
        let Iter {
            root,
            path,
            guards,
            out,
            find: _,
        } = iter;
        if let Root::Input = root {
            // A loop reads all members of its value, so the path ends before
            // the first key that the loop iterates over.
            let single = path.iter().map_while(|key| match key {
                Key::At(expr) => Some(expr),
                Key::Each(_) => None,
            });
            self.input(single);
        }
        self.root(root);
        for key in path {
            match key {
                Key::At(expr) => self.expr(expr),
                Key::Each(pattern) => self.pattern(pattern),
            }
        }
        for guard in guards {
            let Guard {
                path: _,
                op: _,
                other,
            } = guard;
            self.expr(other);
        }
        self.pattern(out);
    }

    /// Adds the path with these keys. The path is unknown if a key isn't a
    /// constant, or if there are no keys.
    fn input<'k>(&mut self, keys: impl Iterator<Item = &'k Expr>) {
        // `1e0` equals `1`, but only `1` finds an item of an array. A caller
        // that compares the paths would take one for the other, so `1e0` counts
        // as a computed key.
        let constant = |key: &Expr| match key {
            Expr::Const(value) if value.names_one_place() => Some(value.clone()),
            _ => None,
        };
        match keys.map(constant).collect::<Option<Vec<_>>>() {
            None => self.unknown.push((self.at, COMPUTED)),
            Some(path) if path.is_empty() => self.unknown.push((self.at, WHOLE)),
            Some(path) => {
                self.paths.insert(path);
            }
        }
    }

    fn root(&mut self, root: &'p Root) {
        match root {
            Root::Input | Root::Data | Root::Slot(_) => {}
            Root::Expr(expr) => self.expr(expr),
            Root::Node(node) => self.node(*node),
        }
    }

    /// Adds every rule at or below a place in `data`, because a computed key
    /// can select any of them.
    fn node(&mut self, node: NodeId) {
        let mut open = vec![node];
        while let Some(node) = open.pop() {
            if std::mem::replace(&mut self.nodes[node], true) {
                continue;
            }
            let program = self.program;
            let node = &program.nodes[node];
            open.extend(node.children.values());
            if let Some(id) = node.rules
                && !std::mem::replace(&mut self.groups[id], true)
            {
                let group = &program.groups[id];
                self.waiting
                    .extend(group.rules.iter().chain(&group.default));
            }
        }
    }

    fn callee(&mut self, callee: Callee) {
        match callee {
            // Built-in and custom functions receive input only through their
            // arguments, which the caller traverses.
            Callee::Builtin(_) | Callee::Custom(_) => {}
            Callee::Func(id) => {
                if !std::mem::replace(&mut self.functions[id], true) {
                    let group = &self.program.functions[id];
                    self.waiting
                        .extend(group.rules.iter().chain(&group.default));
                }
            }
        }
    }

    fn exprs(&mut self, exprs: &'p [Expr]) {
        exprs.iter().for_each(|expr| self.expr(expr));
    }

    fn expr(&mut self, expr: &'p Expr) {
        with_room(|| match expr {
            Expr::Const(_) | Expr::Slot(_) => {}
            Expr::Ref(reference) => {
                let (root, keys) = &**reference;
                if let Root::Input = root {
                    self.input(keys.iter());
                }
                self.root(root);
                self.exprs(keys);
            }
            Expr::Array(items) | Expr::Set(items) => self.exprs(items),
            Expr::Object(entries) => entries.iter().for_each(|(key, value)| {
                self.expr(key);
                self.expr(value);
            }),
            Expr::ArrayCompr(compr) | Expr::SetCompr(compr) | Expr::ObjectCompr(compr) => {
                self.compr(compr);
            }
            Expr::Compare(_, sides) => {
                self.expr(&sides.0);
                self.expr(&sides.1);
            }
            Expr::Call(call) => {
                let Call { callee, args, at } = &**call;
                self.callee(*callee);
                self.within(*at, |reads| reads.exprs(args));
            }
            Expr::Template(parts) => parts.iter().for_each(|part| match part {
                TextPart::Text(_) => {}
                TextPart::Term(compr) => self.compr(compr),
            }),
        });
    }

    fn compr(&mut self, compr: &'p Compr) {
        let Compr {
            steps,
            key,
            head,
            at,
        } = compr;
        self.within(*at, |reads| {
            reads.steps(steps);
            if let Some(key) = key {
                reads.expr(key);
            }
            reads.expr(head);
        });
    }

    fn patterns(&mut self, patterns: &'p [Pattern]) {
        patterns.iter().for_each(|pattern| self.pattern(pattern));
    }

    fn pattern(&mut self, pattern: &'p Pattern) {
        with_room(|| match pattern {
            Pattern::Any | Pattern::Bind(_) => {}
            Pattern::Eq(expr) => self.expr(expr),
            Pattern::Array(items) => self.patterns(items),
            Pattern::Object(entries) => entries.iter().for_each(|(key, value)| {
                self.expr(key);
                self.pattern(value);
            }),
        });
    }
}
