//! Checks the types of all of a policy's rules, each after those it reads.

use super::check::{Checker, Env};
use super::declared::Added;
use super::form::{Branch, Former, Head, Rule, is_scalar, vars};
use super::tree::Tree;
use super::turns;
use super::{Meter, Type};
use crate::ast;
use crate::error::{LoadCode, LoadError, Location};
use crate::ir;
use crate::plan::{Group, Node, NodeId};
use crate::value::Value;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

type Result<T> = std::result::Result<T, LoadError>;

/// The types that rules have while a `with` replaces what they read.
type Relaxed = HashMap<(Vec<Value>, bool), Option<Rc<Tree>>>;

/// What a policy's rules are, and which read which.
pub struct Policy<'a> {
    pub meter: &'a Meter,
    pub nodes: &'a [Node],
    pub groups: &'a [Group],
    pub functions: &'a [Group],
    /// For each place of the graph of rules, those that read it.
    pub read_by: &'a [Vec<usize>],
    /// The functions that the host adds.
    pub added: &'a Added,
    /// How many arguments each function of the policy takes.
    pub arities: &'a [usize],
    /// The documents that `with`s replace, by path, and what they leave
    /// unknown.
    relaxed: RefCell<Relaxed>,
    /// The functions by their nodes, once a `with` asks.
    function_at: OnceCell<HashMap<NodeId, usize>>,
}

/// A rule to check, and its place among the groups and then the functions.
pub struct One {
    pub group: usize,

    pub rule: Rule,
}

impl One {
    /// Where it stands in the sources.
    pub fn at(&self) -> &Location {
        &self.rule.at
    }

    /// Prepares a rule to be checked, with the names of its variables.
    pub fn new(
        meter: &Meter,
        nodes: &[Node],
        arities: &[usize],
        (group, node): (usize, NodeId),
        rule: ir::Rule,
        names: Vec<ast::Name>,
    ) -> One {
        let (_, more) = cut(&nodes[node].path);
        let former = Former::new(meter, nodes, arities, names.len(), true);
        One {
            group,
            rule: former.rule(rule, more.to_vec(), names),
        }
    }
}

impl<'a> Policy<'a> {
    pub fn new(
        meter: &'a Meter,
        nodes: &'a [Node],
        groups: &'a [Group],
        functions: &'a [Group],
        read_by: &'a [Vec<usize>],
        added: &'a Added,
        arities: &'a [usize],
    ) -> Policy<'a> {
        Policy {
            meter,
            nodes,
            groups,
            functions,
            read_by,
            added,
            arities,
            relaxed: RefCell::new(HashMap::new()),
            function_at: OnceCell::new(),
        }
    }

    /// The path of a function.
    pub fn function(&self, id: ir::FuncId) -> &'a [Value] {
        &self.nodes[self.functions[id].node].path
    }

    fn node(&self, group: usize) -> NodeId {
        match group.checked_sub(self.groups.len()) {
            Some(function) => self.functions[function].node,
            None => self.groups[group].node,
        }
    }

    /// All that depends on what a `with` replaces, which then may be anything
    /// (`relaxedDependents`).
    pub fn readers(&self, path: &[Value], function: bool) -> Option<Rc<Tree>> {
        path.iter().for_each(|key| {
            self.meter.read(key);
        });
        let key = (path.to_vec(), function);
        if let Some(known) = self.relaxed.borrow().get(&key) {
            return known.clone();
        }
        let tree = self.relax(path, function);
        let tree = tree.map(Rc::new);
        self.relaxed.borrow_mut().insert(key, tree.clone());
        tree
    }

    /// The place of a node's function, which comes after those of the groups.
    pub fn function_at(&self, node: NodeId) -> Option<usize> {
        let functions = self.function_at.get_or_init(|| {
            self.meter.work(self.functions.len() as u64);
            let functions = self.functions.iter().enumerate();
            functions.map(|(id, f)| (f.node, id)).collect()
        });
        functions.get(&node).map(|id| self.groups.len() + id)
    }

    fn relax(&self, path: &[Value], function: bool) -> Option<Tree> {
        let mut at = 0;
        for key in path {
            at = *self.nodes[at].children.get(key)?;
        }
        let groups = self.groups.len() + self.functions.len();
        // The rules at the path and below it.
        let mut left = Vec::new();
        let mut below = vec![at];
        while let Some(at) = below.pop() {
            if !self.meter.work(1) {
                return None;
            }
            let node = &self.nodes[at];
            left.extend(node.rules);
            if node.function {
                left.extend(self.function_at(at));
            }
            below.extend(node.children.values());
        }
        self.meter.work(self.read_by.len() as u64 / 64);
        let mut seen = vec![false; self.read_by.len()];
        let mut tree = None;
        while let Some(place) = left.pop() {
            if std::mem::replace(&mut seen[place], true) {
                continue;
            }
            if !self.meter.work(1 + self.read_by[place].len() as u64) {
                return None;
            }
            left.extend(&self.read_by[place]);
            if place >= groups {
                continue;
            }
            let (own, _) = cut(&self.nodes[self.node(place)].path);
            if function && own == path {
                continue;
            }
            let tree = tree.get_or_insert_with(Tree::default);
            tree.put(self.meter, Head::Data, own, Type::Any);
        }
        tree
    }

    fn too_large(&self, at: &Location) -> LoadError {
        let message = "the types of the policy take too much to check";
        LoadError::new(LoadCode::TooLarge, at, message)
    }

    /// Checks the rules, which come as they stand in the sources, and gives the
    /// types of all that they make. Of several errors it is the first there.
    pub fn check(&self, rules: &[One]) -> Result<Tree> {
        let mut tree = Tree::default();
        let mut first: Option<LoadError> = None;
        let mut failed = HashSet::new();
        let order = turns::turns(self, rules);
        if self.meter.is_spent() {
            let at = rules.first().map(|one| one.rule.at.clone());
            return Err(self.too_large(&at.unwrap_or_default()));
        }
        for one in order.into_iter().map(|nth| &rules[nth]) {
            let at = &one.rule.at;
            let result = crate::stack::with_room(|| self.rule(one, &mut tree));
            if self.meter.is_spent() {
                return Err(self.too_large(at));
            }
            let (path, _) = cut(&self.nodes[self.node(one.group)].path);
            if let Err(error) = result {
                let place =
                    |e: &LoadError| (e.location.file.clone(), e.location.row, e.location.col);
                if first
                    .as_ref()
                    .is_none_or(|first| place(&error) < place(first))
                {
                    first = Some(error);
                }
                failed.insert(path);
            }
            // What reads it has no error for that.
            if failed.contains(path) {
                tree.put(self.meter, Head::Data, path, Type::Any);
            }
        }
        match first {
            Some(error) => Err(error),
            None => Ok(tree),
        }
    }

    /// Checks one rule, and adds its type to the tree (`checkRule`).
    fn rule(&self, one: &One, tree: &mut Tree) -> Result<()> {
        let (path, _) = cut(&self.nodes[self.node(one.group)].path);
        let rule = &one.rule;
        for branch in &rule.branches {
            if self.meter.is_spent() {
                break;
            }
            let env = Env::default();
            let mut checker = Checker::new(self, tree, &rule.names, rule.vars);
            checker.body(&env, &branch.body)?;
            let kind = match one.group >= self.groups.len() {
                true => Some(self.function_type(&mut checker, branch)),
                false => {
                    let mut kind = match &branch.member {
                        Some(member) => checker
                            .kind(&env, member)
                            .map(|member| Type::set(self.meter, Some(member))),
                        None => checker.kind(&env, &branch.value),
                    };
                    for key in rule.tail.iter().rev() {
                        kind = match (checker.kind(&env, key), kind) {
                            (Some(key), Some(value)) => {
                                let rest = Some((Some(key), Some(value)));
                                Some(Type::object(self.meter, Vec::new(), rest))
                            }
                            _ => None,
                        };
                    }
                    kind
                }
            };
            if let Some(kind) = kind {
                tree.insert(self.meter, path, kind);
            }
        }
        Ok(())
    }

    fn function_type(&self, checker: &mut Checker, branch: &Branch) -> Type {
        let env = Env::default();
        // An argument that the body doesn't use may be anything.
        let mut args = Vec::new();
        branch.args.iter().for_each(|arg| vars(arg, &mut args));
        for var in args {
            if checker.var(var).is_none() {
                checker.set(var, Some(Type::Any));
            }
        }
        let args = branch.args.iter();
        let args = args.map(|arg| checker.kind(&env, arg)).collect();
        let result = checker.kind(&env, &branch.value);
        Type::function(self.meter, args, result, None)
    }

    /// Checks a query, over the types of the rules.
    pub fn query(&self, tree: &Tree, stmts: Vec<ir::Stmt>, names: &[ast::Name]) -> Result<()> {
        let former = Former::new(self.meter, self.nodes, self.arities, names.len(), false);
        let (body, vars) = former.query(stmts);
        let mut checker = Checker::new(self, tree, names, vars);
        let result = crate::stack::with_room(|| checker.body(&Env::default(), &body));
        if self.meter.is_spent() {
            let at = body.first().map(|stmt| stmt.at.clone());
            return Err(self.too_large(&at.unwrap_or_default()));
        }
        result
    }
}

/// A rule's path up to its first key that is no text, number, boolean or null.
/// To OPA that one is a variable, whose value is in the body.
fn cut(path: &[Value]) -> (&[Value], &[Value]) {
    let end = path.iter().position(|key| !is_scalar(key));
    path.split_at(end.unwrap_or(path.len()))
}
