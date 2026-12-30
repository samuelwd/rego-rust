//! Builds a program from modules: the tree of rules and packages, and the lowered rules. It
//! also makes the checks that need all rules, for conflicts and recursion.

mod given;
mod recursion;

use crate::ast;
use crate::builtins::{Cache, rego};
use crate::error::{LoadCode, LoadError, Location, Places};
use crate::function;
use crate::host::Host;
use crate::index;
use crate::ir::Callee;
use crate::lower::{Lower, most_tries};
use crate::parser;
use crate::plan::{Branch, Expr, Group, Node, Rule, Slot, Step};
use crate::resolve::{Imports, Resolver, Symbols};
use crate::stop::{Stop, Watch};
use crate::types;
use crate::value::{Repr, Value};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

type Result<T> = std::result::Result<T, LoadError>;

/// The maximum total size of the modules of a policy, in bytes.
pub(crate) const MAX_SOURCE: usize = 16 * 1024 * 1024;

/// The ID of the next program.
static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Program {
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub functions: Vec<Group>,
    /// Compiled patterns, shared by every evaluation.
    pub cache: Arc<Cache>,
    /// A number that is unique among all programs of the process.
    pub id: u64,
    /// The locations of rules and calls, for the errors of an evaluation.
    pub places: Places,
    arities: Vec<usize>,
    symbols: Symbols,
    /// The types of the values of all rules, for the type check of a query.
    types: types::Tree,
    /// For each group and function, in the numbering of the graph of rules, the positions of
    /// those that read it.
    read_by: Vec<Vec<usize>>,
    /// The types of the functions that the host adds.
    added: types::Added,
}

/// A query ready to run.
pub struct Query {
    /// The ID of the program that prepared the query. The steps refer to its rules, so the
    /// query can't run with another program.
    pub program: u64,
    pub steps: Vec<Step>,
    pub slots: usize,
    /// The query's variables by name.
    pub names: Vec<(ast::Name, Slot)>,
    /// The locations of the query's calls. Their numbers continue those of the program.
    pub places: Places,
}

/// What kind of value the rules with one name define.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Complete,
    /// A partial set.
    Set,
    /// A partial object: the name has a key that isn't a constant. `sets` says whether the
    /// rules use `contains`, so that the object's values are sets.
    Object {
        sets: bool,
    },
}

struct Placed<'m> {
    module: usize,
    rule: &'m ast::Rule,
    place: Place,
    /// How many of the head's keys lead to the rule's node. They are the constant keys at the
    /// start of the path.
    prefix: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Group(usize),
    Function(usize),
}

fn refuse<T>(code: LoadCode, at: &Location, message: impl Into<String>) -> Result<T> {
    Err(LoadError::new(code, at, message))
}

pub fn path_text(path: &[Value]) -> String {
    let mut out = String::from("data");
    for key in path {
        match key {
            Value(Repr::String(s, _)) => {
                out.push('.');
                out.push_str(s);
            }
            other => {
                out.push('[');
                out.push_str(&other.to_term());
                out.push(']');
            }
        }
    }
    out
}

impl Program {
    /// Loads modules, each given as a name and its text. If `indexed` is false, the program
    /// has no indexes. Tests compare the results with and without them.
    pub fn load(sources: &[(&str, &str)], indexed: bool, mut host: Host) -> Result<Program> {
        crate::builtins::ready()?;
        function::prepare(&mut host.functions)?;
        let added = types::added(&host.functions);
        let total: usize = sources.iter().map(|(_, text)| text.len()).sum();
        if total > MAX_SOURCE {
            return refuse(
                LoadCode::TooLarge,
                &Location::default(),
                format!("the policy is {total} bytes; at most {MAX_SOURCE} are read"),
            );
        }
        let mut modules = sources
            .iter()
            .map(|(name, text)| parser::module(name, text))
            .collect::<Result<Vec<_>>>()?;
        rego::annotations::answer(sources, &mut modules, &host)?;
        for module in modules.iter_mut().filter(|module| module.below_data) {
            module.package.insert(0, Value::string("data"));
        }
        let mut program = Program {
            nodes: vec![Node::default()],
            groups: Vec::new(),
            functions: Vec::new(),
            cache: Arc::new(Cache::new(host.clone())),
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            places: Places::default(),
            arities: Vec::new(),
            symbols: Symbols {
                host,
                ..Symbols::default()
            },
            types: types::Tree::default(),
            read_by: Vec::new(),
            added,
        };
        let placed = program.place(&modules)?;
        program.check_places(&placed)?;
        given::prepare(&mut program.nodes);
        program.lower(&modules, &placed, total)?;
        for group in program.groups.iter_mut().chain(&mut program.functions) {
            group.same = same(group, &program.nodes);
            let member = |rule: &Rule| rule.branches[0].tail.is_empty() && rule.branches[0].member;
            group.set = group.partial && group.rules.iter().all(member);
        }
        let (groups, functions) = (&mut program.groups, &mut program.functions);
        index::prepare(&program.nodes, groups, functions, indexed);
        Ok(program)
    }

    /// Returns a line for each group with an index, which describes the index.
    #[cfg(feature = "unstable")]
    pub fn indexes(&self) -> Vec<String> {
        let groups = self.groups.iter().chain(&self.functions);
        let indexed = groups.filter_map(|group| {
            let index = group.index.as_ref()?;
            Some(format!("{}: {index}", group.name))
        });
        indexed.collect()
    }

    /// Returns the node at a path below `start`. Creates missing nodes.
    fn node(&mut self, start: usize, path: &[Value]) -> usize {
        let mut node = start;
        for key in path {
            node = match self.nodes[node].children.get(key) {
                Some(child) => *child,
                None => {
                    let child = self.nodes.len();
                    let mut path = self.nodes[node].path.clone();
                    path.push(key.clone());
                    self.nodes[node].children.insert(key.clone(), child);
                    self.nodes.push(Node {
                        path,
                        ..Node::default()
                    });
                    child
                }
            };
        }
        node
    }

    /// Assigns every rule to a node in the tree, and to a group or function.
    fn place<'m>(&mut self, modules: &'m [ast::Module]) -> Result<Vec<Placed<'m>>> {
        let mut placed = Vec::new();
        for (at, module) in modules.iter().enumerate() {
            let package = self.node(0, &module.package);
            self.nodes[package].package = true;
            let names = self
                .symbols
                .packages
                .entry(module.package.clone())
                .or_default();
            names.extend(module.rules.iter().map(|rule| rule.name.clone()));
            for rule in &module.rules {
                let mut keys = vec![Value::string(rule.name.clone())];
                let constants = rule.path.iter().map_while(|key| match &key.kind {
                    ast::TermKind::Const(value) => Some(value.clone()),
                    _ => None,
                });
                keys.extend(constants);
                let prefix = keys.len() - 1;
                let node = self.node(package, &keys);
                let place = match &rule.args {
                    Some(args) => {
                        if prefix < rule.path.len() {
                            let message = "a function's name must be constant";
                            return refuse(LoadCode::Compile, &rule.location, message);
                        }
                        self.nodes[node].function = true;
                        let path = self.nodes[node].path.clone();
                        let next = self.functions.len();
                        let (id, arity) = *self
                            .symbols
                            .functions
                            .entry(path)
                            .or_insert((next, args.len()));
                        if arity != args.len() {
                            let message = format!("conflicting rules {} found: arity", rule.name);
                            return refuse(LoadCode::Type, &rule.location, message);
                        }
                        if id == next {
                            self.functions.push(Group {
                                name: path_text(&self.nodes[node].path),
                                node,
                                arity,
                                ..Group::default()
                            });
                            self.arities.push(arity);
                        }
                        Place::Function(id)
                    }
                    None => {
                        let id = self.nodes[node].rules.unwrap_or(self.groups.len());
                        if id == self.groups.len() {
                            self.nodes[node].rules = Some(id);
                            self.groups.push(Group {
                                name: path_text(&self.nodes[node].path),
                                node,
                                ..Group::default()
                            });
                        }
                        Place::Group(id)
                    }
                };
                placed.push(Placed {
                    module: at,
                    rule,
                    place,
                    prefix,
                });
            }
        }
        Ok(placed)
    }

    /// Refuses rules that have the same name but can't be combined, invalid default rules, and
    /// conflicts between a rule or function and what is above or below it.
    /// <https://www.openpolicyagent.org/docs/policy-language#rules>
    fn check_places(&mut self, placed: &[Placed]) -> Result<()> {
        let mut shapes: Vec<Option<Shape>> = vec![None; self.groups.len()];
        let mut defaults = HashSet::new();
        for one in placed {
            let (rule, at) = (one.rule, &one.rule.location);
            let name = match one.place {
                Place::Group(id) => &self.groups[id].name,
                Place::Function(id) => &self.functions[id].name,
            };
            if rule.default {
                let key = (matches!(one.place, Place::Group(_)), name.clone());
                if !defaults.insert(key) {
                    return refuse(
                        LoadCode::Type,
                        at,
                        format!("multiple default rules {name} found"),
                    );
                }
                check_default(rule)?;
                if rule.member.is_some() || one.prefix < rule.path.len() {
                    return refuse(
                        LoadCode::Parse,
                        at,
                        "a default rule must have a constant name",
                    );
                }
            }
            let Place::Group(id) = one.place else {
                continue;
            };
            let shape = match (&rule.member, one.prefix < rule.path.len()) {
                (member, true) => Shape::Object {
                    sets: member.is_some(),
                },
                (Some(_), false) => Shape::Set,
                (None, false) => Shape::Complete,
            };
            if shapes[id].is_some_and(|known| known != shape) {
                return refuse(
                    LoadCode::Type,
                    at,
                    format!("conflicting rules {name} found"),
                );
            }
            shapes[id] = Some(shape);
            self.groups[id].partial = shape != Shape::Complete;
        }
        self.check_functions(placed)?;
        self.check_below(placed, &shapes)
    }

    /// Refuses a function at a package's path, above a rule, function, or package, or below
    /// a rule.
    fn check_functions(&self, placed: &[Placed]) -> Result<()> {
        for one in placed {
            let Place::Function(id) = one.place else {
                continue;
            };
            let Group { name, node, .. } = &self.functions[id];
            let here = &self.nodes[*node];
            let clash = if here.package || !here.children.is_empty() {
                "the rules or packages below it"
            } else if self.has_rule_above(*node) {
                "the rule above it"
            } else {
                continue;
            };
            let message = format!("function {name} conflicts with {clash}");
            return refuse(LoadCode::Type, &one.rule.location, message);
        }
        Ok(())
    }

    /// Refuses a rule that has rules or packages below its path, unless the rule defines a
    /// partial object. Also refuses a name that is both a rule and a function.
    fn check_below(&self, placed: &[Placed], shapes: &[Option<Shape>]) -> Result<()> {
        for node in &self.nodes {
            let Some(id) = node.rules else { continue };
            let name = &self.groups[id].name;
            let object = matches!(shapes[id], Some(Shape::Object { .. }));
            let clash = if node.package && !object {
                format!("package {name} conflicts with a rule")
            } else if node.function {
                format!("conflicting rules {name} found")
            } else if !object && !node.children.is_empty() {
                format!("rule {name} conflicts with the rules or packages below it")
            } else {
                continue;
            };
            let at = placed
                .iter()
                .find(|one| one.place == Place::Group(id))
                .map(|one| one.rule.location.clone())
                .unwrap_or_default();
            return refuse(LoadCode::Type, &at, clash);
        }
        Ok(())
    }

    fn has_rule_above(&self, node: usize) -> bool {
        let mut above = 0;
        self.nodes[node].path.iter().any(|key| {
            let rules = self.nodes[above].rules.is_some();
            above = self.nodes[above].children[key];
            rules
        })
    }

    fn lower(&mut self, modules: &[ast::Module], placed: &[Placed], bytes: usize) -> Result<()> {
        let meter = types::Meter::new(bytes);
        let imports = modules
            .iter()
            .map(Imports::new)
            .collect::<Result<Vec<_>>>()?;
        let mut tries = most_tries(bytes);
        let mut places = Places::default();
        let mut typed = Vec::with_capacity(placed.len());
        let mut graph = recursion::Graph::new(&self.nodes, self.groups.len(), self.functions.len());
        let mut varying = Vec::new();
        for one in placed {
            let module = &modules[one.module];
            let at = &one.rule.location;
            let imports = &imports[one.module];
            let mut resolver = Resolver::new(&module.package, &self.symbols, imports, &mut places);
            let rule = resolver.rule(one.rule, one.prefix)?;
            let names = resolver.vars;
            let count = names.len();
            let mut lower = Lower::new(&self.nodes, &self.arities, names, at.clone(), &mut tries);
            let lowered = lower.rule(&rule)?;
            let (from, node) = match one.place {
                Place::Group(id) => (id, self.groups[id].node),
                Place::Function(id) => (self.groups.len() + id, self.functions[id].node),
            };
            graph.add(&self.nodes, from, &lower.reads, &lower.calls, at)?;
            if lower.varies {
                varying.push(from);
            }
            let names = lower.names(count);
            typed.push(types::One::new(
                &meter,
                &self.nodes,
                &self.arities,
                (from, node),
                rule,
                names,
            ));
            if let Place::Group(id) = one.place {
                graph.holds(id, self.groups[id].node);
            }
            let group = match one.place {
                Place::Group(id) => &mut self.groups[id],
                Place::Function(id) => &mut self.functions[id],
            };
            if one.rule.default {
                group.default = Some(lowered);
            } else {
                group.rules.push(lowered);
            }
        }
        self.places = places;
        graph.check(|id| match id.checked_sub(self.groups.len()) {
            Some(function) => &self.functions[function].name,
            None => &self.groups[id].name,
        })?;
        for at in graph.leading_to(varying) {
            match at.checked_sub(self.groups.len()) {
                Some(function) => self.functions[function].varies = true,
                None => self.groups[at].varies = true,
            }
        }
        typed.sort_by(|a, b| {
            let place = |one: &types::One| (one.at().row, one.at().col);
            (a.at().file.cmp(&b.at().file)).then(place(a).cmp(&place(b)))
        });
        self.read_by = graph.read_by(&self.nodes);
        self.types = self.policy(&meter).check(&typed)?;
        Ok(())
    }

    /// Returns whether two calls with the same arguments can return different values.
    pub fn varies(&self, callee: Callee) -> bool {
        match callee {
            Callee::Func(id) => self.functions[id].varies,
            other => other.varies(),
        }
    }

    fn policy<'a>(&'a self, meter: &'a types::Meter) -> types::Policy<'a> {
        let (groups, functions) = (&self.groups, &self.functions);
        types::Policy::new(
            meter,
            &self.nodes,
            groups,
            functions,
            &self.read_by,
            &self.added,
            &self.arities,
        )
    }

    /// Prepares a query, which is a body such as `data.example.allow = x`. If `stop` ended the
    /// preparation, this returns the error for that, whatever the result was.
    pub fn query(&self, text: &str, stop: &Stop) -> Result<Query> {
        let made = self.prepared(text, stop);
        Watch::new(stop).check_now()?;
        made
    }

    fn prepared(&self, text: &str, stop: &Stop) -> Result<Query> {
        crate::builtins::ready()?;
        if text.len() > MAX_SOURCE {
            return refuse(
                LoadCode::TooLarge,
                &Location::default(),
                "the query is too large",
            );
        }
        let stmts = parser::query(text, stop)?;
        let imports = Imports::none();
        let mut places = self.places.after();
        let mut resolver = Resolver::new(&[], &self.symbols, &imports, &mut places);
        resolver.watch = Watch::new(stop);
        let (stmts, names) = resolver.query(&stmts)?;
        let mut tries = most_tries(text.len());
        let at = Location::default();
        let count = resolver.vars.len();
        let mut lower = Lower::new(&self.nodes, &self.arities, resolver.vars, at, &mut tries);
        lower.watch = Watch::new(stop);
        let steps = lower.query(&stmts, &names)?;
        let slots = lower.slots();
        let meter = types::Meter::watching(text.len(), stop);
        let policy = self.policy(&meter);
        policy.query(&self.types, stmts, &lower.names(count))?;
        Ok(Query {
            program: self.id,
            steps,
            slots,
            names,
            places,
        })
    }
}

/// Refuses a default rule whose value contains a variable, reference, or call outside of a
/// comprehension, or whose arguments aren't distinct variables or `_`.
fn check_default(rule: &ast::Rule) -> Result<()> {
    use ast::{TemplatePart, TermKind};
    fn reads(term: &ast::Term) -> bool {
        match &term.kind {
            TermKind::Ref(..) | TermKind::Var(_) | TermKind::Wildcard | TermKind::Call(..) => true,
            TermKind::Array(items) | TermKind::Set(items) => items.iter().any(reads),
            TermKind::Object(entries) => entries.iter().any(|(k, v)| reads(k) || reads(v)),
            TermKind::Template(parts) => parts.iter().any(|part| match part {
                TemplatePart::Text(_) => false,
                TemplatePart::Term(term, with) => !with.is_empty() || reads(term),
            }),
            TermKind::Const(_)
            | TermKind::ArrayCompr(..)
            | TermKind::SetCompr(..)
            | TermKind::ObjectCompr(..) => false,
        }
    }
    let why = if rule.value.as_ref().is_some_and(reads) {
        "value cannot contain a variable, reference or call"
    } else {
        let mut names = HashSet::new();
        let fits = |arg: &ast::Term| match &arg.kind {
            TermKind::Var(name) => names.insert(name.clone()),
            kind => matches!(kind, TermKind::Wildcard),
        };
        if rule.args.iter().flatten().all(fits) {
            return Ok(());
        }
        "arguments must be variables, each another"
    };
    let message = format!("illegal default rule ({why})");
    refuse(LoadCode::Parse, &rule.location, message)
}

/// Returns the constant value of a group if every rule and every `else` has the same one. The
/// default rule doesn't count. Returns `None` for a partial group and for a group below
/// another rule.
///
/// The evaluation of such a group stops at the first rule that holds, like OPA's early exit
/// (`agreeOnValue` in `v1/ast/index.go`). Later rules have no effect then, not even an error
/// in strict mode. As in OPA, there is no early exit for `p.a` if there is also a rule
/// `p[x]`, because both define the same object.
fn same(group: &Group, nodes: &[Node]) -> Option<Value> {
    let mut above = 0;
    let mut part = group.partial;
    for key in &nodes[group.node].path {
        part |= nodes[above].rules.is_some();
        above = *nodes[above].children.get(key)?;
    }
    if part {
        return None;
    }
    let mut values = group.rules.iter().flat_map(|rule| &rule.branches);
    let Expr::Const(first) = &values.next()?.value else {
        return None;
    };
    let same = |branch: &Branch| matches!(&branch.value, Expr::Const(value) if value == first);
    values.all(same).then(|| first.clone())
}
