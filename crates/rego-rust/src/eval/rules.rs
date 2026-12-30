//! The values of rules and functions, and the documents that rules form
//! together.

use super::env::{Known, Torn, over};
use super::{Machine, Res, node};
use crate::builtins::Context;
use crate::error::{At, EvalCode, Fault, NOWHERE};
use crate::index::{Noise, Tried};
use crate::plan::{Expr, Group, NodeId, Rule};
use crate::value::Value;
use std::collections::BTreeMap;
use std::rc::Rc;

/// A document to which rules still add values.
enum Build {
    Object(BTreeMap<Value, Build>),
    Set(Vec<Value>),
    /// A finished value from a rule or the data. Rules can't add members to it.
    Value(Value),
    /// Reading this path returns a conflict error. The position identifies a rule
    /// that caused the conflict. If `merge` found the conflict, `NOWHERE` tells
    /// `torn` to look up the rule along this path.
    Torn(At),
}

impl Build {
    /// Marks a conflict here, and keeps the position of the first one.
    fn tear(&mut self, rule: At) {
        if !matches!(self, Build::Torn(_)) {
            *self = Build::Torn(rule);
        }
    }

    /// Returns whether no rule has added anything. `{}` as a rule's own value
    /// doesn't count as empty.
    fn is_empty(&self) -> bool {
        match self {
            Build::Object(entries) => entries.is_empty(),
            Build::Set(items) => items.is_empty(),
            Build::Value(_) | Build::Torn(_) => false,
        }
    }
}

/// Counts the memory for one more entry of an object. If keys are added in
/// order, nodes are about half full.
fn grow(context: &mut Context, entries: &BTreeMap<Value, Build>) -> Res<()> {
    context.grow(match entries.is_empty() {
        true => node::<Value, Build>(),
        false => 2 * size_of::<(Value, Build)>() as u64,
    })
}

fn conflict(message: String) -> Fault {
    Fault::new(EvalCode::Conflict, message)
}

pub(super) fn not_unique() -> Fault {
    conflict("object keys must be unique".into())
}

impl<'p> Machine<'p> {
    /// Returns the document at a node of the tree: the value of a rule, or an
    /// object with everything below the node, merged with the original data
    /// there.
    pub fn node(&mut self, node: NodeId) -> Res<Option<Value>> {
        match self.env.known.get(&node) {
            Some(Known::Value(value)) => return Ok(value.clone()),
            Some(Known::Torn(torn)) => return Err(self.torn(node, &torn.places)),
            Some(Known::Open) => {
                let name = crate::program::path_text(&self.program.nodes[node].path);
                return Err(Self::recursion(&name));
            }
            None => {}
        }
        let here = &self.program.nodes[node];
        if self.env.is_replaced(&here.path) {
            return Ok(self.data(&here.path)?.map(|(value, _)| value));
        }
        // A key that is known only during the evaluation can name a function,
        // which isn't a document.
        if here.function {
            return Ok(None);
        }
        self.env.known.insert(node, Known::Open);
        let value = match here.rules {
            Some(id) if !self.program.groups[id].partial => {
                self.complete(&self.program.groups[id], true)?
            }
            _ => {
                let mut places = Vec::new();
                let value = match self.build(node, false, true)? {
                    Some(build) => self.built(build, &mut Vec::new(), &mut places)?,
                    None => None,
                };
                if let (Some(value), false) = (&value, places.is_empty()) {
                    let value = value.clone();
                    let error = self.torn(node, &places);
                    let torn = Known::Torn(Rc::new(Torn { value, places }));
                    self.env.known.insert(node, torn);
                    return Err(error);
                }
                value
            }
        };
        self.env.known.insert(node, Known::Value(value.clone()));
        Ok(value)
    }

    /// Like `node`, for a reader that then follows these keys, as far as they
    /// are known. Conflicts at other paths don't matter to this reader.
    pub fn node_for(
        &mut self,
        node: NodeId,
        keys: impl Iterator<Item = &'p Expr>,
    ) -> Res<Option<Value>> {
        let error = match self.node(node) {
            Err(error) if error.code == EvalCode::Conflict => error,
            result => return result,
        };
        let Some(Known::Torn(torn)) = self.env.known.get(&node) else {
            return Err(error);
        };
        let torn = torn.clone();
        let mut path = Vec::new();
        for key in keys {
            match self.expr(key)? {
                Some(key) => path.push(key),
                None => return Ok(None),
            }
        }
        for (place, at) in &torn.places {
            let steps = place.iter().zip(&path).map(|(a, b)| a.equating(b));
            self.context.tick(1 + steps.sum::<u64>())?;
            if place.iter().zip(&path).all(|(a, b)| a == b) {
                return Err(self.torn(node, &[(place.clone(), *at)]));
            }
        }
        Ok(Some(torn.value.clone()))
    }

    /// Returns the error for a document with conflicts at these paths. OPA evaluates the
    /// rules of a name before the rules of the names below it, and stops at the first
    /// rule that gives a second value.
    #[cold]
    fn torn(&self, node: NodeId, places: &[(Vec<Value>, At)]) -> Fault {
        let first = places.iter().map(|(_, at)| *at).min().unwrap_or(NOWHERE);
        let below = || {
            places
                .iter()
                .map(|(path, _)| self.rule_at(node, path))
                .min()
        };
        not_unique().at(match first {
            NOWHERE => below().unwrap_or(NOWHERE),
            at => at,
        })
    }

    /// Returns the position of the first rule with the longest name along a
    /// path.
    fn rule_at(&self, node: NodeId, path: &[Value]) -> At {
        let (mut node, mut at) = (&self.program.nodes[node], NOWHERE);
        let mut path = path.iter();
        loop {
            let group = node.rules.map(|id| &self.program.groups[id]);
            let rule = group.and_then(|group| group.rules.first().or(group.default.as_ref()));
            at = rule.map_or(at, |rule| rule.branches[0].at);
            match path.next().and_then(|key| node.children.get(key)) {
                Some(child) => node = &self.program.nodes[*child],
                None => return at,
            }
        }
    }

    /// Returns the finished document, omitting conflicting paths and recording
    /// them in `torn`. A conflict at the root returns an error immediately.
    fn built(
        &mut self,
        build: Build,
        at: &mut Vec<Value>,
        torn: &mut Vec<(Vec<Value>, At)>,
    ) -> Res<Option<Value>> {
        let value = match build {
            Build::Value(value) => return Ok(Some(value)),
            Build::Set(items) => return self.set_of(items).map(Some),
            Build::Torn(rule) if at.is_empty() => return Err(not_unique().at(rule)),
            Build::Torn(rule) => {
                torn.push((at.clone(), rule));
                return Ok(None);
            }
            Build::Object(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (key, build) in entries {
                    at.push(key);
                    let value = self.built(build, at, torn)?;
                    let key = at.pop();
                    out.extend(key.zip(value));
                }
                Value::object(out)
            }
        };
        self.made(value).map(Some)
    }

    /// Returns the whole document of a node, or an error if it has any
    /// conflict.
    fn whole(&mut self, node: NodeId, build: Build) -> Res<Value> {
        let mut torn = Vec::new();
        match self.built(build, &mut Vec::new(), &mut torn)? {
            Some(value) if torn.is_empty() => Ok(value),
            _ => Err(self.torn(node, &torn)),
        }
    }

    /// Returns the objects that lead to the rules below a node, without the values of the
    /// rules. If a document is read as a whole, OPA adds these objects to a value that a
    /// `with` put at the node (`evalTree.leaves` in `v1/topdown/eval.go`).
    fn packages(&mut self, node: NodeId) -> Res<Value> {
        let mut entries = Vec::new();
        for (key, child) in &self.program.nodes[node].children {
            let below = &self.program.nodes[*child];
            if below.rules.is_none() && !below.function {
                entries.push((key.clone(), self.packages(*child)?));
            }
        }
        self.context.tick(1 + entries.len() as u64)?;
        self.made(Value::object(entries))
    }

    /// Returns the document at a node in a form to which other rules can add values.
    ///
    /// `under` is true below a rule with a variable in its head. In OPA, `p.a` is then
    /// one more rule of `p` (`buildRuleIndices` in `v1/ast/compile.go`). It only adds
    /// the values that it gives: no default, and no empty set if no rule holds.
    ///
    /// `given` allows a lookup in the data. A direct lookup of `a[1]` can find
    /// the string key `"1"` in the original data. When building all of `a`, the
    /// parent checks for an exact key match so that `1` and `"1"` stay separate.
    fn build(&mut self, node: NodeId, under: bool, given: bool) -> Res<Option<Build>> {
        let here = &self.program.nodes[node];
        if self.env.is_replaced(&here.path) {
            let value = self.data(&here.path)?;
            return Ok(value.map(|(value, _)| Build::Value(value)));
        }
        let mut base = None;
        let mut out = match here.rules {
            Some(id) => {
                let group = &self.program.groups[id];
                if !group.partial && under {
                    return Ok(self.complete(group, false)?.map(Build::Value));
                }
                if !group.partial {
                    return Ok(self.node(node)?.map(Build::Value));
                }
                self.partial(group)?
            }
            None if under => Build::Object(BTreeMap::new()),
            None => {
                if given {
                    base = self.data(&here.path)?;
                }
                // As in OPA, data that isn't an object stays unchanged. Rules
                // can only be here if their key isn't a string: see `in_data`.
                if let Some((value, _)) = &base
                    && value.pairs().is_none()
                {
                    return Ok(base.map(|(value, _)| Build::Value(value)));
                }
                let entries = base.as_ref().and_then(|(value, _)| value.pairs());
                let own = entries.unwrap_or_default().iter().filter(|(key, _)| {
                    let child = here.children.get(key);
                    child.is_none_or(|child| self.replaced(*child))
                });
                Build::Object(
                    own.map(|(k, v)| (k.clone(), Build::Value(v.clone())))
                        .collect(),
                )
            }
        };
        let under = under || here.rules.is_some();
        for (key, child) in &here.children {
            let below = &self.program.nodes[*child];
            if below.function {
                continue;
            }
            // The data already contains the value that a `with` put there.
            if here.rules.is_none() && self.replaced(*child) {
                if let Build::Object(entries) = &mut out
                    && let Some(Build::Value(value)) = entries.get_mut(key)
                    && below.rules.is_none()
                    && value.pairs().is_some()
                {
                    let packages = self.packages(*child)?;
                    *value = over(&mut self.context, value, &packages)?;
                }
                continue;
            }
            let there = base.as_ref().and_then(|(value, _)| value.get(key));
            let there = there.is_some();
            // Outside of a partial rule, a rule whose value can vary is evaluated only
            // once, whether it is read by itself or as a part of this document.
            let once = !under
                && below
                    .rules
                    .is_some_and(|id| self.varies(&self.program.groups[id]));
            let built = match once {
                true => self.node(*child)?.map(Build::Value),
                false => self.build(*child, under, there)?,
            };
            if let Some(mut build) = built {
                if under && build.is_empty() {
                    continue;
                }
                // A rule and data can only be at the same path if a `with`
                // replaced something below it. The data then takes precedence.
                if below.rules.is_some()
                    && there
                    && let Some((data, _)) = self.data(&below.path)?
                {
                    let value = self.whole(*child, build)?;
                    build = Build::Value(over(&mut self.context, &data, &value)?);
                }
                let Build::Object(entries) = &mut out else {
                    return Err(not_unique().at(self.rule_at(*child, &[])));
                };
                match entries.remove(key) {
                    Some(there) => {
                        let both = merge(&mut self.context, there, build)?;
                        entries.insert(key.clone(), both);
                    }
                    None => {
                        entries.insert(key.clone(), build);
                    }
                }
            }
        }
        Ok(Some(out))
    }

    fn replaced(&self, node: NodeId) -> bool {
        self.env.is_replaced(&self.program.nodes[node].path)
    }

    /// Returns the indices of the rules to try, in rule order.
    fn tried(&mut self, group: &'p Group, args: &[Value]) -> Res<Tried<'p>> {
        match &group.index {
            // The rules may compare with the result of a function that was
            // replaced.
            Some(index) if self.env.mocks.is_empty() => {
                let input = self.env.input.as_ref();
                index.tried(input, args, self.strict, &mut self.context)
            }
            _ => Ok(Tried::all(group.rules.len())),
        }
    }

    /// Returns whether a body with a constant value can stop at its first
    /// solution. It can if OPA does too, or if no other solution could end in
    /// an error.
    fn once(&self, group: &Group) -> bool {
        let heard = if self.strict {
            Noise::None
        } else {
            Noise::Strict
        };
        group.same.is_some() || (group.noise <= heard && self.env.mocks.is_empty())
    }

    /// Returns the value of a complete rule. If no rule holds and `default`
    /// is true, tries the default rule if present. Returns `None` if no rule
    /// produces a value.
    fn complete(&mut self, group: &'p Group, default: bool) -> Res<Option<Value>> {
        let mut found: Option<Value> = None;
        for at in self.tried(group, &[])? {
            self.context.tick(1)?;
            self.rule(&group.rules[at], &[], group, &mut found)?;
            if found.is_some() && group.same.is_some() {
                break;
            }
        }
        if default && let (None, Some(default)) = (&found, &group.default) {
            self.rule(default, &[], group, &mut found)?;
        }
        Ok(found)
    }

    pub fn function(&mut self, id: usize, args: &[Value]) -> Res<Option<Value>> {
        let group = &self.program.functions[id];
        if self.varies(group) {
            return self.applied_once(id, args);
        }
        self.applied(group, args)
    }

    /// Evaluates the rules of a function for these arguments.
    pub(super) fn applied(&mut self, group: &'p Group, args: &[Value]) -> Res<Option<Value>> {
        let mut found: Option<Value> = None;
        for at in self.tried(group, args)? {
            self.context.tick(1)?;
            self.rule(&group.rules[at], args, group, &mut found)?;
            if found.is_some() && group.same.is_some() {
                break;
            }
        }
        if let (None, Some(default)) = (&found, &group.default) {
            self.rule(default, args, group, &mut found)?;
        }
        Ok(found)
    }

    /// Evaluates one rule, or its first `else` that holds, into `found`. All
    /// solutions of the body must give the same value.
    fn rule(
        &mut self,
        rule: &'p Rule,
        args: &[Value],
        group: &'p Group,
        found: &mut Option<Value>,
    ) -> Res<()> {
        self.frame(rule.slots, |m| {
            for (pattern, arg) in rule.args.iter().zip(args) {
                let matches = m.matches(pattern, arg);
                if !matches.map_err(|fault| fault.at(rule.branches[0].at))? {
                    return Ok(());
                }
            }
            let once = m.once(group);
            for branch in &rule.branches {
                let constant = once && matches!(branch.value, Expr::Const(_));
                let mut held = false;
                m.run(&branch.steps, &mut |m| {
                    let Some(value) = m.expr(&branch.value)? else {
                        return Ok(false);
                    };
                    held = true;
                    let mut is_same = true;
                    if let Some(before) = found {
                        m.context.tick(before.equating(&value))?;
                        is_same = m.context.same(before, &value)?;
                    }
                    match found {
                        Some(_) if !is_same => {
                            let message = if group.arity > 0 || !args.is_empty() {
                                format!(
                                    "function {} produced conflicting values for the same inputs",
                                    group.name
                                )
                            } else {
                                format!("rule {} produced conflicting values", group.name)
                            };
                            return Err(conflict(message).at(branch.at));
                        }
                        Some(_) => {}
                        None => *found = Some(value),
                    }
                    // If the value is constant, any other solution would give the
                    // same value.
                    Ok(constant)
                })
                // Sets the position of an error from a statement without a call, such as
                // a duplicate key.
                .map_err(|fault| fault.at(branch.at))?;
                if held {
                    break;
                }
            }
            Ok(())
        })
    }

    /// Evaluates a partial set or object, to which each rule adds members.
    fn partial(&mut self, group: &'p Group) -> Res<Build> {
        let mut out = if group.set {
            Build::Set(Vec::new())
        } else {
            Build::Object(BTreeMap::new())
        };
        let once = self.once(group);
        for at in self.tried(group, &[])? {
            self.context.tick(1)?;
            let rule = &group.rules[at];
            self.frame(rule.slots, |m| {
                for branch in &rule.branches {
                    let mut held = false;
                    m.run(&branch.steps, &mut |m| {
                        // An `else` has the keys from the head of the rule
                        // itself.
                        let tail = &rule.branches[0].tail;
                        let mut keys = Vec::with_capacity(tail.len());
                        for key in tail {
                            match m.expr(key)? {
                                Some(key) => keys.push(key),
                                None => return Ok(false),
                            }
                        }
                        let Some(value) = m.expr(&branch.value)? else {
                            return Ok(false);
                        };
                        held = true;
                        let value = (value, branch.at);
                        add(&mut m.context, &mut out, &keys, value, branch.member)?;
                        // With constant keys and a constant value, any other
                        // solution would give the same result.
                        let constant = matches!(branch.value, Expr::Const(_));
                        Ok(once && tail.is_empty() && constant)
                    })
                    .map_err(|fault| fault.at(branch.at))?;
                    if held {
                        break;
                    }
                }
                Ok(())
            })?;
        }
        Ok(out)
    }
}

/// Adds the value of a rule at its keys.
fn add(
    context: &mut Context,
    out: &mut Build,
    keys: &[Value],
    (value, rule): (Value, At),
    member: bool,
) -> Res<()> {
    let mut at = out;
    for (i, key) in keys.iter().enumerate() {
        let Build::Object(entries) = at else {
            at.tear(rule);
            return Ok(());
        };
        context.tick(key.finding(entries.len()))?;
        let last = i + 1 == keys.len();
        if last && !member {
            let mut is_same = false;
            if let Some(Build::Value(before)) = entries.get(key) {
                context.tick(before.equating(&value))?;
                is_same = context.same(before, &value)?;
            }
            match entries.get(key) {
                None => {
                    grow(context, entries)?;
                    entries.insert(key.clone(), Build::Value(value));
                    return Ok(());
                }
                Some(_) if is_same => return Ok(()),
                Some(_) => {
                    entries.insert(key.clone(), Build::Torn(rule));
                    return Ok(());
                }
            }
        }
        if !entries.contains_key(key) {
            grow(context, entries)?;
        }
        at = entries.entry(key.clone()).or_insert_with(|| {
            if last {
                Build::Set(Vec::new())
            } else {
                Build::Object(BTreeMap::new())
            }
        });
    }
    match at {
        Build::Set(items) => {
            // A list starts with room for four items.
            let room = if items.is_empty() { 4 } else { 1 };
            context.grow(room * size_of::<Value>() as u64)?;
            items.push(value);
        }
        other => other.tear(rule),
    }
    Ok(())
}

/// Merges two parts of a document.
fn merge(context: &mut Context, a: Build, b: Build) -> Res<Build> {
    Ok(match (a, b) {
        (Build::Object(mut a), Build::Object(b)) => {
            for (key, value) in b {
                context.tick(key.finding(a.len()))?;
                let value = match a.remove(&key) {
                    Some(there) => merge(context, there, value)?,
                    None => value,
                };
                a.insert(key, value);
            }
            Build::Object(a)
        }
        (Build::Set(mut a), Build::Set(b)) => {
            a.extend(b);
            Build::Set(a)
        }
        (Build::Value(a), Build::Value(b)) => {
            context.tick(a.equating(&b))?;
            match context.same(&a, &b)? {
                true => Build::Value(a),
                false => Build::Torn(NOWHERE),
            }
        }
        (Build::Torn(at), _) | (_, Build::Torn(at)) => Build::Torn(at),
        _ => Build::Torn(NOWHERE),
    })
}
