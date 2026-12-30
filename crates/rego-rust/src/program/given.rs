//! Finds conflicts between rules and the data given to an evaluation.
//!
//! OPA refuses to load a policy if the data has a value at the path of a rule, and refuses
//! such data if the policy is already loaded (`CheckPathConflicts` in
//! `v1/ast/conflicts.go`, `NonEmpty` in `v1/storage/storage.go`). In this engine, data comes
//! with each evaluation, so the evaluation ends with an error. Otherwise, data that allows a
//! request could override a rule that denies it.

use super::Program;
use crate::plan::{Node, NodeId};
use crate::stack::with_room;
use crate::value::{Repr, Value};

/// Sets `leading` and `named` in each node. Goes through the nodes in reverse, because a node
/// comes before its children in the list.
pub fn prepare(nodes: &mut [Node]) {
    for at in (0..nodes.len()).rev() {
        let children = nodes[at].children.iter();
        let leading: Vec<(Value, NodeId)> = children
            .filter(|(_, child)| nodes[**child].is_rule() || !nodes[**child].leading.is_empty())
            .map(|(key, child)| (key.clone(), *child))
            .collect();
        let named = |(key, child): &(Value, NodeId)| is_name(key) && nodes[*child].named;
        nodes[at].named = nodes[at].is_rule() || leading.iter().any(named);
        nodes[at].leading = leading;
    }
}

/// Returns whether an object in JSON data can have this key. OPA checks only such keys, so a
/// rule `p[1]` doesn't conflict with data at `p`.
fn is_name(key: &Value) -> bool {
    matches!(key, Value(Repr::String(..) | Repr::Bytes(_)))
}

impl Node {
    fn is_rule(&self) -> bool {
        self.rules.is_some() || self.function
    }
}

impl Program {
    /// Returns the node of a rule or function that conflicts with the data, if any. Any value
    /// at its path counts, including `null` and `{}`. A non-object above that path conflicts
    /// only if all remaining keys are strings. The rule itself can be undefined.
    #[inline]
    pub fn in_data(&self, data: &Value) -> Option<NodeId> {
        self.in_data_below(0, data)
    }

    fn in_data_below(&self, node: NodeId, data: &Value) -> Option<NodeId> {
        let (rules, entries) = (&self.nodes[node].leading, data.pairs()?);
        if rules.len() <= entries.len() {
            let mut rules = rules.iter();
            return rules.find_map(|(key, child)| self.at(*child, data.get(key)?));
        }
        entries.iter().find_map(|(key, value)| {
            let at = rules.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
            self.at(rules[at].1, value)
        })
    }

    /// Returns a rule or function at or below `node` that conflicts with the data, where
    /// `value` is the data's value at the path of `node`.
    fn at(&self, node: NodeId, value: &Value) -> Option<NodeId> {
        let here = &self.nodes[node];
        if here.is_rule() {
            return Some(node);
        }
        if value.pairs().is_some() {
            return with_room(|| self.in_data_below(node, value));
        }
        let mut node = here.named.then_some(node)?;
        while !self.nodes[node].is_rule() {
            let mut leading = self.nodes[node].leading.iter();
            node = leading
                .find(|(key, child)| is_name(key) && self.nodes[*child].named)?
                .1;
        }
        Some(node)
    }

    /// Returns the error message for a conflict, which is the same as in OPA.
    #[cold]
    pub fn in_data_text(&self, node: NodeId) -> String {
        let keys = self.nodes[node].path.iter();
        let keys = keys.map(|key| key.as_str().map_or_else(|| key.to_term(), str::to_string));
        let path = keys.collect::<Vec<_>>().join("/");
        format!("conflicting rule for data path {path} found")
    }
}
