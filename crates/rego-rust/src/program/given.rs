//! Rules where the data given has a value too. OPA refuses such a policy when
//! it is loaded with the data, or such data when the policy is there
//! (`CheckPathConflicts` in `v1/ast/conflicts.go`, `NonEmpty` in
//! `v1/storage/storage.go`). Here data comes with each evaluation, which ends.
//! Were it not to, a rule that denies could give way to data that allows.

use super::Program;
use crate::plan::{Node, NodeId};
use crate::stack::with_room;
use crate::value::{Repr, Value};

/// Notes in each node which of its children lead to a rule or function. A node
/// is made before its children.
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

/// Whether data that is JSON can have the key. OPA asks of no other: `p[1]`
/// and data at `p` go together.
fn is_name(key: &Value) -> bool {
    matches!(key, Value(Repr::String(..) | Repr::Bytes(_)))
}

impl Node {
    fn is_rule(&self) -> bool {
        self.rules.is_some() || self.function
    }
}

impl Program {
    /// A rule or function that has a value in the data at its own place, or
    /// above it one that is no object. Any value counts, `null` and `{}` too,
    /// and the rule needs none itself.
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

    /// The same where the data has this value at the node's place.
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

    /// The error's text, which is OPA's.
    #[cold]
    pub fn in_data_text(&self, node: NodeId) -> String {
        let keys = self.nodes[node].path.iter();
        let keys = keys.map(|key| key.as_str().map_or_else(|| key.to_term(), str::to_string));
        let path = keys.collect::<Vec<_>>().join("/");
        format!("conflicting rule for data path {path} found")
    }
}
