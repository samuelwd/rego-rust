//! Refuses rules that depend on themselves, as OPA does: evaluation then
//! always ends.
//! <https://www.openpolicyagent.org/docs/faq#recursion>

use crate::error::{LoadCode, LoadError, Location};
use crate::plan::{Node, NodeId};
use crate::value::Value;
use std::collections::HashMap;

/// How many documents may be looked at for paths with unknown keys.
const MAX_LOOKS: usize = 10_000_000;

/// Which groups of rules and functions read which.
///
/// The groups come first in `edges`, and then the functions. The rest are no
/// rules, but parts of the document that many rules may read, so that `n`
/// rules that read `n` others make `2n` edges: for each node, all there is at
/// it and all there is below it, and after those what paths with unknown keys
/// may lead to.
pub struct Graph {
    edges: Vec<Vec<usize>>,
    at: Vec<Location>,
    groups: usize,
    /// The paths that were read, each a step further than another.
    paths: Vec<Reached>,
    looks: usize,
}

/// What a path leads to.
struct Reached {
    /// The nodes it ends at that are no rule's, and may be gone on from.
    nodes: Vec<NodeId>,
    /// The place in `edges` of the rules met on the way or at the end.
    rules: Option<usize>,
    /// The place of all there is at the path, once that was asked.
    all: Option<usize>,
    /// The paths one key longer; `None` stands for any key.
    longer: HashMap<Option<Value>, usize>,
    /// The nodes' children by their key, once that was asked.
    by_key: Option<HashMap<Value, Vec<NodeId>>>,
}

impl Graph {
    pub fn new(nodes: &[Node], groups: usize, functions: usize) -> Graph {
        let rules = groups + functions;
        let mut edges = vec![Vec::new(); rules];
        for node in nodes {
            let below = edges.len() + 1;
            edges.push(node.rules.into_iter().chain([below]).collect());
            let children = node.children.values();
            edges.push(children.map(|child| rules + 2 * child).collect());
        }
        let mut graph = Graph {
            edges,
            at: vec![Location::default(); rules],
            groups,
            paths: Vec::new(),
            looks: 0,
        };
        graph.reached(nodes, None, vec![0]);
        graph
    }

    /// The place of all there is at a node.
    fn all(&self, node: NodeId) -> usize {
        self.at.len() + 2 * node
    }

    pub fn add(
        &mut self,
        nodes: &[Node],
        from: usize,
        reads: &[Vec<Option<Value>>],
        calls: &[usize],
        at: &Location,
    ) -> Result<(), LoadError> {
        self.at[from] = at.clone();
        for path in reads {
            // To read any member of a document is to read all of it.
            let known = path.iter().rposition(Option::is_some);
            let to = self.reach(nodes, &path[..known.map_or(0, |last| last + 1)]);
            self.edges[from].extend(to);
        }
        let groups = self.groups;
        self.edges[from].extend(calls.iter().map(|id| groups + id));
        if self.looks > MAX_LOOKS {
            let message = "the rules read too much by keys that are not known";
            return Err(LoadError::new(LoadCode::TooLarge, at, message));
        }
        Ok(())
    }

    /// A group's value holds the values of the rules below it.
    pub fn holds(&mut self, group: usize, node: NodeId) {
        let below = self.all(node) + 1;
        if self.edges[group].first() != Some(&below) {
            self.edges[group].insert(0, below);
        }
    }

    /// The place that leads to all the groups a path may read.
    fn reach(&mut self, nodes: &[Node], path: &[Option<Value>]) -> Option<usize> {
        let mut at = 0;
        for key in path {
            if self.paths[at].nodes.is_empty() || self.looks > MAX_LOOKS {
                break;
            }
            at = match self.paths[at].longer.get(key) {
                Some(known) => *known,
                None => {
                    let found = self.children(nodes, at, key.as_ref());
                    let next = self.reached(nodes, self.paths[at].rules, found);
                    self.paths[at].longer.insert(key.clone(), next);
                    next
                }
            };
        }
        if self.paths[at].all.is_none() {
            let ends = self.paths[at].nodes.iter().map(|node| self.all(*node));
            let ends = self.paths[at].rules.into_iter().chain(ends).collect();
            self.paths[at].all = self.place(ends);
        }
        self.paths[at].all
    }

    /// A place that leads to these.
    fn place(&mut self, to: Vec<usize>) -> Option<usize> {
        if to.len() > 1 {
            self.edges.push(to);
            return Some(self.edges.len() - 1);
        }
        to.first().copied()
    }

    /// Keeps what a path leads to, and gives its number.
    fn reached(&mut self, nodes: &[Node], rules: Option<usize>, ends: Vec<NodeId>) -> usize {
        self.looks += ends.len();
        let (ruled, ends): (Vec<NodeId>, _) = ends
            .into_iter()
            .partition(|end| nodes[*end].rules.is_some());
        let ruled = ruled.into_iter().map(|node| self.all(node));
        let ruled = rules.into_iter().chain(ruled).collect();
        let rules = self.place(ruled);
        self.paths.push(Reached {
            nodes: ends,
            rules,
            all: None,
            longer: HashMap::new(),
            by_key: None,
        });
        self.paths.len() - 1
    }

    /// The children of a path's nodes, or those with one key.
    fn children(&mut self, nodes: &[Node], at: usize, key: Option<&Value>) -> Vec<NodeId> {
        let here = &mut self.paths[at];
        let Some(key) = key else {
            let below = here.nodes.iter().flat_map(|n| nodes[*n].children.values());
            return below.copied().collect();
        };
        if let [node] = here.nodes[..] {
            return nodes[node].children.get(key).copied().into_iter().collect();
        }
        let looks = &mut self.looks;
        let by_key = here.by_key.get_or_insert_with(|| {
            let mut found: HashMap<Value, Vec<NodeId>> = HashMap::new();
            for (key, child) in here.nodes.iter().flat_map(|n| &nodes[*n].children) {
                *looks += 1;
                found.entry(key.clone()).or_default().push(*child);
            }
            found
        });
        by_key.get(key).cloned().unwrap_or_default()
    }

    /// For each place, those that read it.
    pub fn read_by(self, nodes: &[Node]) -> Vec<Vec<usize>> {
        let mut read_by = vec![Vec::new(); self.edges.len()];
        // That a group's value holds what is below it makes none of it read.
        let mut held = vec![usize::MAX; self.edges.len()];
        for (at, node) in nodes.iter().enumerate() {
            if let Some(group) = node.rules {
                held[group] = self.all(at) + 1;
            }
        }
        for (from, edges) in self.edges.iter().enumerate() {
            for to in edges.iter().filter(|to| **to != held[from]) {
                read_by[*to].push(from);
            }
        }
        read_by
    }

    /// These groups and functions, and all whose value rests on one of them.
    pub fn leading_to(&self, these: Vec<usize>) -> Vec<usize> {
        if these.is_empty() {
            return these;
        }
        let mut from = vec![Vec::new(); self.edges.len()];
        for (at, edges) in self.edges.iter().enumerate() {
            edges.iter().for_each(|to| from[*to].push(at));
        }
        let mut seen = vec![false; self.edges.len()];
        let mut left = these;
        let mut found = Vec::new();
        while let Some(at) = left.pop() {
            if std::mem::replace(&mut seen[at], true) {
                continue;
            }
            if at < self.at.len() {
                found.push(at);
            }
            left.extend(&from[at]);
        }
        found
    }

    /// Refuses a group that depends on itself.
    pub fn check<'n>(&self, name: impl Fn(usize) -> &'n String) -> Result<(), LoadError> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            New,
            Open,
            Done,
        }
        let mut marks = vec![Mark::New; self.edges.len()];

        for start in 0..self.edges.len() {
            if marks[start] != Mark::New {
                continue;
            }
            // Depth first, with the way here kept beside each open group.
            let mut way = vec![(start, self.edges[start].iter())];
            marks[start] = Mark::Open;
            while let Some((id, next)) = way.last_mut() {
                let id = *id;
                match next.next() {
                    None => {
                        marks[id] = Mark::Done;
                        way.pop();
                    }
                    Some(to) if marks[*to] == Mark::Open => {
                        // Some of these are no rules, but never all.
                        let ring = way.iter().skip_while(|(id, _)| id != to);
                        let rules = ring.map(|(id, _)| *id).filter(|id| *id < self.at.len());
                        let rules: Vec<usize> = rules.collect();
                        let first = rules.first().copied().unwrap_or_default();
                        let names = rules.iter().chain([&first]);
                        let names: Vec<&str> = names.map(|id| name(*id).as_str()).collect();
                        let message =
                            format!("rule {} is recursive: {}", name(first), names.join(" -> "));
                        return Err(LoadError::new(
                            LoadCode::Recursion,
                            &self.at[first],
                            message,
                        ));
                    }
                    Some(to) if marks[*to] == Mark::New => {
                        marks[*to] = Mark::Open;
                        way.push((*to, self.edges[*to].iter()));
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }
}
