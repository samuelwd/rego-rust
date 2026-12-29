//! Certificate policies along a chain (RFC 5280, 6.1), after Go's
//! `policiesValid`. OPA asks for no policy of its own, so only what the
//! chain's certificates ask for can fail here.

use super::cert::Cert;
use super::{Context, Failure};
use std::collections::{BTreeMap, BTreeSet};

/// `anyPolicy`, 2.5.29.32.0.
const ANY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

struct Node {
    depth: usize,
    policy: Vec<u8>,
    expected: Vec<Vec<u8>>,
    parents: BTreeSet<usize>,
    children: BTreeSet<usize>,
}

/// Each depth's policies, and which came from which. A graph in place of a
/// tree, so that it stays small (RFC 9618).
struct Graph {
    nodes: Vec<Node>,
    depths: Vec<BTreeMap<Vec<u8>, usize>>,
}

impl Graph {
    fn new() -> Graph {
        let root = Node {
            depth: 0,
            policy: ANY.to_vec(),
            expected: vec![ANY.to_vec()],
            parents: BTreeSet::new(),
            children: BTreeSet::new(),
        };
        Graph {
            nodes: vec![root],
            depths: vec![BTreeMap::from([(ANY.to_vec(), 0)])],
        }
    }

    fn last(&self) -> &BTreeMap<Vec<u8>, usize> {
        &self.depths[self.depths.len() - 1]
    }

    fn before(&self) -> &BTreeMap<Vec<u8>, usize> {
        &self.depths[self.depths.len() - 2]
    }

    fn insert(
        &mut self,
        context: &mut Context,
        policy: &[u8],
        expected: Vec<Vec<u8>>,
        parents: &[usize],
    ) -> Result<(), Failure> {
        context.tick(40 + parents.len() as u64)?;
        let own = self.nodes.len();
        let last = self.depths.len() - 1;
        for parent in parents {
            self.nodes[*parent].children.insert(own);
        }
        self.nodes.push(Node {
            depth: last,
            policy: policy.to_vec(),
            expected,
            parents: parents.iter().copied().collect(),
            children: BTreeSet::new(),
        });
        self.depths[last].insert(policy.to_vec(), own);
        Ok(())
    }

    /// Takes a policy away at a depth, and gives those it came from.
    fn remove(&mut self, depth: usize, policy: &[u8]) -> BTreeSet<usize> {
        let Some(own) = self.depths[depth].remove(policy) else {
            return BTreeSet::new();
        };
        let parents = std::mem::take(&mut self.nodes[own].parents);
        for parent in &parents {
            self.nodes[*parent].children.remove(&own);
        }
        for child in std::mem::take(&mut self.nodes[own].children) {
            self.nodes[child].parents.remove(&own);
        }
        parents
    }

    /// Takes away what leads to no policy at the last depth. Everything further
    /// up led to one before, so only what comes before something taken away is
    /// looked at there: all of it, for each certificate, would take time by the
    /// square of the chain's length.
    fn prune(&mut self) {
        // The youngest first: `map` puts a policy after `anyPolicy` of its own
        // depth, so a parent is not always one depth up, but always older.
        let last = &self.depths[self.depths.len() - 2];
        let mut near: BTreeSet<usize> = last.values().copied().collect();
        while let Some(own) = near.pop_last() {
            let node = &mut self.nodes[own];
            if node.depth > 0 && node.children.is_empty() {
                let (depth, policy) = (node.depth, std::mem::take(&mut node.policy));
                near.extend(self.remove(depth, &policy));
            }
        }
    }

    /// Whether any policy is left that the chain's authorities stand behind.
    fn any_valid(&self) -> bool {
        self.last().contains_key(ANY)
            || self.depths.iter().flat_map(BTreeMap::values).any(|own| {
                let node = &self.nodes[*own];
                let mut parents = node.parents.iter();
                node.policy != ANY
                    && match (parents.next(), parents.next()) {
                        (Some(parent), None) => self.nodes[*parent].policy == ANY,
                        _ => false,
                    }
            })
    }

    /// One certificate's policies, at a new depth.
    fn add(
        &mut self,
        context: &mut Context,
        cert: &Cert<'_>,
        any_allowed: bool,
    ) -> Result<(), Failure> {
        let mut expecting: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
        for own in self.last().values() {
            for expected in &self.nodes[*own].expected {
                context.tick(1)?;
                let nodes = expecting.entry(expected.clone()).or_default();
                nodes.push(*own);
            }
        }
        self.depths.push(BTreeMap::new());
        let policies = cert.extensions.policies.as_deref().unwrap_or_default();
        for policy in policies.iter().filter(|policy| **policy != ANY) {
            let any = self.before().get(ANY).map(|own| vec![*own]);
            if let Some(parents) = expecting.get(*policy).cloned().or(any) {
                self.insert(context, policy, vec![policy.to_vec()], &parents)?;
            }
        }
        if any_allowed && policies.contains(&ANY) {
            for (policy, parents) in expecting {
                if !self.last().contains_key(&policy) {
                    self.insert(context, &policy, vec![policy.clone()], &parents)?;
                }
            }
        }
        self.prune();
        Ok(())
    }

    /// What an authority says is the same policy under another name. `false`
    /// when it maps `anyPolicy`, which nothing may.
    fn map(
        &mut self,
        context: &mut Context,
        cert: &Cert<'_>,
        allowed: bool,
    ) -> Result<bool, Failure> {
        let mut mapped: BTreeMap<&[u8], Vec<Vec<u8>>> = BTreeMap::new();
        for (from, to) in &cert.extensions.mappings {
            context.tick(1)?;
            if !allowed {
                self.remove(self.depths.len() - 1, from);
            } else if *from == ANY || *to == ANY {
                return Ok(false);
            } else {
                mapped.entry(from).or_default().push(to.to_vec());
            }
        }
        self.prune();
        for (from, to) in mapped {
            if let Some(own) = self.last().get(from).copied() {
                self.nodes[own].expected = to;
            } else if let Some(any) = self.last().get(ANY).copied() {
                self.insert(context, from, to, &[any])?;
            }
        }
        Ok(true)
    }
}

/// Whether the chain, from the leaf to the root, has a policy where one of its
/// certificates asks for one.
pub fn hold(context: &mut Context, chain: &[&Cert<'_>]) -> Result<bool, Failure> {
    let [leaf, .., _] = chain else {
        return Ok(true);
    };
    let n = chain.len() - 1;
    let most = i64::try_from(chain.len()).unwrap_or(i64::MAX);
    let (mut any, mut explicit, mut mapping) = (most, most, most);
    let mut graph = Some(Graph::new());
    for at in (0..n).rev() {
        let cert = chain[at];
        let own = cert.raw_issuer == cert.raw_subject;
        if cert.extensions.policies.as_ref().is_none_or(Vec::is_empty) {
            graph = None;
        }
        if let Some(graph) = &mut graph {
            graph.add(context, cert, any > 0 || at > 0 && own)?;
            if at > 0
                && !cert.extensions.mappings.is_empty()
                && !graph.map(context, cert, mapping > 0)?
            {
                return Ok(false);
            }
        } else if explicit == 0 {
            return Ok(false);
        }
        if at == 0 {
            continue;
        }
        let rules = [
            (&mut explicit, cert.extensions.require_explicit_policy),
            (&mut mapping, cert.extensions.inhibit_policy_mapping),
            (&mut any, cert.extensions.inhibit_any_policy),
        ];
        for (left, asked) in rules {
            if !own && *left > 0 {
                *left -= 1;
            }
            if let Some(asked) = asked.filter(|asked| *asked >= 0) {
                *left = asked.min(*left);
            }
        }
    }
    explicit = (explicit - 1).max(0);
    if leaf.extensions.require_explicit_policy == Some(0) {
        explicit = 0;
    }
    Ok(explicit > 0 || graph.is_some_and(|graph| graph.any_valid()))
}

#[cfg(test)]
mod tests {
    use super::{ANY, Graph, Node};
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{Duration, Instant};

    impl Graph {
        /// A policy at the last depth, after these.
        fn put(&mut self, policy: Vec<u8>, parents: BTreeSet<usize>) {
            let own = self.nodes.len();
            for parent in &parents {
                self.nodes[*parent].children.insert(own);
            }
            let last = self.depths.len() - 1;
            self.depths[last].insert(policy.clone(), own);
            self.nodes.push(Node {
                depth: last,
                policy,
                expected: Vec::new(),
                parents,
                children: BTreeSet::new(),
            });
        }

        /// The rule itself: at each depth but the ends, a policy that leads
        /// to none goes, until each leads to one (RFC 5280, 6.1.3, (d) (3)).
        fn prune_all(&mut self) {
            let mut goes_on = true;
            while std::mem::take(&mut goes_on) {
                for depth in 1..self.depths.len() - 1 {
                    for (policy, own) in self.depths[depth].clone() {
                        if self.nodes[own].children.is_empty() {
                            self.remove(depth, &policy);
                            goes_on = true;
                        }
                    }
                }
            }
        }

        /// Every policy left, by its place, and which are before and after it.
        fn links(&self) -> Vec<&BTreeSet<usize>> {
            let left = self.depths.iter().flat_map(BTreeMap::values);
            left.flat_map(|own| [&self.nodes[*own].parents, &self.nodes[*own].children])
                .collect()
        }

        fn is(&self, other: &Graph) -> bool {
            self.depths == other.depths && self.links() == other.links()
        }
    }

    /// Two graphs grow alike, one pruned by the rule and one as we do it.
    #[test]
    fn pruning_leaves_what_the_rule_leaves() {
        let mut state = 7_u64;
        let mut draw = |below: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as usize % below
        };
        let mut gone = 0;
        for _ in 0..2000 {
            let mut both = [Graph::new(), Graph::new()];
            for _ in 0..1 + draw(7) {
                let before: Vec<usize> = both[0].last().values().copied().collect();
                both.iter_mut().for_each(|g| g.depths.push(BTreeMap::new()));
                for policy in 0..draw(6) as u8 {
                    if before.is_empty() {
                        break;
                    }
                    let mut parents: BTreeSet<usize> = (0..1 + draw(3))
                        .map(|_| before[draw(before.len())])
                        .collect();
                    // As `map` puts one after `anyPolicy` of the same depth.
                    if let (0, Some(any)) = (draw(3), both[0].last().get(&[0][..])) {
                        parents = BTreeSet::from([*any]);
                    }
                    let put = |g: &mut Graph| g.put(vec![policy], parents.clone());
                    both.iter_mut().for_each(put);
                }
                // As `map` may, some go from the last depth.
                for _ in 0..1 + draw(2) {
                    let [ours, rule] = &mut both;
                    ours.prune();
                    rule.prune_all();
                    assert!(ours.is(rule));
                    let policy = [draw(6) as u8];
                    let last = ours.depths.len() - 1;
                    gone += ours.remove(last, &policy).len();
                    rule.remove(last, &policy);
                }
                let [ours, rule] = &mut both;
                ours.prune();
                rule.prune_all();
                assert!(ours.is(rule));
            }
        }
        assert!(gone > 1000, "{gone}");
    }

    /// A long chain with `anyPolicy` carries every policy to each depth. To
    /// look at them all for each certificate took seconds.
    #[test]
    fn pruning_does_not_go_through_the_whole_graph() {
        let pruned = |depths: usize| {
            let mut graph = Graph::new();
            for _ in 0..depths {
                let before = graph.last().clone();
                graph.depths.push(BTreeMap::new());
                for n in 0..2000_u16 {
                    let policy = n.to_be_bytes().to_vec();
                    let parent = before.get(&policy).or_else(|| before.get(ANY));
                    graph.put(policy, parent.copied().into_iter().collect());
                }
            }
            let time = |_| {
                let begun = Instant::now();
                graph.prune();
                begun.elapsed()
            };
            (0..5).map(time).min().unwrap_or(Duration::MAX)
        };
        assert!(pruned(90) < pruned(3) * 8);
    }
}
