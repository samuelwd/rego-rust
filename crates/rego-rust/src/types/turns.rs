//! The order in which OPA checks the types of rules (`Graph.Sort` in
//! `v1/ast/compile.go`): source order, but each rule after the rules that it
//! may read (`GetRulesDynamicWithOpts`).
//!
//! The type that a reference finds in a document depends on which rules of the
//! document were checked before. The same rule may therefore have an error in
//! one position and none in another. Rules that a rule certainly doesn't read
//! may come later: a rule that reads `s[1].b` doesn't need the types of `s.a`
//! and `s[k].c`.

use super::form::Term;
use super::rules::{One, Policy};
use crate::plan::NodeId;
use crate::value::Value;
use std::collections::HashMap;

/// The most groups that are looked at, over all paths, to tell their rules
/// apart by the keys after a variable. A group counts each time a path reaches
/// it. Beyond this number, a rule comes after all rules of the groups that it
/// reads.
const MAX_APART: usize = 1_000_000;

/// A vertex of the graph. The first are the groups of rules, then the
/// functions, then one for each node with everything below it, and then those
/// that `Turns::place` makes for paths.
type Place = usize;

pub fn turns(policy: &Policy, rules: &[One]) -> Vec<usize> {
    let mut turns = Turns::new(policy, rules);
    for start in 0..rules.len() {
        // The check ends without a result, so the order doesn't matter.
        if policy.meter.is_spent() {
            break;
        }
        turns.visit(start);
    }
    turns.order
}

struct Turns<'a> {
    policy: &'a Policy<'a>,
    rules: &'a [One],
    /// The index of the first node's place.
    base: usize,
    /// The rules of each group and function.
    of: Vec<Vec<usize>>,
    /// The rules of a group by the keys that come after a variable in their
    /// heads. Only for groups in which such a key is constant.
    apart: HashMap<usize, Apart>,
    /// The parts of each place that `place` made.
    made: Vec<Vec<Place>>,
    paths: Vec<Path>,
    looks: usize,
    met: Vec<bool>,
    /// How many rules of each group and function haven't been visited.
    unmet: Vec<usize>,
    order: Vec<usize>,
    /// `done` tells whether all rules of a place were visited. `seen` is the
    /// last rule that looked at the place.
    done: Vec<bool>,
    seen: Vec<usize>,
}

/// The rules of a group by their first constant key: its position after the
/// path, and then its value. `rest` has the rules without such a key.
#[derive(Default)]
struct Apart {
    by_key: Vec<(usize, HashMap<Value, Vec<usize>>)>,
    rest: Vec<usize>,
}

/// The nodes and rules that a path leads to.
#[derive(Default)]
struct Path {
    nodes: Vec<NodeId>,
    /// The rules at the nodes on the way. `every` has all of them. `plain`
    /// leaves out the groups in `Turns::apart`, whose rules can be told apart.
    every: Option<Place>,
    plain: Option<Place>,
    /// The groups in `Turns::apart` at the last key of the path.
    apart: Vec<usize>,
    /// Everything at and below the path's nodes. Set when it is first needed.
    all: Option<Place>,
    longer: HashMap<Option<Value>, usize>,
    /// The children of all nodes by key. Set when it is first needed.
    by_key: Option<HashMap<Value, Vec<NodeId>>>,
}

/// A rule that waits for the rules it reads. `reads` is in reverse order, as
/// rules are taken from its end.
struct Waiting {
    rule: usize,
    reads: Vec<usize>,
    places: Vec<Place>,
}

impl<'a> Turns<'a> {
    fn new(policy: &'a Policy<'a>, rules: &'a [One]) -> Turns<'a> {
        let base = policy.groups.len() + policy.functions.len();
        let mut of = vec![Vec::new(); base];
        let mut apart: HashMap<usize, Apart> = HashMap::new();
        for (nth, one) in rules.iter().enumerate() {
            of[one.group].push(nth);
            if one
                .rule
                .tail
                .iter()
                .any(|key| matches!(key, Term::Const(_)))
            {
                apart.entry(one.group).or_default();
            }
        }
        for (group, apart) in &mut apart {
            for nth in &of[*group] {
                let mut keys = rules[*nth].rule.tail.iter().enumerate();
                let first = keys.find_map(|(at, key)| match key {
                    Term::Const(key) => Some((at, key.clone())),
                    _ => None,
                });
                let Some((at, key)) = first else {
                    apart.rest.push(*nth);
                    continue;
                };
                let known = apart.by_key.iter().position(|(place, _)| *place == at);
                let place = known.unwrap_or_else(|| {
                    apart.by_key.push((at, HashMap::new()));
                    apart.by_key.len() - 1
                });
                apart.by_key[place].1.entry(key).or_default().push(*nth);
            }
        }
        let unmet = of.iter().map(Vec::len).collect();
        let places = base + policy.nodes.len();
        policy.meter.make((places + rules.len()) / 4, 0);
        let start = Path {
            nodes: vec![0],
            ..Path::default()
        };
        Turns {
            policy,
            rules,
            base,
            of,
            apart,
            made: Vec::new(),
            paths: vec![start],
            looks: 0,
            met: vec![false; rules.len()],
            unmet,
            order: Vec::with_capacity(rules.len()),
            done: vec![false; places],
            seen: vec![usize::MAX; places],
        }
    }

    /// Adds a rule to the order, after the rules that it reads.
    fn visit(&mut self, start: usize) {
        if !self.meet(start) {
            return;
        }
        let mut way = vec![self.look(start)];
        while let Some(last) = way.last_mut() {
            if let Some(next) = last.reads.pop() {
                if self.meet(next) && !self.policy.meter.is_spent() {
                    way.push(self.look(next));
                }
                continue;
            }
            last.places.iter().for_each(|at| self.done[*at] = true);
            self.order.push(last.rule);
            way.pop();
        }
    }

    /// Marks a rule as visited. Returns `true` if it wasn't visited before.
    fn meet(&mut self, rule: usize) -> bool {
        let new = !std::mem::replace(&mut self.met[rule], true);
        self.unmet[self.rules[rule].group] -= usize::from(new);
        new
    }

    /// Finds the rules that a rule reads and that weren't visited yet.
    fn look(&mut self, rule: usize) -> Waiting {
        let one = &self.rules[rule];
        let meter = self.policy.meter;
        let functions = self.policy.groups.len();
        let mut left: Vec<Place> = one
            .rule
            .reads
            .calls
            .iter()
            .map(|id| functions + id)
            .collect();
        let mut reads = Vec::new();
        for path in &one.rule.reads.paths {
            // A path that ends in unknown keys reads the whole document before
            // them.
            let known = path.iter().rposition(Option::is_some);
            let path = &path[..known.map_or(0, |last| last + 1)];
            self.reach(path, &mut left, &mut reads);
        }
        let mut places = Vec::new();
        while let Some(place) = left.pop() {
            if !meter.work(1) {
                break;
            }
            if self.done[place] || std::mem::replace(&mut self.seen[place], rule) == rule {
                continue;
            }
            places.push(place);
            if let Some(rules) = self.of.get(place) {
                meter.work(rules.len() as u64);
                reads.extend(rules);
            } else if let Some(node) = self.policy.nodes.get(place - self.base) {
                left.extend(node.rules);
                if node.function {
                    left.extend(self.policy.function_at(place - self.base));
                }
                left.extend(node.children.values().map(|child| self.base + child));
            } else {
                left.extend(&self.made[place - self.base - self.policy.nodes.len()]);
            }
        }
        reads.retain(|rule| !self.met[*rule]);
        reads.sort_unstable_by(|a, b| b.cmp(a));
        reads.dedup();
        Waiting {
            rule,
            reads,
            places,
        }
    }

    /// Finds what a path may read: places, and single rules of the groups in
    /// `apart`.
    fn reach(&mut self, path: &[Option<Value>], places: &mut Vec<Place>, rules: &mut Vec<usize>) {
        let meter = self.policy.meter;
        let (mut at, mut apart) = (0, Vec::new());
        for (nth, key) in path.iter().enumerate() {
            if !meter.work(1) || key.as_ref().is_some_and(|key| !meter.read(key)) {
                return;
            }
            at = match self.paths[at].longer.get(key) {
                Some(known) => *known,
                None => {
                    let next = self.step(at, key.as_ref());
                    self.paths[at].longer.insert(key.clone(), next);
                    next
                }
            };
            let here = &self.paths[at];
            self.looks = self.looks.saturating_add(here.apart.len());
            if self.looks <= MAX_APART {
                apart.extend(here.apart.iter().map(|group| (*group, nth + 1)));
            }
            if here.nodes.is_empty() {
                break;
            }
        }
        let here = &self.paths[at];
        if self.looks > MAX_APART {
            places.extend(here.every);
        } else {
            places.extend(here.plain);
            for (group, from) in apart {
                self.apart(group, &path[from..], rules);
            }
        }
        if self.paths[at].all.is_none() {
            let all = self.paths[at].nodes.iter().map(|node| self.base + node);
            let all = all.collect();
            self.paths[at].all = self.place(all);
        }
        places.extend(self.paths[at].all);
    }

    /// Returns the path that is one key longer. `None` stands for any key.
    fn step(&mut self, at: usize, key: Option<&Value>) -> usize {
        let (meter, nodes) = (self.policy.meter, self.policy.nodes);
        let here = &mut self.paths[at];
        let found: Vec<NodeId> = match (key, &here.nodes[..]) {
            (None, all) => {
                let below = all.iter().flat_map(|node| nodes[*node].children.values());
                below.copied().collect()
            }
            (Some(key), [node]) => nodes[*node]
                .children
                .get(key)
                .copied()
                .into_iter()
                .collect(),
            (Some(key), all) => {
                let by_key = here.by_key.get_or_insert_with(|| {
                    let mut by_key: HashMap<Value, Vec<NodeId>> = HashMap::new();
                    for (key, child) in all.iter().flat_map(|node| &nodes[*node].children) {
                        meter.make(2, 0);
                        by_key.entry(key.clone()).or_default().push(*child);
                    }
                    by_key
                });
                by_key.get(key).cloned().unwrap_or_default()
            }
        };
        meter.make(found.len() / 2, 0);
        let (every, plain) = (here.every, here.plain);
        let function = |node: &NodeId| match nodes[*node].function {
            true => self.policy.function_at(*node),
            false => None,
        };
        let ruled = found
            .iter()
            .flat_map(|node| nodes[*node].rules.or(function(node)));
        let ruled: Vec<Place> = ruled.collect();
        let is_apart = |group: &usize| self.apart.contains_key(group);
        let (apart, others): (Vec<usize>, Vec<usize>) = ruled.iter().partition(|g| is_apart(g));
        let plain = self.place(plain.into_iter().chain(others).collect());
        let every = match apart.is_empty() && self.paths[at].every == self.paths[at].plain {
            true => plain,
            false => self.place(every.into_iter().chain(ruled).collect()),
        };
        self.paths.push(Path {
            nodes: found,
            every,
            plain,
            apart,
            ..Path::default()
        });
        self.paths.len() - 1
    }

    /// Returns a place that leads to all of these places, or `None` if there
    /// are none.
    fn place(&mut self, to: Vec<Place>) -> Option<Place> {
        if to.len() <= 1 {
            return to.first().copied();
        }
        self.made.push(to);
        self.done.push(false);
        self.seen.push(usize::MAX);
        Some(self.done.len() - 1)
    }

    /// Adds the unvisited rules of a group whose heads may match the keys after
    /// the group's path.
    fn apart(&self, group: usize, path: &[Option<Value>], out: &mut Vec<usize>) {
        let meter = self.policy.meter;
        let Some(apart) = self.apart.get(&group).filter(|_| self.unmet[group] > 0) else {
            return;
        };
        // Whether no constant key of the rule's head differs from the path's
        // key at the same position (`refsMayIntersect` in OPA).
        let fits = |rule: &&usize| {
            meter.work(1);
            let keys = self.rules[**rule].rule.tail.iter().zip(path);
            !self.met[**rule]
                && keys.clone().all(|pair| match pair {
                    (Term::Const(a), Some(b)) => {
                        meter.work(a.comparing(b));
                        a == b
                    }
                    _ => true,
                })
        };
        out.extend(apart.rest.iter().filter(fits));
        for (at, by_key) in &apart.by_key {
            match path.get(*at) {
                Some(Some(key)) => out.extend(by_key.get(key).into_iter().flatten().filter(fits)),
                _ => out.extend(by_key.values().flatten().filter(fits)),
            }
        }
    }
}
