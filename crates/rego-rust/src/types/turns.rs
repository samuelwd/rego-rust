//! The order in which OPA checks the types of rules (`Graph.Sort` in
//! `v1/ast/compile.go`): as they stand in the sources, but each after those it
//! may read (`GetRulesDynamicWithOpts`).
//!
//! What a key finds in a document depends on which rules of it were checked
//! before, so one and the same rule may have an error in one place and none in
//! another. Those that a rule certainly doesn't read may come later: with
//! `s[1].b`, neither `s.a` nor `s[k].c` has to be known.

use super::form::Term;
use super::rules::{One, Policy};
use crate::plan::NodeId;
use crate::value::Value;
use std::collections::HashMap;

/// Among how many groups of rules may be told apart by the keys after a
/// variable. Past that, a rule comes after all rules of those it reads.
const MAX_APART: usize = 1_000_000;

/// The places are the groups of rules, the functions, all there is at each node
/// and below it, and then what paths lead to.
type Place = usize;

pub fn turns(policy: &Policy, rules: &[One]) -> Vec<usize> {
    let mut turns = Turns::new(policy, rules);
    for start in 0..rules.len() {
        // The check ends then, whatever the order.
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
    /// Where the places of nodes begin.
    base: usize,
    /// The rules of each group and function.
    of: Vec<Vec<usize>>,
    /// For the groups that have some, their rules by the keys that come after
    /// a variable in their heads.
    apart: HashMap<usize, Apart>,
    /// What each place that paths lead to is made of.
    made: Vec<Vec<Place>>,
    paths: Vec<Path>,
    looks: usize,
    met: Vec<bool>,
    /// How many rules of each group and function weren't met yet.
    unmet: Vec<usize>,
    order: Vec<usize>,
    /// The places all of whose rules were met, and the last rule that looked
    /// at each.
    done: Vec<bool>,
    seen: Vec<usize>,
}

/// The rules with a constant as such a key: by the place of their first, and
/// then by the constant. And the others.
#[derive(Default)]
struct Apart {
    by_key: Vec<(usize, HashMap<Value, Vec<usize>>)>,
    rest: Vec<usize>,
}

/// What a path leads to.
#[derive(Default)]
struct Path {
    nodes: Vec<NodeId>,
    /// The rules met on the way: all of them, and those of the groups whose
    /// rules can't be told apart.
    every: Option<Place>,
    plain: Option<Place>,
    /// The groups met last whose rules can be.
    apart: Vec<usize>,
    /// All there is at its nodes, once that was asked.
    all: Option<Place>,
    longer: HashMap<Option<Value>, usize>,
    /// The nodes' children by their key, once that was asked.
    by_key: Option<HashMap<Value, Vec<NodeId>>>,
}

/// A rule that waits for those it reads, the first of them last.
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

    /// Puts a rule in the order, and before it those it reads.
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

    /// Whether a rule was not met before.
    fn meet(&mut self, rule: usize) -> bool {
        let new = !std::mem::replace(&mut self.met[rule], true);
        self.unmet[self.rules[rule].group] -= usize::from(new);
        new
    }

    /// Finds the rules that a rule reads and that aren't in the order yet.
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
            // To read any member of a document is to read all of it.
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

    /// Finds what a path may read: places, and single rules.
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

    /// The path one key longer; without a key it may be any.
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

    /// A place that leads to these.
    fn place(&mut self, to: Vec<Place>) -> Option<Place> {
        if to.len() <= 1 {
            return to.first().copied();
        }
        self.made.push(to);
        self.done.push(false);
        self.seen.push(usize::MAX);
        Some(self.done.len() - 1)
    }

    /// The rules of a group whose heads fit what comes after its path.
    fn apart(&self, group: usize, path: &[Option<Value>], out: &mut Vec<usize>) {
        let meter = self.policy.meter;
        let Some(apart) = self.apart.get(&group).filter(|_| self.unmet[group] > 0) else {
            return;
        };
        // Whether a rule's head has none but the path's keys (`refsMayIntersect`).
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
