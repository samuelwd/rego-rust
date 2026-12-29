//! Makes the indexes of a program's groups.

use super::conditions::{Condition, conditions};
use super::noise::{Listener, Noise};
use super::texts::{Affixes, Inner};
use super::{Equal, Index, Place, Rules, Table, Want};
use crate::plan::{Group, Node, Rule};
use std::collections::{BTreeMap, HashMap};

/// With fewer rules, trying each one is as quick.
const FEWEST_RULES: usize = 4;

/// The places one group is looked up by.
const MOST_TABLES: usize = 8;

/// The bytes of text one program may have searched for within others. The
/// search takes some 10 to 20 bytes for each. What is past it is always tried.
const MOST_INNER: usize = 1 << 20;

/// Fills in what the evaluator reads of the groups beside their rules.
pub fn prepare(nodes: &[Node], groups: &mut [Group], functions: &mut [Group], indexed: bool) {
    let mut inner = MOST_INNER;
    let mut listener = Listener::new(nodes, groups, functions);
    let mut read = |groups: &[Group]| -> Vec<(Noise, Option<Index>)> {
        let one = |group: &Group| {
            let index = indexed.then(|| index(&group.rules, &mut listener, &mut inner));
            (listener.rules(group), index.flatten())
        };
        groups.iter().map(one).collect()
    };
    let (of_groups, of_functions) = (read(groups), read(functions));
    let read = of_groups.into_iter().chain(of_functions);
    for (group, (noise, index)) in groups.iter_mut().chain(functions).zip(read) {
        group.noise = noise;
        group.index = index;
    }
}

fn index(rules: &[Rule], listener: &mut Listener, inner: &mut usize) -> Option<Index> {
    if rules.len() < FEWEST_RULES {
        return None;
    }
    let mut left: Vec<(u32, Vec<Condition>)> = Vec::new();
    for (at, rule) in rules.iter().enumerate() {
        left.push((u32::try_from(at).ok()?, conditions(rule, listener)));
    }
    let mut tables = Vec::new();
    let mut always = Vec::new();
    let mut strict = Vec::new();
    while tables.len() < MOST_TABLES
        && let Some(place) = widest(&left)
    {
        let mut rules = Vec::new();
        left.retain_mut(|(at, conditions)| {
            let Some(found) = conditions.iter().position(|c| c.place == place) else {
                return true;
            };
            let condition = conditions.swap_remove(found);
            if take(&condition, inner) {
                if condition.strict {
                    strict.push(*at);
                }
                rules.push((*at, condition));
            } else {
                always.push(*at);
            }
            false
        });
        tables.push(table(place, rules)?);
    }
    if tables.is_empty() {
        return None;
    }
    always.extend(left.iter().map(|(at, _)| *at));
    always.sort_unstable();
    let always_strict = (!strict.is_empty()).then(|| {
        strict.extend_from_slice(&always);
        strict.sort_unstable();
        strict
    });
    Some(Index {
        tables,
        always,
        always_strict,
    })
}

/// Whether there is room for the texts a condition searches for.
fn take(condition: &Condition, inner: &mut usize) -> bool {
    let long = |want: &Want| match want {
        Want::Holds(text) => text.len(),
        _ => 0,
    };
    let size = condition.wants.iter().map(long).sum();
    match inner.checked_sub(size) {
        Some(left) => {
            *inner = left;
            true
        }
        None => false,
    }
}

/// The place that spares most rules: the more rules look there, and the fewer
/// of them for one and the same value, the better. The first of equals, so
/// that one policy always gives one index.
fn widest(rules: &[(u32, Vec<Condition>)]) -> Option<Place> {
    #[derive(Default)]
    struct Use<'c> {
        rules: usize,
        wants: HashMap<&'c Want, usize>,
    }
    let mut uses: HashMap<&Place, Use> = HashMap::new();
    for condition in rules.iter().flat_map(|(_, conditions)| conditions) {
        let place = uses.entry(&condition.place).or_default();
        place.rules += 1;
        for want in &condition.wants {
            *place.wants.entry(want).or_default() += 1;
        }
    }
    let spared: HashMap<&Place, (usize, usize)> = uses
        .into_iter()
        .filter(|(_, one)| one.rules >= FEWEST_RULES)
        .map(|(place, one)| {
            let all: usize = one.wants.values().sum();
            let squares: usize = one.wants.values().map(|n| n * n).sum();
            // How many rules a value that is wanted leaves, on average.
            (
                place,
                (one.rules.saturating_sub(squares / all.max(1)), one.rules),
            )
        })
        .collect();
    let most = spared.values().max()?;
    rules
        .iter()
        .flat_map(|(_, conditions)| conditions)
        .map(|condition| &condition.place)
        .find(|place| spared.get(place) == Some(most))
        .cloned()
}

fn table(place: Place, conditions: Vec<(u32, Condition)>) -> Option<Table> {
    let mut equal = Equal::default();
    let [mut starts, mut ends, mut holds]: [BTreeMap<Box<str>, Rules>; 3] = Default::default();
    let mut all = Vec::with_capacity(conditions.len());
    let mut text = false;
    for (at, condition) in conditions {
        all.push(at);
        text |= condition.text;
        for want in condition.wants {
            let rules = match want {
                Want::Equal(value) => equal.entry(&value),
                Want::Starts(text) => starts.entry(text).or_default(),
                Want::Ends(text) => ends.entry(text).or_default(),
                Want::Holds(text) => holds.entry(text).or_default(),
            };
            if rules.last() != Some(&at) {
                rules.push(at);
            }
        }
    }
    let holds = match holds.is_empty() {
        true => None,
        false => Some(Inner::new(holds)?),
    };
    Some(Table {
        place,
        equal,
        starts: Affixes::new(starts, false),
        ends: Affixes::new(ends, true),
        holds,
        text,
        all,
    })
}
