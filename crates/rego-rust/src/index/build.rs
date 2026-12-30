//! Builds the indexes of a program's groups.

use super::conditions::{Condition, conditions};
use super::noise::{Listener, Noise};
use super::texts::{Affixes, Inner};
use super::{Equal, Index, Place, Rules, Table, Want};
use crate::plan::{Group, Node, Rule};
use std::collections::{BTreeMap, HashMap};

/// The minimum number of rules in a group for an index, and of rules that test a place
/// for a table. Trying fewer rules one by one is as fast. A table can still end up with
/// fewer rules because of [`MOST_INNER`].
const FEWEST_RULES: usize = 4;

/// The maximum number of tables, each for one place, in a group's index.
const MOST_TABLES: usize = 8;

/// The byte budget for `contains` texts in the program's indexes. The search
/// structure takes some 10 to 20 bytes for each byte of text. A rule whose selected
/// condition exceeds the remaining budget is always tried.
const MOST_INNER: usize = 1 << 20;

/// Sets the `noise` of every group and function, and their `index` if `indexed` is true.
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

/// Returns whether the condition's `contains` texts fit in the remaining size `inner`,
/// and subtracts their size if they do.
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

/// Returns the place estimated to skip the most rules. Ties favor the place tested by
/// more rules, then the first place encountered in rule order. This makes the index
/// reproducible for the same policy.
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
            // `squares / all` estimates how many rules remain to be tried for a value
            // that some rule wants. Values that more rules want count for more. The rest
            // of the rules are skipped.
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
