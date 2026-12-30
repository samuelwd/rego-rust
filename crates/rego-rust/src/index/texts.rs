//! Searches one text for many constant texts at once: those that it starts with, ends
//! with, or contains.

use super::{Hits, Rules, Stop};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use std::collections::BTreeMap;

/// A set of prefixes, or of suffixes, which are stored reversed.
///
/// The list is sorted, and each entry links to the longest other entry that is a prefix
/// of it (`above`). To find all prefixes of a text, take the last entry that sorts
/// before the text or is equal to it, and follow its links. Every prefix of the text is
/// on that chain.
#[derive(Debug, Default)]
pub struct Affixes {
    list: Vec<Affix>,
    longest: usize,
    backwards: bool,
}

#[derive(Debug)]
struct Affix {
    text: Box<[u8]>,
    above: Option<u32>,
    rules: Rules,
}

impl Affixes {
    pub fn new(texts: BTreeMap<Box<str>, Rules>, backwards: bool) -> Affixes {
        let mut list: Vec<Affix> = texts
            .into_iter()
            .map(|(text, rules)| {
                let mut text = text.into_boxed_bytes();
                if backwards {
                    text.reverse();
                }
                Affix {
                    text,
                    above: None,
                    rules,
                }
            })
            .collect();
        list.sort_unstable_by(|a, b| a.text.cmp(&b.text));
        let mut way: Vec<u32> = Vec::new();
        for at in 0..list.len() {
            while let Some(top) = way.last()
                && !list[at].text.starts_with(&list[*top as usize].text)
            {
                way.pop();
            }
            list[at].above = way.last().copied();
            way.push(u32::try_from(at).unwrap_or(u32::MAX));
        }
        Affixes {
            longest: list.iter().map(|a| a.text.len()).max().unwrap_or(0),
            list,
            backwards,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Returns the number of steps to count for one lookup.
    pub fn cost(&self, text: &str) -> u64 {
        text.len().min(self.longest) as u64 / 16
    }

    pub fn find<'i>(&'i self, text: &str, hits: &mut Hits<'i>) -> Result<(), Stop> {
        // Only as many bytes as the longest entry has can matter, even in a long text.
        let bytes = text.as_bytes();
        let near = bytes.len().min(self.longest);
        let turned: Vec<u8>;
        let near = if self.backwards {
            turned = bytes[bytes.len() - near..].iter().rev().copied().collect();
            &turned[..]
        } else {
            &bytes[..near]
        };
        let after = self.list.partition_point(|affix| *affix.text <= *near);
        let Some(last) = after.checked_sub(1) else {
            return Ok(());
        };
        let same = self.list[last]
            .text
            .iter()
            .zip(near)
            .take_while(|(a, b)| a == b)
            .count();
        let mut next = Some(&self.list[last]);
        while let Some(affix) = next {
            if affix.text.len() <= same {
                hits.add(&affix.rules)?;
            }
            next = affix.above.map(|at| &self.list[at as usize]);
        }
        Ok(())
    }
}

/// The number of distinct texts from which one pass over a long text is worth its cost.
/// With fewer texts, searching for each one separately is as fast.
const MANY: usize = 32;

/// A set of texts to search for anywhere in another text.
#[derive(Debug)]
pub struct Inner {
    search: AhoCorasick,
    /// The rules of each text, by the text's pattern number in `search`.
    rules: Vec<Rules>,
}

impl Inner {
    /// Returns `None` if the texts are too many or too long for the search library.
    pub fn new(texts: BTreeMap<Box<str>, Rules>) -> Option<Inner> {
        // This kind of automaton takes a few bytes for each byte of the texts. The
        // faster kind takes up to a thousand.
        let search = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(texts.keys().map(|text| text.as_bytes()))
            .ok()?;
        Some(Inner {
            search,
            rules: texts.into_values().collect(),
        })
    }

    /// Returns whether one pass over the text is faster than searching for each constant
    /// text separately.
    pub fn pays(&self, text: &str) -> bool {
        self.rules.len() >= MANY || text.len() <= 64 * self.rules.len()
    }

    pub fn find<'i>(&'i self, text: &str, hits: &mut Hits<'i>) -> Result<(), Stop> {
        for found in self.search.find_overlapping_iter(text) {
            // Every occurrence counts against the room in `hits`, so a text that repeats
            // the same constant many times ends the search early.
            hits.add(&self.rules[found.pattern().as_usize()])?;
        }
        Ok(())
    }
}
