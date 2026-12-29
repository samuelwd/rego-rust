//! Many constant texts looked for in one text at once: those it starts or
//! ends with, and those within it.

use super::{Hits, Rules, Stop};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use std::collections::BTreeMap;

/// Texts that another may start with, or, each written backwards, end with.
///
/// They are sorted, and each knows the longest other one that it starts with
/// itself. All that a text starts with are on the way up from the last one
/// that sorts no later than it does.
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

    /// Steps to count for one lookup.
    pub fn cost(&self, text: &str) -> u64 {
        text.len().min(self.longest) as u64 / 16
    }

    pub fn find<'i>(&'i self, text: &str, hits: &mut Hits<'i>) -> Result<(), Stop> {
        // Nothing past the longest matters, however long the text is.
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

/// How many distinct texts make one pass over a long text worth it: with
/// fewer, looking for each by itself is as quick.
const MANY: usize = 32;

/// Texts that may be anywhere within another.
#[derive(Debug)]
pub struct Inner {
    search: AhoCorasick,
    /// By the number the search gives each text.
    rules: Vec<Rules>,
}

impl Inner {
    /// None when the texts are more than the search takes.
    pub fn new(texts: BTreeMap<Box<str>, Rules>) -> Option<Inner> {
        // This kind takes a few bytes for each byte of the texts. The faster
        // one takes up to a thousand.
        let search = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(texts.keys().map(|text| text.as_bytes()))
            .ok()?;
        Some(Inner {
            search,
            rules: texts.into_values().collect(),
        })
    }

    /// Whether one pass over the text beats looking for each text in it.
    pub fn pays(&self, text: &str) -> bool {
        self.rules.len() >= MANY || text.len() <= 64 * self.rules.len()
    }

    pub fn find<'i>(&'i self, text: &str, hits: &mut Hits<'i>) -> Result<(), Stop> {
        for found in self.search.find_overlapping_iter(text) {
            // A text found twice counts twice against the room there is, so a
            // text made of repeats ends the search early.
            hits.add(&self.rules[found.pattern().as_usize()])?;
        }
        Ok(())
    }
}
