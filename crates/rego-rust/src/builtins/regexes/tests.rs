use super::*;
use crate::Options;
use crate::builtins::Cache;

/// For each direction of a search, the crate caches up to 2 MiB of states, in addition to
/// the pattern and the table of its groups.
#[test]
fn a_search_counts_with_its_caches() {
    let mut context = Context::new(&Options::default(), Arc::default());
    let Ok(pattern) = compiled(&mut context, "(?P<letters>[a-z]+)[0-9]") else {
        panic!("a pattern")
    };
    let least = 2 * (2 << 20) + pattern.weight + pattern.table();
    assert!(pattern.searching() >= least, "{}", pattern.searching());
}

/// The crate makes the table of groups at the first search, and keeps it in the
/// pattern.
#[test]
fn a_pattern_is_kept_with_the_table_of_its_groups() {
    let cache = Arc::<Cache>::default();
    let mut context = Context::new(&Options::default(), cache.clone());
    for (groups, is_kept) in [(10, true), (400, false)] {
        let pattern = "(a)".repeat(groups);
        assert!(compiled_with(&mut context, &pattern, true, false).is_ok());
        let key = Key::Regex {
            pattern: pattern.into(),
            groups: true,
            is_kept: false,
        };
        assert_eq!(cache.regexes.get(&key).is_some(), is_kept, "{groups}");
    }
}
