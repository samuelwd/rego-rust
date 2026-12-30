//! Estimates how much memory data takes, for `--data-bytes`. The length of JSON or YAML
//! text is a poor estimate: `[],` takes 40 times its length.

use rego_rust::{Value, json};

/// The bytes that an array uses for each item, and an object for each member.
const ITEM: usize = 24;
const MEMBER: usize = 2 * ITEM;
/// The bytes that the engine uses for an array or object besides its list, and for a
/// string or large number besides its characters.
const CONTAINER: usize = 80;
const TEXT: usize = 16;
const NUMBER: usize = 80;

/// Returns the bytes that an allocation takes on the heap.
fn heap(bytes: usize) -> usize {
    match bytes {
        0 => 0,
        _ => (bytes.saturating_add(8)).next_multiple_of(16).max(32),
    }
}

/// Estimates how many bytes of memory a value takes, including its entry in the containing
/// list.
pub(crate) fn of(value: &Value) -> usize {
    ITEM + below(value)
}

fn below(value: &Value) -> usize {
    if let Some(items) = value.items() {
        let own = heap(CONTAINER) + heap(items.len() * ITEM);
        items.iter().map(below).fold(own, usize::saturating_add)
    } else if let Some(entries) = value.entries() {
        let (mut count, mut all) = (0_usize, heap(CONTAINER));
        for (key, value) in entries {
            count += 1;
            all = all.saturating_add(below(key)).saturating_add(below(value));
        }
        all.saturating_add(heap(count * MEMBER))
    } else if let Some(text) = value.as_str() {
        heap(TEXT + text.len())
    } else if value
        .as_number()
        .is_some_and(|number| number.to_i64().is_none())
    {
        heap(NUMBER) + heap(json::to_json(value).len())
    } else {
        0
    }
}

/// Estimates how many bytes of memory a value takes when it's added at a path that doesn't
/// exist yet.
pub(crate) fn at(path: &[String], value: usize) -> usize {
    let name = |name: &String| MEMBER + heap(TEXT + name.len()) + heap(CONTAINER) + 32;
    path.iter().map(name).fold(value, usize::saturating_add)
}

/// Returns the same value without unused capacity. A parsed list can have room for up to
/// twice its items, and an object also for members that the text repeats.
pub(crate) fn packed(value: &Value) -> Value {
    if let Some(items) = value.items() {
        Value::array(items.iter().map(packed).collect())
    } else if let Some(entries) = value.entries() {
        let mut list = Vec::with_capacity(value.entries().map_or(0, Iterator::count));
        list.extend(entries.map(|(key, value)| (key.clone(), packed(value))));
        Value::object(list)
    } else {
        value.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weight(text: &str) -> usize {
        of(&json::parse(text).unwrap())
    }

    #[test]
    fn small_values_count_for_what_they_are() {
        assert_eq!(weight("1"), 24);
        assert_eq!(weight("[]"), 24 + 96);
        assert_eq!(weight("[1,null]"), 24 + 96 + 64);
        assert_eq!(weight("\"a\""), 24 + 32);
        assert_eq!(weight("{\"a\":1}"), 24 + 96 + 64 + 32);
        assert!(weight("123456789012345678901234567890") > 100);
        let long = format!("\"{}\"", "<".repeat(1000));
        assert!((1016..1100).contains(&weight(&long)));
        assert!(at(&["a".into(), "b".into()], 24) > weight("{\"a\":{\"b\":1}}"));
    }

    #[test]
    fn a_packed_value_is_the_same() {
        let text = r#"{"a":[1,{"b":"c"},[]],"a ":{},"n":1e400,"t":null}"#;
        let value = json::parse(text).unwrap();
        assert!(packed(&value) == value && of(&packed(&value)) == of(&value));
        assert_eq!(json::to_json(&packed(&value)), text);
    }
}
