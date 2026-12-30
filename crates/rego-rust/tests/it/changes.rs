//! Tests of changes to a part of a value. The expected results are those of the
//! server of OPA 1.22.2, for `PUT`, `DELETE`, and `PATCH` requests to
//! `/v1/data`, except for the changes that only this engine refuses
//! (`docs/differences.md`, "Changing data").

use crate::empty;
use rego_rust::{ChangeCode, ChangeError, Engine, Options, Value, json};
use std::sync::RwLock;
use std::thread;

const BASE: &str = r#"{
    "o": {"a": 1, "b": {"c": 2}, "": {"": 7}}, "l": [10, 20, 30], "s": "text", "n": null,
    "d": [{"x": 1}, {"x": 2}], "e": {}, "1": {"k": 1}, "a/b": 1, "m~n": 2
}"#;

const NOT_FOUND: &str = "storage_not_found_error";
const CONFLICT: &str = "storage_write_conflict_error";
const INVALID: &str = "storage_invalid_patch_error";

fn parsed(text: &str) -> Value {
    json::parse(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// Checks a change of `BASE`. `want` is the new value of the first key, `gone`,
/// or the code of the error. Nothing else may change, whether or not the value
/// is shared.
#[track_caller]
fn becomes(change: impl Fn(&mut Value) -> Result<(), ChangeError>, key: &str, want: &str) {
    let base = parsed(BASE);
    let mut shared = base.clone();
    let mut own = parsed(BASE);
    let results = [change(&mut shared), change(&mut own)];
    assert_eq!(results[0], results[1]);
    assert_eq!(shared, own);
    assert_eq!(base, parsed(BASE));
    if let Err(error) = &results[0] {
        assert_eq!(error.code.as_str(), want, "{error}");
        assert_eq!(own, base, "{error}");
        return;
    }
    let mut entries: Vec<(Value, Value)> = base
        .entries()
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.as_str() != Some(key))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if want != "gone" {
        entries.push((key.into(), json::parse(want).expect(want)));
    }
    assert_eq!(own, Value::object(entries));
}

#[test]
fn a_path_is_set_as_opa_does() {
    for (path, want) in [
        ("o/a", r#"{"a": 99, "b": {"c": 2}, "": {"": 7}}"#),
        ("o/z", r#"{"a": 1, "b": {"c": 2}, "": {"": 7}, "z": 99}"#),
        ("o//", r#"{"a": 1, "b": {"c": 2}, "": {"": 99}}"#),
        ("x/y/z", r#"{"y": {"z": 99}}"#),
        ("e/a/b", r#"{"a": {"b": 99}}"#),
        ("1/k", r#"{"k": 99}"#),
        ("n", "99"),
        ("l", "99"),
        ("d/0/x", r#"[{"x": 99}, {"x": 2}]"#),
        ("d/0/y", r#"[{"x": 1, "y": 99}, {"x": 2}]"#),
        ("d/01/x", r#"[{"x": 1}, {"x": 99}]"#),
        ("d/+1/x", r#"[{"x": 1}, {"x": 99}]"#),
        ("d/1.0/x", r#"[{"x": 1}, {"x": 99}]"#),
        ("s/a", CONFLICT),
        ("s/a/b", CONFLICT),
        ("n/a", CONFLICT),
        ("l/3", CONFLICT),
        ("l/-", CONFLICT),
        ("l/9/a", CONFLICT),
        ("l/0/a", CONFLICT),
        ("d/-/x", CONFLICT),
        ("d/x/x", CONFLICT),
        // `set_path` can't tell whether this would insert or replace an item,
        // so it returns an error. In `apply_patch`, `add` inserts and `replace`
        // replaces.
        ("l/0", CONFLICT),
    ] {
        let keys: Vec<&str> = path.split('/').collect();
        becomes(
            |v| v.set_path(keys.iter().copied(), 99.into()),
            keys[0],
            want,
        );
    }
}

#[test]
fn a_path_is_removed_as_opa_does() {
    for (path, want) in [
        ("o/a", r#"{"b": {"c": 2}, "": {"": 7}}"#),
        ("o", "gone"),
        ("l/0", "[20, 30]"),
        ("l/2", "[10, 20]"),
        ("l/+1", "[10, 30]"),
        ("d/0/x", r#"[{}, {"x": 2}]"#),
        ("d/01", r#"[{"x": 1}]"#),
        ("d/1.0", r#"[{"x": 1}]"#),
        ("o/z", NOT_FOUND),
        ("o/z/z", NOT_FOUND),
        ("s/a", NOT_FOUND),
        ("n/a", NOT_FOUND),
        ("l/3", NOT_FOUND),
        ("l/-", NOT_FOUND),
        ("l/9", NOT_FOUND),
        ("l/x", NOT_FOUND),
        ("d/0/z", NOT_FOUND),
        ("d/1e0", NOT_FOUND),
    ] {
        let keys: Vec<&str> = path.split('/').collect();
        becomes(|v| v.remove_path(keys.iter().copied()), keys[0], want);
    }
}

#[test]
fn a_patch_is_applied_as_opa_does() {
    let object = r#"{"v": 1}"#;
    // The path, and the results of `add`, `replace`, and `remove`: the new
    // value of the path's first key, `gone`, or the code of the error.
    for (path, add, replace, remove) in [
        (
            "/o/a",
            r#"{"a": {"v": 1}, "b": {"c": 2}, "": {"": 7}}"#,
            r#"{"a": {"v": 1}, "b": {"c": 2}, "": {"": 7}}"#,
            r#"{"b": {"c": 2}, "": {"": 7}}"#,
        ),
        (
            "/o/z",
            r#"{"a": 1, "b": {"c": 2}, "": {"": 7}, "z": {"v": 1}}"#,
            NOT_FOUND,
            NOT_FOUND,
        ),
        ("/o/z/z", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/s/a", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/n/a", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/n", object, object, "gone"),
        ("/o", object, object, "gone"),
        (
            "/l/0",
            r#"[{"v": 1}, 10, 20, 30]"#,
            r#"[{"v": 1}, 20, 30]"#,
            "[20, 30]",
        ),
        (
            "/l/2",
            r#"[10, 20, {"v": 1}, 30]"#,
            r#"[10, 20, {"v": 1}]"#,
            "[10, 20]",
        ),
        ("/l/3", r#"[10, 20, 30, {"v": 1}]"#, INVALID, INVALID),
        ("/l/-", r#"[10, 20, 30, {"v": 1}]"#, INVALID, INVALID),
        ("/l/4", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        (
            "/l/+1",
            r#"[10, {"v": 1}, 20, 30]"#,
            r#"[10, {"v": 1}, 30]"#,
            "[10, 30]",
        ),
        (
            "/l/01",
            r#"[10, {"v": 1}, 20, 30]"#,
            r#"[10, {"v": 1}, 30]"#,
            "[10, 30]",
        ),
        (
            "/l/1.0",
            r#"[10, {"v": 1}, 20, 30]"#,
            r#"[10, {"v": 1}, 30]"#,
            "[10, 30]",
        ),
        (
            "/l/-0",
            r#"[{"v": 1}, 10, 20, 30]"#,
            r#"[{"v": 1}, 20, 30]"#,
            "[20, 30]",
        ),
        ("/l/+3", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/l/03", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/l/-1", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/l/x", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/l/0/a", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/l/-/a", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        (
            "/d/1/x",
            r#"[{"x": 1}, {"x": {"v": 1}}]"#,
            r#"[{"x": 1}, {"x": {"v": 1}}]"#,
            r#"[{"x": 1}, {}]"#,
        ),
        ("/d/2/x", NOT_FOUND, NOT_FOUND, NOT_FOUND),
        ("/a~1b", object, object, "gone"),
        ("/m~0n", object, object, "gone"),
        ("/a~01b", object, NOT_FOUND, NOT_FOUND),
        // OPA's server reads these paths differently than RFC 6901.
        ("/", INVALID, INVALID, INVALID),
        ("o/a", INVALID, INVALID, INVALID),
        ("//o/a", INVALID, INVALID, INVALID),
        ("/o/", INVALID, INVALID, INVALID),
        ("/p%41", INVALID, INVALID, INVALID),
        ("/m~n", INVALID, INVALID, INVALID),
        ("/~2", INVALID, INVALID, INVALID),
        ("/m~", INVALID, INVALID, INVALID),
    ] {
        let first = path.trim_start_matches('/').split('/').next();
        let first = first
            .unwrap_or_default()
            .replace("~1", "/")
            .replace("~0", "~");
        for (op, want) in [("add", add), ("replace", replace), ("remove", remove)] {
            let value = if op == "remove" {
                ""
            } else {
                r#", "value": {"v": 1}"#
            };
            let patch = parsed(&format!(r#"[{{"op": "{op}", "path": "{path}"{value}}}]"#));
            becomes(|v| v.apply_patch(&patch), &first, want);
        }
    }
}

#[test]
fn a_patch_is_applied_whole_or_not_at_all() {
    for (patch, key, want) in [
        ("[]", "n", "null"),
        (
            r#"[{"op": "add", "path": "/q", "value": 1, "more": 2}]"#,
            "q",
            "1",
        ),
        (
            r#"[{"op": "add", "path": "/l/1", "value": 1}, {"op": "add", "path": "/l/1", "value": 2},
                {"op": "remove", "path": "/l/0"}]"#,
            "l",
            "[2, 1, 20, 30]",
        ),
        (
            r#"[{"op": "add", "path": "/q", "value": {}}, {"op": "add", "path": "/q/r", "value": 1}]"#,
            "q",
            r#"{"r": 1}"#,
        ),
        (
            r#"[{"op": "add", "path": "/q", "value": 1}, {"op": "remove", "path": "/l/0"},
                {"op": "remove", "path": "/none"}]"#,
            "",
            NOT_FOUND,
        ),
        ("5", "", INVALID),
        ("null", "", INVALID),
        ("{}", "", INVALID),
        ("[5]", "", INVALID),
        (r#"[{"path": "/q", "value": 1}]"#, "", INVALID),
        (r#"[{"op": "add", "value": 1}]"#, "", INVALID),
        (r#"[{"op": "add", "path": "/q"}]"#, "", INVALID),
        (r#"[{"op": "replace", "path": "/o"}]"#, "", INVALID),
        (r#"[{"op": "add", "path": 5, "value": 1}]"#, "", INVALID),
        (r#"[{"op": "add", "path": ["o"], "value": 1}]"#, "", INVALID),
        (r#"[{"op": "Add", "path": "/q", "value": 1}]"#, "", INVALID),
        (
            r#"[{"op": "test", "path": "/n", "value": null}]"#,
            "",
            INVALID,
        ),
        (
            r#"[{"op": "move", "from": "/n", "path": "/q"}]"#,
            "",
            INVALID,
        ),
        (
            r#"[{"op": "copy", "from": "/n", "path": "/q"}]"#,
            "",
            INVALID,
        ),
        (r#"[{"op": "remove", "path": ""}]"#, "", INVALID),
        (r#"[{"op": "add", "path": "", "value": 5}]"#, "", INVALID),
        (
            r#"[{"op": "replace", "path": "", "value": [1]}]"#,
            "",
            INVALID,
        ),
    ] {
        let patch = parsed(patch);
        becomes(|v| v.apply_patch(&patch), key, want);
    }
    let error = parsed(BASE)
        .apply_patch(&parsed(
            r#"[{"op": "remove", "path": "/n"}, {"op": "remove", "path": "/n"}]"#,
        ))
        .expect_err("it is gone");
    assert_eq!(
        error.to_string(),
        "storage_not_found_error: operation 1: /n does not exist"
    );
}

#[test]
fn the_root_is_an_object_and_stays() {
    let none: [&str; 0] = [];
    for value in ["5", "[1]", "null"] {
        becomes(|v| v.set_path(none, parsed(value)), "", INVALID);
    }
    becomes(|v| v.remove_path(none), "", INVALID);
    let patch = parsed(r#"[{"op": "replace", "path": "", "value": {"b": 2}}]"#);
    let mut value = parsed(BASE);
    value
        .set_path(none, parsed(r#"{"a": 1}"#))
        .expect("an object");
    assert_eq!(value, parsed(r#"{"a": 1}"#));
    value.apply_patch(&patch).expect("an object");
    assert_eq!(value, parsed(r#"{"b": 2}"#));
}

#[test]
fn nothing_nests_deeper_than_a_document_may() {
    let nested = |levels: usize| {
        let (open, close) = (r#"{"k":"#.repeat(levels), "}".repeat(levels));
        parsed(&format!("{open}1{close}"))
    };
    let keys = |count: usize| vec!["k"; count];
    let mut value = empty();
    value.set_path(keys(1000), 1.into()).expect("1,000 levels");
    assert_eq!(value, nested(1000));
    assert_eq!(json::parse(&json::to_json(&value)), Ok(value.clone()));
    let refused = |result: Result<(), ChangeError>| {
        assert_eq!(result.expect_err("too deep").code, ChangeCode::Depth);
    };
    refused(value.set_path(keys(1000), empty()));
    refused(value.set_path(keys(1001), 1.into()));
    refused(value.set_path(std::iter::repeat("k"), 1.into()));
    refused(value.remove_path(std::iter::repeat("k")));
    refused(value.set_path(keys(1), nested(1000)));
    assert_eq!(value, nested(1000));
    let add = |path: String, value: Value| {
        let entries = [
            ("op", "add".into()),
            ("path", path.into()),
            ("value", value),
        ];
        Value::array(vec![Value::object(
            entries.map(|(k, v)| (k.into(), v)).to_vec(),
        )])
    };
    refused(value.apply_patch(&add("/k".repeat(1000), empty())));
    refused(value.apply_patch(&add("/k".repeat(100_000), 1.into())));
    refused(value.apply_patch(&add("/z".into(), nested(1000))));
    value
        .apply_patch(&add("/k".repeat(1000), 2.into()))
        .expect("1,000 levels");
    value.remove_path(keys(1000)).expect("it is there");
    value.remove_path(["k"]).expect("it is there");
    assert_eq!(value, empty());
}

#[test]
fn a_patch_has_a_limit() {
    let one = parsed(r#"{"op": "add", "path": "/a", "value": 1}"#);
    let mut value = empty();
    let mut patch = vec![one; 100_000];
    value
        .apply_patch(&Value::array(patch.clone()))
        .expect("as many as it can have");
    patch.push(patch[0].clone());
    let error = value
        .apply_patch(&Value::array(patch))
        .expect_err("one more");
    assert_eq!(error.code, ChangeCode::Size);
}

/// Returns a patch with this many operations.
fn repeated(count: usize, operation: impl Fn(usize) -> String) -> Value {
    let all: Vec<String> = (0..count).map(operation).collect();
    parsed(&format!("[{}]", all.join(",")))
}

/// Each operation moves a whole list or object. The patch must fail before it
/// takes long, and must not change the value.
#[test]
fn a_patch_that_moves_too_much_is_refused() {
    let items = vec!["1"; 100_000].join(",");
    let entries: Vec<String> = (0..100_000).map(|n| format!(r#""k{n}":1"#)).collect();
    let text = format!(r#"{{"l":[{items}],"o":{{{}}}}}"#, entries.join(","));
    let base = parsed(&text);
    let front = |n| match n % 3 {
        0 => r#"{"op":"add","path":"/l/0","value":2}"#.into(),
        1 => format!(r#"{{"op":"add","path":"/o/a{n}","value":2}}"#),
        _ => r#"{"op":"remove","path":"/l/0"}"#.into(),
    };
    let mut value = base.clone();
    let error = value
        .apply_patch(&repeated(1_100, front))
        .expect_err("it moves too much");
    assert_eq!(error.code, ChangeCode::Size);
    assert_eq!(json::to_json(&value), json::to_json(&base));
    value
        .apply_patch(&repeated(900, front))
        .expect("it moves less");
    // Adding at the end moves nothing.
    let end = |_| r#"{"op":"add","path":"/l/-","value":2}"#.into();
    value
        .apply_patch(&repeated(10_000, end))
        .expect("it moves nothing");
    // Without its deepest item, a list has to look at all items to find its new
    // depth.
    let deep = |n| {
        let value = if n % 2 == 0 { "[[]]" } else { "1" };
        format!(r#"{{"op":"replace","path":"/l/99999","value":{value}}}"#)
    };
    let mut value = base.clone();
    let error = value
        .apply_patch(&repeated(2_100, deep))
        .expect_err("it looks too often");
    assert_eq!(error.code, ChangeCode::Size);
    assert_eq!(value, base);
}

/// A long path takes long to follow, so its length counts too.
#[test]
fn a_patch_with_many_long_paths_is_refused() {
    let mut base = empty();
    base.set_path(vec!["k"; 990], empty()).expect("990 levels");
    let path = "/k".repeat(990);
    let add = |n| format!(r#"{{"op":"add","path":"{path}/a{n}","value":1}}"#);
    let mut value = base.clone();
    let error = value
        .apply_patch(&repeated(3_200, add))
        .expect_err("the paths are too long together");
    assert_eq!(error.code, ChangeCode::Size);
    assert_eq!(json::to_json(&value), json::to_json(&base));
    value
        .apply_patch(&repeated(3_000, add))
        .expect("they are shorter");
}

#[test]
fn an_error_is_short_whatever_the_path() {
    let long = "~/\u{e9}".repeat(30_000);
    let path = || (0..1000).map(|_| Value::from(long.as_str()));
    let mut value = parsed(r#"{"a": 1}"#);
    let inner = Value::array(vec![Value::from(long.as_str()); 100]);
    let pointer = format!("/{}", "x".repeat(1_000_000));
    let deep = format!("/a{}", "/b".repeat(5_000_000));
    let patch = |op: &str, path: &str| {
        let entries = [
            ("op", op.into()),
            ("path", path.into()),
            ("value", 1.into()),
        ];
        let fields = entries.map(|(k, v): (&str, Value)| (k.into(), v));
        Value::array(vec![Value::object(fields.to_vec())])
    };
    for result in [
        value.remove_path(path()),
        value.set_path(
            [Value::from("a")].into_iter().chain(path().take(9)),
            1.into(),
        ),
        value.set_path([inner.clone()], 1.into()),
        value.remove_path([inner.clone()]),
        value.set_path([Value::from("b"), inner], 1.into()),
        value.apply_patch(&patch("remove", &pointer)),
        value.apply_patch(&patch(&pointer, "/a")),
        value.apply_patch(&patch("remove", &deep)),
    ] {
        let message = result.expect_err("it is refused").to_string();
        assert!(message.len() < 800, "{} bytes", message.len());
    }
    assert_eq!(value, parsed(r#"{"a": 1}"#));
}

/// Generates numbers. The same seed gives the same numbers.
struct Draws(u32);

impl Draws {
    fn below(&mut self, most: usize) -> usize {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (self.0 >> 16) as usize % most
    }

    fn value(&mut self, depth: usize) -> Value {
        let count = self.below(5);
        match self.below(if depth == 0 { 4 } else { 8 }) {
            0 => Value::null(),
            1 => Value::from(i64::try_from(self.below(100)).expect("a small number")),
            2 => parsed(["1.50", "1e3", "12345678901234567890"][self.below(3)]),
            3 => "a text".into(),
            4 | 5 => Value::array((0..count).map(|_| self.value(depth - 1)).collect()),
            _ => {
                let entry = |_| (self.key(), self.value(depth - 1));
                Value::object((0..count).map(entry).collect())
            }
        }
    }

    fn key(&mut self) -> Value {
        ["a", "b", "0", "1", "x/y", "x~y", ""][self.below(7)].into()
    }

    /// Returns an operation whose path usually exists.
    fn operation(&mut self, value: &Value) -> Value {
        let (mut at, mut path) = (value, String::new());
        while self.below(5) > 0 {
            let key = match (at.items(), at.entries()) {
                (Some(items), _) if !items.is_empty() => self.below(items.len()).to_string(),
                (_, Some(mut entries)) if entries.len() > 0 => {
                    let place = self.below(entries.len());
                    let key = entries.nth(place).and_then(|(key, _)| key.as_str());
                    key.expect("a string").to_owned()
                }
                _ => break,
            };
            path = path + "/" + &key.replace('~', "~0").replace('/', "~1");
            at = match at.items() {
                Some(items) => &items[key.parse::<usize>().expect("an index")],
                None => at.get_str(&key).expect("the key is there"),
            };
        }
        if path.is_empty() || self.below(3) == 0 {
            path += ["/a", "/new", "/-", "/2"][self.below(4)];
        }
        let op = ["add", "add", "replace", "remove"][self.below(4)];
        Value::object(vec![
            ("op".into(), op.into()),
            ("path".into(), path.into()),
            ("value".into(), self.value(2)),
        ])
    }
}

/// The built-in function `json.patch` is a separate implementation, which is
/// tested with OPA's cases and recorded results.
#[test]
fn made_up_patches_do_what_json_patch_does() {
    let engine = Engine::load(&[]).expect("no modules is a policy");
    let query = engine
        .query("x = json.patch(input.value, input.patch)")
        .expect("the query loads");
    let mut draws = Draws(7);
    let (mut done, mut refused) = (0, 0);
    for _ in 0..3_000 {
        let mut value = Value::object((0..4).map(|_| (draws.key(), draws.value(3))).collect());
        for _ in 0..6 {
            let count = 1 + draws.below(2);
            let patch = Value::array((0..count).map(|_| draws.operation(&value)).collect());
            // Only `apply_patch` refuses a path with an empty key at an end.
            let ends = |one: &Value| {
                let path = one.get_str("path").and_then(Value::as_str);
                path.is_some_and(|path| path.starts_with("//") || path.ends_with('/'))
            };
            if patch.items().unwrap_or_default().iter().any(ends) {
                continue;
            }
            let fields = [("value", value.clone()), ("patch", patch.clone())];
            let input = Value::object(fields.map(|(k, v)| (k.into(), v)).to_vec());
            let results = engine.eval(&query, &empty(), Some(&input), &Options::default());
            let want = results
                .expect("it evaluates")
                .first()
                .map(|r| r["x"].clone());
            drop(input);
            let kept = (draws.below(2) == 0).then(|| (value.clone(), json::to_json(&value)));
            let result = value.apply_patch(&patch);
            assert_eq!(result.is_ok(), want.is_some(), "{patch} {result:?}");
            if let Some((kept, text)) = kept {
                assert_eq!(json::to_json(&kept), text);
            }
            let Some(want) = want else {
                refused += 1;
                continue;
            };
            done += 1;
            assert_eq!(value.to_string(), want.to_string(), "{patch}");
            let fresh = parsed(&json::to_json(&value));
            assert_eq!(value.to_string(), fresh.to_string());
        }
    }
    assert!(done > 5_000 && refused > 2_000, "{done} {refused}");
}

const POLICY: &str = r#"
package t

roles := [b.role | some b in data.bindings; b.user == input.user]
late := [i | some i; data.bindings[i].role == input.role]
member if input.user in data.names
part := [k | some k; data.users[k].team == input.team]
one := data.users[input.user].team
sizes := [count(data.bindings), count(data.users), count(data.names)]
text := json.marshal([data.bindings, data.users, data.names])
sum := {u: n | some u, _ in data.users; n := count([1 | some b in data.bindings; b.user == u])}
"#;

/// Changes data many times, and compares the results of a policy with those for
/// the same data parsed again. The changed data keeps the lookup tables of its
/// unchanged parts.
#[test]
fn changed_data_gives_what_parsed_data_gives() {
    let engine = Engine::load(&[("t.rego", POLICY)]).expect("the policy loads");
    let names = [
        "roles", "late", "member", "part", "one", "sizes", "text", "sum",
    ];
    let queries = names.map(|name| {
        let query = format!("data.t.{name} = x");
        engine.query(&query).expect("the query loads")
    });
    let ask = |data: &Value, input: &Value, plain: bool| {
        let options = Options::default().with_plain(plain);
        let each = queries.iter().map(|query| {
            let results = engine.eval(query, data, Some(input), &options);
            results.expect("it evaluates")
        });
        each.collect::<Vec<_>>()
    };
    let mut draws = Draws(11);
    let list = |entry: &dyn Fn(usize) -> String| (0..60).map(entry).collect::<Vec<_>>().join(", ");
    let bindings = list(&|n| format!(r#"{{"user": "u{}", "role": "r{}"}}"#, n % 9, n % 5));
    let users = list(&|n| format!(r#""u{n}": {{"team": "t{}"}}"#, n % 4));
    let members = list(&|n| format!(r#""u{n}""#));
    let text =
        format!(r#"{{"bindings": [{bindings}], "users": {{{users}}}, "names": [{members}]}}"#);
    let mut data = parsed(&text);
    let mut tables = 0;
    for round in 0..150 {
        let mut input = Vec::new();
        for (name, letter) in [("user", 'u'), ("role", 'r'), ("team", 't')] {
            input.push((name.into(), format!("{letter}{}", draws.below(9)).into()));
        }
        let input = Value::object(input);
        // Repeated often enough that the engine builds the lookup tables.
        for _ in 0..9 {
            ask(&data, &input, false);
        }
        tables += usize::from(data.lookup_bytes() > 1_000);
        let kept = (round % 2 == 0).then(|| (data.clone(), ask(&data, &input, true)));
        let (n, user) = (draws.below(50), format!("u{}", draws.below(9)));
        let user = user.as_str();
        match draws.below(6) {
            0 => data.set_path(["users", user, "team"], "t1".into()),
            1 => data.set_path(["bindings", &n.to_string(), "user"], user.into()),
            2 => data.set_path(["users", &format!("new{n}"), "team"], "t2".into()),
            3 => data.remove_path(["names", &n.to_string()]).and_then(|()| {
                let patch = format!(r#"[{{"op": "add", "path": "/names/0", "value": "{user}"}}]"#);
                data.apply_patch(&parsed(&patch))
            }),
            4 => data.apply_patch(&parsed(&format!(
                r#"[{{"op": "remove", "path": "/bindings/{n}"}},
                    {{"op": "add", "path": "/bindings/{n}", "value": {{"user": "{user}"}}}},
                    {{"op": "add", "path": "/bindings/-", "value": {{"role": "r1"}}}}]"#
            ))),
            _ => data.apply_patch(&parsed(&format!(
                r#"[{{"op": "replace", "path": "/names/{n}", "value": "{user}"}}]"#
            ))),
        }
        .expect("the path exists");
        let fresh = parsed(&json::to_json(&data));
        assert_eq!(data, fresh);
        let want = ask(&fresh, &input, true);
        for _ in 0..10 {
            assert_eq!(ask(&data, &input, false), want);
        }
        if let Some((kept, before)) = kept {
            assert_eq!(ask(&kept, &input, false), before);
        }
    }
    assert!(tables > 100, "{tables}");
}

#[test]
fn the_tables_of_what_did_not_change_stay() {
    let engine = Engine::load(&[("t.rego", POLICY)]).expect("the policy loads");
    let entries = |n: usize| format!(r#"{{"user": "u{n}", "role": "r"}}"#);
    let bindings: Vec<String> = (0..200).map(entries).collect();
    let text = format!(
        r#"{{"bindings": [{}], "users": {{"a": {{"team": "x"}}}}, "names": []}}"#,
        bindings.join(", ")
    );
    let mut data = parsed(&text);
    let query = engine.query("data.t.roles = x").expect("the query loads");
    let input = parsed(r#"{"user": "u7"}"#);
    let ask = |data: &Value| {
        let results = engine.eval(&query, data, Some(&input), &Options::default());
        results.expect("it evaluates")[0]["x"].to_string()
    };
    for _ in 0..20 {
        ask(&data);
    }
    let bytes = data.lookup_bytes();
    assert!(bytes > 1_000, "{bytes}");
    // One change happens in place, and one in a copy.
    data.set_path(["users", "a", "team"], "y".into())
        .expect("it is there");
    assert_eq!(data.lookup_bytes(), bytes);
    let old = data.clone();
    data.set_path(["users", "b", "team"], "z".into())
        .expect("a new user");
    assert_eq!(data.lookup_bytes(), bytes);
    // The table of a list also depends on the values inside its members.
    data.set_path(["bindings", "7", "role"], "new".into())
        .expect("it is there");
    assert_eq!(data.lookup_bytes(), 0);
    assert_eq!(old.lookup_bytes(), bytes);
    assert_eq!(
        (ask(&old), ask(&data)),
        (r#"["r"]"#.into(), r#"["new"]"#.into())
    );
}

#[test]
fn readers_keep_their_data_while_it_is_replaced() {
    let engine = Engine::load(&[("t.rego", "package t\np := [data.a.n, data.b.n]")])
        .expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let current = RwLock::new(parsed(r#"{"a": {"n": 0}, "b": {"n": 0}}"#));
    let read = || current.read().expect("no thread panics").clone();
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..500 {
                    let data = read();
                    let results = engine.eval(&query, &data, None, &Options::default());
                    let both = results.expect("it evaluates")[0]["x"].clone();
                    let items = both.items().expect("an array");
                    assert_eq!(items[0], items[1]);
                }
            });
        }
        for n in 1..500 {
            let mut next = read();
            next.set_path(["a", "n"], n.into()).expect("it is there");
            next.set_path(["b", "n"], n.into()).expect("it is there");
            *current.write().expect("no thread panics") = next;
        }
    });
}
