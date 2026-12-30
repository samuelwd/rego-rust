//! Tests which keys a reference finds in the original data, and in data that a
//! `with` replaces. The expected results are those of OPA 1.22.2.

use crate::{agree, evaluated};
use rego_rust::{Engine, Options, json};

const RULES: &str = r#"
clash := 1 if input.one
clash := 2 if input.one
"#;

const DATA: &str = r#"{
    "b": {"a": {"7": {"c": true}, "1.0": "text"}},
    "l": [{"blocked": {"7": true}}, {"blocked": {}}],
    "arr": [{"z": true}, {"z": 2}],
    "deep": [[["x", "y"]]],
    "o": {"1": {"x": "old"}, "b": {"y": 2, "z": {"k": 1}}, "c": 3}
}"#;

const INPUT: &str = r#"{
    "one": true, "id": 7, "k": "0", "ks": ["0", "1", 1], "us": [1, 7], "g": "a",
    "f": 1.0, "n": 1, "t": "7", "b": [10, 20, 30]
}"#;

#[test]
fn a_number_finds_a_text_key_wherever_it_comes_in_the_reference() {
    agree(
        RULES,
        DATA,
        INPUT,
        &[
            ("p := x if x := data.b.a[7].c", "true"),
            ("p := x if x := data.b.a[input.id].c", "true"),
            ("p := x if x := data.b[_][input.id].c", "true"),
            ("p := [g | some g; data.b[g][input.id]]", "[\"a\"]"),
            ("p := [g | some g; data.b[g][7].c == true]", "[\"a\"]"),
            ("p if { some u in input.us; data.b[_][u].c }", "true"),
            ("p := [i | data.l[i].blocked[input.id]]", "[0]"),
            ("p := [i | data.l[i].blocked[7] == true]", "[0]"),
            ("p if every g, _ in data.b { data.b[g][input.id] }", "true"),
            (
                "p if { some g, _ in data.b; not data.b[g][input.id] }",
                "undefined",
            ),
            ("p := data.b.a[input.f]", "\"text\""),
            ("p := [x | x := data[_].a[7].c]", "[true]"),
            // A value that was assigned to a variable or passed to a function
            // isn't original data, so a number doesn't find a string key in it.
            ("p if { x := data.b.a; x[7] }", "undefined"),
            ("p if { x := data.b.a; x[_].c; x[input.id] }", "undefined"),
            ("p if { some x in data.b; x[input.id] }", "undefined"),
            ("f(x) if x[7]\np if f(data.b.a)", "undefined"),
            ("p := object.get(data.b.a, 7, 0)", "0"),
            // A loop returns the key as it is in the data.
            ("p := [k | some k; data.b.a[k].c; k == 7]", "[]"),
        ],
    );
}

#[test]
fn a_text_finds_an_item_of_an_array() {
    agree(
        RULES,
        DATA,
        INPUT,
        &[
            ("p := data.arr[input.k].z", "true"),
            ("p := data.arr[\"00\"].z", "true"),
            ("p := data.arr[\"+1\"].z", "2"),
            ("p := data.arr[\"01\"].z", "2"),
            ("p := data.arr[\"-0\"].z", "true"),
            ("p := data.arr[\"1.0\"].z", "2"),
            ("p := data.arr[\".\"].z", "true"),
            ("p := data.arr[\"1e0\"].z", "undefined"),
            ("p := data.arr[\"-1\"].z", "undefined"),
            ("p := data.arr[\"\"].z", "undefined"),
            ("p := data.arr[\"2\"].z", "undefined"),
            ("p := data.arr[1.00].z", "2"),
            ("p := data.arr[1e0].z", "undefined"),
            (
                "p := [z | some k in input.ks; z := data.arr[k].z]",
                "[true, 2, 2]",
            ),
            ("p := [z | z := data[_][\"0\"].z]", "[true]"),
            ("p := [x | x := data.deep[_][\"0\"][input.n]]", "[\"y\"]"),
            ("p if not data.arr[input.k]", "undefined"),
            // In the input, and in values assigned to variables, a string
            // doesn't find an item of an array.
            ("p := input.b[\"1\"]", "undefined"),
            ("p if { x := data.arr; x[input.k] }", "undefined"),
        ],
    );
}

#[test]
fn a_place_in_an_array_goes_by_how_the_number_is_written() {
    agree(
        RULES,
        DATA,
        INPUT,
        &[
            ("p := input.b[1]", "20"),
            ("p := input.b[1.0]", "20"),
            ("p := input.b[input.f]", "20"),
            ("p := input.b[1e0]", "undefined"),
            ("p := input.b[1.5]", "undefined"),
            ("p := input.b[-1]", "undefined"),
            ("p := [x | some i; x := input.b[i]; i == 1e0]", "[20]"),
            // A set returns the key as the reference writes it.
            ("p := {1, 2}[1.0]", "1.0"),
            ("p := {1.0, 2}[1]", "1"),
        ],
    );
}

#[test]
fn what_a_with_puts_in_the_data_has_keys_of_its_own() {
    agree(
        RULES,
        DATA,
        INPUT,
        &[
            (
                "p if data.b[_][input.id] with data.b as {\"q\": {\"7\": true}}",
                "undefined",
            ),
            (
                "p if data.b[_][input.t] with data.b as {\"q\": {\"7\": true}}",
                "true",
            ),
            ("p if data.b.a[input.id] with data.b.q as 1", "true"),
            // Only `data.o["1"]` was replaced, and no other place.
            (
                "p := x if x := data.o[input.n].x with data.o[\"1\"] as {\"x\": \"new\"}",
                "\"old\"",
            ),
            (
                "p := x if x := data.o[\"1\"].x with data.o[\"1\"] as {\"x\": \"new\"}",
                "\"new\"",
            ),
            (
                "p := x if x := [x | x := data.o[_].x] with data.o[\"1\"] as {\"x\": \"new\"}",
                "[\"new\"]",
            ),
            (
                "p := x if x := data.arr[\"1\"].z with data.arr[\"0\"] as 5",
                "2",
            ),
            (
                "p := x if x := data.arr with data.arr[\"0\"] as 5",
                "{\"0\": 5}",
            ),
            // The replacement is merged into an object if the reference reads
            // the whole object, but not if it reads the replaced place itself.
            (
                "p := x if x := data.o with data.o.b.z as {\"m\": 1}",
                "{\"1\": {\"x\": \"old\"}, \"b\": {\"y\": 2, \"z\": {\"k\": 1, \"m\": 1}}, \"c\": 3}",
            ),
            (
                "p := x if x := data.o.b.z with data.o.b.z as {\"m\": 1}",
                "{\"m\": 1}",
            ),
            (
                "p := x if x := [k | data.o.b.z[k]] with data.o.b.z as {\"m\": 1}",
                "[\"m\"]",
            ),
            (
                "p := x if x := [k | data.o.b[_][k]] with data.o.b.z as {\"m\": 1}",
                "[\"m\"]",
            ),
        ],
    );
}

#[test]
fn a_table_is_made_for_the_steps_it_is_asked_for() {
    // The rules read the same lists, once through a path of the reference and
    // once through a variable. Only the first way finds string keys with
    // numbers, and items of an array with strings.
    let policy = r#"
        package t
        times := numbers.range(1, 30)
        ref := count([1 | some t in times; data.l[_].by[7] == t])
        text := count([1 | some t in times; data.l[i][input.k] == t; i >= 0])
        var := count([1 | some t in times; some x in data.l; x.by[7] == t])
        place := count([1 | some t in times; data.l[_].in["0"] == t])
        none := count([1 | some t in times; some x in data.l; x.in["0"] == t])
        late := count([1 | some t in times; data.l[_].by[7] == one])
        one := 1 if input.k
    "#;
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let items: Vec<String> = (0..60)
        .map(|n| format!(r#"{{"by": {{"7": {n}}}, "in": [{n}], "0": {n}}}"#))
        .collect();
    let data = json::parse(&format!(r#"{{"l": [{}]}}"#, items.join(", "))).expect("JSON");
    let input = json::parse(r#"{"k": 0}"#).expect("JSON");
    for plain in [true, false, false] {
        let options = Options::default().with_plain(plain);
        let ask = |rule: &str| evaluated(&engine, rule, &data, Some(&input), &options);
        assert_eq!(ask("ref"), "30");
        assert_eq!(ask("text"), "30");
        assert_eq!(ask("var"), "0");
        assert_eq!(ask("place"), "30");
        assert_eq!(ask("none"), "0");
        assert_eq!(ask("late"), "30");
    }
    assert!(data.lookup_bytes() > 0);
}

/// Of members that are equal, a set keeps the first in OPA's order of terms:
/// constants, then variables, references, and calls. Local variables are in the
/// order of their declarations, whatever their names are.
#[test]
fn a_set_keeps_the_member_that_opa_puts_first() {
    agree(
        "u := json.unmarshal(\"1.0\")\n\nv := json.unmarshal(\"1e0\")",
        "{}",
        r#"{"x": 1.0}"#,
        &[
            ("p := {json.unmarshal(\"1.0\"), 1}", "{1}"),
            ("p := {1, json.unmarshal(\"1.0\")}", "{1}"),
            ("p := {u, 1}", "{1}"),
            ("p := {v, u}", "{1.0}"),
            (
                "p := {json.unmarshal(\"1e0\"), json.unmarshal(\"1.0\")}",
                "{1.0}",
            ),
            ("p := {[u], [1]}", "{[1]}"),
            ("p := {input.x, 1, u}", "{1}"),
            (
                "p := x if { y := json.unmarshal(\"1.0\"); x := {y, 1} }",
                "{1}",
            ),
            (
                "p := x if { y := json.unmarshal(\"1.0\"); z := json.unmarshal(\"1e0\"); x := {z, y} }",
                "{1.0}",
            ),
            (
                "p := x if { z := json.unmarshal(\"1e0\"); y := json.unmarshal(\"1.0\"); x := {y, z} }",
                "{1e0}",
            ),
        ],
    );
}

/// `[1.0]` finds an item of an array and `[1e0]` doesn't, although the numbers
/// are equal. Neither the rule index nor a list's lookup tables may treat them
/// as the same key.
#[test]
fn keys_that_are_equal_numbers_are_places_of_their_own() {
    let row = r#"{"t": ["a", "b"], "o": {"1": "b"}}"#;
    let data = format!(r#"{{"rows": [{}]}}"#, vec![row; 40].join(", "));
    agree(
        "one := count([1 | some _ in numbers.range(1, 50); some r in data.rows; r.t[1.0] == input.x])\n\nnone := count([1 | some _ in numbers.range(1, 50); some r in data.rows; r.t[1e0] == input.x])",
        &data,
        r#"{"x": "b", "l": ["a", "b"], "i": 1e0}"#,
        &[
            (
                "p contains 1 if input.l[1e0] == \"a\"\np contains 2 if input.l[1e0] == \"b\"\np contains 3 if input.l[1e0] == \"c\"\np contains 4 if input.l[1.0] == \"b\"\np contains 5 if input.l[1.0] == \"c\"",
                "{4}",
            ),
            (
                "p contains 1 if input.l[1.0] == \"a\"\np contains 2 if input.l[1] == \"b\"\np contains 3 if input.l[1e0] == \"b\"\np contains 4 if input.l[1.0] == \"b\"",
                "{2, 4}",
            ),
            ("p := [x | walk(input.l, [[1.0], x])]", "[\"b\"]"),
            ("p := [x | walk(input.l, [[1e0], x])]", "[]"),
            ("p := [i | walk([[1, 2], [3, 4]], [[i, i], _])]", "[0, 1]"),
            ("p := [x | walk(data.rows[0], [[\"t\", input.i], x])]", "[]"),
            ("p := {input.l[1.0], input.l[1e0]}", "{\"b\"}"),
            ("p := [one, none]", "[2000, 0]"),
            ("p := [none, one]", "[0, 2000]"),
        ],
    );
}

#[test]
fn a_patch_replaces_nothing_in_a_member_of_a_set() {
    for (call, want) in [
        (
            r#"{{"a": 1}}, [{"op": "replace", "path": [{"a": 1}, "a"], "value": 9}]"#,
            "undefined",
        ),
        (
            r#"{{"a": 1}}, [{"op": "add", "path": [{"a": 1}, "a"], "value": 9}]"#,
            r#"{{"a": 9}}"#,
        ),
        (
            r#"{{"a": 1}}, [{"op": "remove", "path": [{"a": 1}, "a"]}]"#,
            "{{}}",
        ),
        (
            r#"[{[1]}], [{"op": "replace", "path": [0, [1], 0], "value": 2}]"#,
            "undefined",
        ),
        // The whole document is removed and then added again.
        (
            r#"{"a": 1}, [{"op": "remove", "path": ""}, {"op": "add", "path": "", "value": 2}]"#,
            "2",
        ),
        (
            r#"{"a": 1}, [{"op": "remove", "path": ""}, {"op": "add", "path": "/b", "value": 2}]"#,
            "undefined",
        ),
        (r#"{"a": 1}, [{"op": "remove", "path": ""}]"#, "undefined"),
        (
            r#"{"a": 1}, [{"op": "move", "from": "", "path": ""}]"#,
            r#"{"a": 1}"#,
        ),
    ] {
        assert_eq!(
            crate::p(&format!("p := json.patch({call})")),
            want,
            "{call}"
        );
    }
}

#[test]
fn a_text_that_is_no_uuid_has_no_value_and_no_error() {
    let strict = rego_rust::Options::default().with_strict(true);
    let ask =
        |call: &str| crate::answers(&format!("p := uuid.parse({call})"), r#"{"n": 1}"#, &strict);
    assert_eq!(
        ask("\"not-valid\"").expect("no error"),
        Vec::<String>::new()
    );
    assert!(ask("input.n").is_err());
}
