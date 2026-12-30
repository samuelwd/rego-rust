//! Rule heads: fixed keys beside variable keys, sets, objects, defaults,
//! `else`, data beside rules, and a package below a rule. The questions read
//! them by path, by variable, as a whole, and under `with`.

use super::{Case, ask};
use crate::calls::Draw;

const DATA: &[&str] = &[
    "{}",
    r#"{"t": {"d2": {"a": 1}}, "o": {"a": {"b": 1}, "1": [5, 6]}, "ks": ["a", "b"]}"#,
    r#"{"ks": ["a", "c"], "t": {"zz": {"a": 1}}}"#,
    r#"{"ks": [], "o": {}}"#,
];
const INPUT: &[&str] = &[
    "{}",
    r#"{"k": "a", "v": true, "ks": ["a", "b"], "n": 1}"#,
    r#"{"k": "b", "v": false, "ks": ["c"], "n": 2}"#,
    r#"{"k": "zz", "ks": ["a", "a", "1"], "v": 1, "n": "1"}"#,
    r#"{"ks": []}"#,
    r#"{"k": 1, "ks": [1, "a"], "v": {"a": 1}}"#,
];
/// Bodies that give `k` its values, if there are any.
const LOOPS: &[&str] = &[
    "some k in input.ks",
    "some k in data.ks",
    "k := input.k",
    r#"k := ["a", "b", "c"][_]"#,
    "some i, k in input.ks",
    "k := input.ks[_]",
    r#"some k in ["a"]"#,
    "some k in []",
    r#"k := "b"; input.v"#,
];
const CONDITIONS: &[&str] = &[
    "input.v",
    "input.zz",
    "true",
    r#"input.k == "a""#,
    "input.n == 1",
    "not input.v",
    "data.ks[0]",
    "count(input.ks) > 0",
    "data.o.a",
    r#"startswith(input.k, "a")"#,
];
const VALUES: &[&str] = &[
    "1",
    "2",
    "true",
    "false",
    r#""v""#,
    "{}",
    "[]",
    r#"{"a": 1}"#,
    r#"{"a": {"b": 2}}"#,
    "input.v",
    "input.k",
    "data.o",
    "k",
    "k",
    "k",
    "k",
];
const WITH: &[&str] = &[
    r#" with input.k as "a""#,
    " with input as {}",
    r#" with input.ks as ["a"]"#,
    " with input.ks as []",
    r#" with data.ks as ["c"]"#,
    r#" with data.o as {"a": 1}"#,
    " with input.v as true",
    r#" with data.t.u as {"a": {"b": 9}}"#,
    r#" with data.t.w as {"a": {"b": 9}}"#,
    " with data.t.u as 7",
];

fn fixed(draw: &mut Draw) -> &'static str {
    match draw.below(12) {
        0 => r#"["1"]"#,
        1 => r#"["x y"]"#,
        _ => draw.of(&[".a", ".b", ".c"]),
    }
}

/// The properties that the rules of a policy share.
struct Rules {
    /// Whether the rules are sets. Rules of one name must usually all be sets,
    /// or all not be.
    sets: bool,
    /// Whether rules may have a variable in their name.
    open: bool,
    /// The names without a variable. A name that continues another one is a
    /// conflict, so most rules avoid it.
    fixed: Vec<String>,
}

fn rule(name: &str, draw: &mut Draw, rules: &mut Rules) -> String {
    let open = rules.open && draw.chance(50);
    let mut depth = draw.below(8).saturating_sub(1).div_ceil(2);
    if open && depth == 0 && draw.chance(70) {
        depth = 1;
    }
    let mut keys: Vec<&str> = Vec::new();
    for _ in 0..depth {
        keys.push(match draw.below(8) {
            0..4 if open => "[k]",
            4 if open => "[input.k]",
            _ => fixed(draw),
        });
    }
    if open && depth > 0 && !keys.contains(&"[k]") && draw.chance(70) {
        keys[draw.below(depth)] = "[k]";
    }
    let mut head = format!("{name}{}", keys.concat());
    if !open {
        let below = |one: &str, other: &str| one != other && one.starts_with(other);
        let other = |known: &&String| below(known, &head) || below(&head, known);
        if let Some(known) = rules.fixed.iter().find(other)
            && draw.chance(95)
        {
            head.clone_from(known);
        }
        rules.fixed.push(head.clone());
    }
    let mut body = draw.of(if open { LOOPS } else { CONDITIONS }).to_owned();
    if draw.chance(30) {
        body = format!("{body}; {}", draw.of(CONDITIONS));
    }
    let values = &VALUES[..VALUES.len() - if open { 0 } else { 4 }];
    let value = draw.of(values);
    if rules.sets || draw.chance(2) {
        return format!("{head} contains {value} if {{ {body} }}");
    }
    if !open && draw.chance(30) {
        let value = draw.of(&["1", "true", "{}", "false", "[]"]);
        return format!("default {head} := {value}");
    }
    if !open && draw.chance(12) {
        return format!("{head} := {value}");
    }
    // No rule has an `else` if one of the rules may have a variable in its
    // name.
    let other = if !rules.open && draw.chance(20) {
        draw.of(&[" else := 3", " else := false", r#" else := {"a": 1}"#])
    } else {
        ""
    };
    if draw.chance(10) {
        return format!("{head} if {{ {body} }}{other}");
    }
    format!("{head} := {value} if {{ {body} }}{other}")
}

fn reference(name: &str, draw: &mut Draw) -> String {
    let mut out = name.to_owned();
    for _ in 0..draw.below(8).div_ceil(2).min(3) {
        out += match draw.below(20) {
            0..3 => "[input.k]",
            3..6 => "[_]",
            6 => r#"["zz"]"#,
            7 => "[1]",
            _ => fixed(draw),
        };
    }
    out
}

fn question(at: usize, names: &[String], draw: &mut Draw) -> String {
    let mut a_reference = || {
        let name = &names[draw.below(names.len())];
        reference(name, draw)
    };
    let (one, other) = (a_reference(), a_reference());
    let with = if draw.chance(20) { draw.of(WITH) } else { "" };
    let plain = one.replace("[_]", ".a");
    match draw.below(13) {
        0 => format!("q{at} := x if {{ x := {one}{with} }}"),
        1 => format!("q{at} if {{ {one}{with} }}"),
        2 => format!("q{at} if {{ not {plain}{with} }}"),
        3 => format!("q{at} := [y | y := {one}{with}]"),
        4 => format!("q{at} := {{[k, y] | y := {plain}[k]{with}}}"),
        5 => format!("q{at} := x if {{ x := count({one}){with} }}"),
        6 => format!("q{at} := x if {{ x := object.keys({one}){with} }}"),
        7 => format!("q{at} := [y | some y in {one}{with}]"),
        8 => format!("q{at} := [[k, y] | some k, y in {one}{with}]"),
        9 => format!("q{at} := {{y | walk({one}, [_, y])}}"),
        10 => format!("q{at} if {{ {one} == {other} }}"),
        11 => format!(r#"q{at} := x if {{ x := object.get({one}, "a", "none") }}"#),
        _ => format!("q{at} := x if {{ x := [{one}, {other}] }}"),
    }
}

pub fn case(draw: &mut Draw) -> Case {
    let mut rules = Rules {
        sets: draw.chance(40),
        open: draw.chance(85),
        fixed: Vec::new(),
    };
    let count = 1 + draw.below(3) / 2;
    let names = draw.some_of(&["u", "w", "s"], count);
    let mut lines = vec!["package t".to_owned()];
    for name in &names {
        rules.fixed.clear();
        for _ in 0..1 + draw.below(5) {
            lines.push(rule(name, draw, &mut rules));
        }
    }
    let mut asked: Vec<String> = names.iter().map(|name| format!("data.t.{name}")).collect();
    let mut read = asked.clone();
    // Questions in a package of their own may read all of `t`.
    let apart = draw.chance(50);
    if apart {
        read.push("data.t".into());
    } else {
        read.extend(names.iter().map(|name| (*name).to_owned()));
    }
    let mut modules = Vec::new();
    if draw.chance(35) {
        let path = draw.of(&["t.d", "t.s", "t.u", "t.w", "t.d.a", "t.q"]);
        let mut below = vec![format!("package {path}")];
        rules.fixed.clear();
        for _ in 0..1 + draw.below(3) {
            let name = draw.of(&["a", "b", "c"]);
            below.push(rule(name, draw, &mut rules));
        }
        modules.push(below.join("\n") + "\n");
        read.push(format!("data.{path}"));
        asked.push(format!("data.{path}"));
    }
    let questions: Vec<String> = (0..4).map(|at| question(at, &read, draw)).collect();
    ask(questions, apart, &mut lines, &mut asked, &mut modules);
    Case {
        modules,
        data: draw.of(DATA),
        input: draw.of(INPUT),
        asked,
    }
}
