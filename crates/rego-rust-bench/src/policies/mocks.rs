//! Uses of `with` that replace a function: with a rule or a package that reads
//! something that the same `with` changes, with another function, or with a
//! fixed value.
//!
//! Each rule and function reads only the ones before it. A document that
//! replaces a function comes before the function too, so it can't depend on the
//! function. A function that replaces another one only has to come before the
//! rule with the `with`. A function is never called only for its truth, as a
//! statement or after a `not`.

use super::Case;
use crate::calls::Draw;

/// Built-in functions that a rule or function may replace, with a call of each.
/// They take one argument, as the made-up functions do. Our engine always
/// refuses a replacement with another number of arguments, but OPA refuses it
/// only where OPA finds the call. The built-in functions come before every rule
/// of the policy except the first two.
const BUILTINS: &[(&str, &str)] = &[
    ("json.marshal", "json.marshal(input.id)"),
    ("type_name", "type_name(input.id)"),
    ("is_number", "is_number(input.id)"),
    ("json.unmarshal", r#"json.unmarshal("[1]")"#),
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Rule,
    Package,
    Function,
    Builtin(&'static str),
}

struct Policy {
    /// The names in order. Each may read only the ones before it.
    names: Vec<(&'static str, Kind)>,
    lines: Vec<String>,
}

impl Policy {
    /// Returns one of the first `below` names whose kind is wanted.
    fn pick(
        &self,
        below: usize,
        draw: &mut Draw,
        wanted: impl Fn(Kind) -> bool,
    ) -> Option<(usize, &'static str, Kind)> {
        let all = self.names[..below].iter().enumerate();
        let all: Vec<_> = all.filter(|(_, (_, kind))| wanted(*kind)).collect();
        if all.is_empty() {
            return None;
        }
        let (at, (name, kind)) = all[draw.below(all.len())];
        Some((at, name, *kind))
    }

    /// Returns a term that a rule or function after the first `below` names may
    /// read.
    fn term(&self, below: usize, draw: &mut Draw) -> String {
        let called = |kind| matches!(kind, Kind::Function | Kind::Builtin(_));
        match draw.below(12) {
            0 => draw.of(&["1", "2", "false"]).into(),
            1 | 2 => draw.of(&["input.id", "input.k", "data.d"]).into(),
            3 | 4 => {
                let rule = self.pick(below, draw, |kind| !called(kind));
                rule.map_or("input.id".into(), |(_, name, _)| name.to_owned())
            }
            5 => {
                let (one, other) = (self.term(below, draw), self.term(below, draw));
                format!("[{one}, {other}]")
            }
            _ => match self.pick(below, draw, called) {
                Some((_, _, Kind::Builtin(call))) => call.into(),
                Some((_, name, _)) => format!("{name}({})", draw.of(&["1", "2", "input.id"])),
                None => "input.id".into(),
            },
        }
    }

    /// Returns the replacement for a function.
    fn replacement(&self, function: usize, below: usize, draw: &mut Draw) -> String {
        let document = |kind| matches!(kind, Kind::Rule | Kind::Package);
        let rule = self.pick(function, draw, document);
        let rule = rule.map_or("input.k", |(_, name, _)| name);
        match draw.below(12) {
            0..7 => rule.into(),
            7 if rule.starts_with("input") => rule.into(),
            7 => format!("data.t.{rule}"),
            8 => format!("[{rule}][0]"),
            9 => draw.of(&["7", "input.id", "data.d", "o.a", "false"]).into(),
            _ => match self.pick(below, draw, |kind| kind == Kind::Function) {
                Some((at, name, _)) if at != function => name.into(),
                _ => rule.into(),
            },
        }
    }

    fn withs(&self, below: usize, draw: &mut Draw) -> String {
        let mut out = String::new();
        for _ in 0..draw.below(4) {
            let called = |kind| matches!(kind, Kind::Function | Kind::Builtin(_));
            out += &match (draw.below(8), self.pick(below, draw, called)) {
                (0, _) => format!(
                    r#" with input as {{"id": {}}}"#,
                    draw.of(&["5", "6", "false"])
                ),
                (1, _) => format!(" with input.id as {}", draw.of(&["5", "6", "data.d"])),
                (2, _) => " with data.d as 8".into(),
                (3, _) => match self.pick(below, draw, |kind| kind == Kind::Rule) {
                    Some((_, name, _)) => format!(" with data.t.{name} as 9"),
                    None => String::new(),
                },
                (_, Some((at, name, _))) => {
                    format!(" with {name} as {}", self.replacement(at, below, draw))
                }
                _ => String::new(),
            };
        }
        out
    }

    /// Returns a body that gives `x` a value, or none.
    fn body(&self, below: usize, draw: &mut Draw) -> String {
        let (term, with) = (self.term(below, draw), self.withs(below, draw));
        let value = draw.of(&["five", "six", "seven", "no", "text"]);
        match draw.below(9) {
            0..4 => format!("x := {term}{with}"),
            4 => format!("x = {term}{with}"),
            5 => format!("x := [y | y := {term}]{with}"),
            // OPA's type checker doesn't know the types of values in `data`.
            6 => format!("x := 3; {term} == data.is.{value}{with}"),
            7 => format!("x := 4; not {term} == data.is.{value}{with}"),
            _ => format!("some x in data.both; {term} == x{with}"),
        }
    }

    fn rule(&mut self, name: &'static str, draw: &mut Draw) {
        let below = self.names.len();
        let body = self.body(below, draw);
        let line = match draw.below(9) {
            0 => format!("{name} := {}", draw.of(&["input.id", "input.k", "data.d"])),
            1 => format!("{name} contains x if {{ {body} }}"),
            2 => format!("default {name} := false\n{name} := x if {{ {body} }}"),
            3 => format!("default {name} := false\n{name} := true if input.id == 5"),
            4 => format!("{name} := 1 if input.id == 5\n{name} := x if {{ {body} }}"),
            5 => format!("{name} := x if {{ {body} }} else := input.id"),
            _ => format!("{name} := x if {{ {body} }}"),
        };
        self.lines.push(line);
        self.names.push((name, Kind::Rule));
    }

    fn function(&mut self, name: &'static str, draw: &mut Draw) {
        let below = self.names.len();
        self.lines.push(match draw.below(4) {
            0 => format!("{name}(a) := a"),
            1 => format!("{name}(a) := [a, {}]", self.term(below, draw)),
            _ => format!("{name}(_) := x if {{ {} }}", self.body(below, draw)),
        });
        self.names.push((name, Kind::Function));
    }
}

pub fn case(draw: &mut Draw) -> Case {
    let mut policy = Policy {
        names: Vec::new(),
        lines: vec!["package t\no := {\"a\": input.id}".into()],
    };
    policy.rule("lib.m", draw);
    policy.rule("lib.n", draw);
    policy.names.push(("lib", Kind::Package));
    let (name, call) = BUILTINS[draw.below(BUILTINS.len())];
    policy.names.push((name, Kind::Builtin(call)));
    policy.function("f", draw);
    policy.rule("r", draw);
    policy.function("g", draw);
    policy.rule("s", draw);
    for name in ["q0", "q1", "q2"] {
        policy.rule(name, draw);
    }
    Case {
        modules: vec![policy.lines.join("\n") + "\n"],
        data: r#"{"d": 5, "both": [5, 6], "is": {"five": 5, "six": 6, "seven": 7, "no": false, "text": "7"}}"#,
        input: draw.of(&[r#"{"id": 7}"#, r#"{"id": 5, "k": 6}"#, "{}"]),
        asked: ["r", "s", "q0", "q1", "q2"]
            .map(|n| format!("data.t.{n}"))
            .into(),
    }
}
