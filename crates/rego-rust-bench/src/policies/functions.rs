//! Functions beside rules, in names with dots. The questions use them as if
//! they were documents, by variable, and under `with`. The policies also have
//! several functions of one name, defaults, `else`, and arguments of every
//! shape.

use super::{Case, ask};
use crate::calls::Draw;

const INPUT: &[&str] = &[
    "{}",
    r#"{"a": true, "k": "a", "l": ["a", 1], "o": {"f": 1, "a": 2}, "f": "f", "g": "g", "r": "r", "s": "s", "h": "h"}"#,
    r#"{"k": 1, "l": [1], "o": {}, "f": "r", "g": "f", "r": "f", "h": "h", "s": "r"}"#,
];

fn function(name: &str, arity: usize, draw: &mut Draw) -> String {
    let shapes = ["x", "_", "1", r#""a""#, "[x, _]", r#"{"k": x}"#, "null"];
    let args: Vec<&str> = (0..arity).map(|_| draw.of(&shapes)).collect();
    let args = args.join(", ");
    let value = if args.contains('x') {
        "x"
    } else {
        draw.of(&["1", r#""v""#, "input.k"])
    };
    match draw.below(7) {
        0 | 1 => format!("{name}({args}) := {value}"),
        2 => format!(r#"{name}({args}) := {value} if {{ {value} == "a" }}"#),
        3 => format!("{name}({args}) := {value} if {{ not input.zz }}"),
        4 => format!("{name}({args}) if {{ input.a }}"),
        5 => format!(r#"{name}({args}) if {{ {value} == "a" }}"#),
        _ => {
            let other = draw.of(&["2", "false", value]);
            format!("{name}({args}) := {value} if {{ input.a }} else := {other}")
        }
    }
}

fn rule(name: &str, draw: &mut Draw) -> String {
    let rest = draw.of(&[
        " := 1",
        " if { input.a }",
        " contains 1",
        " contains x if { some x in input.l }",
        "[k] := v if { some k, v in input.o }",
        " := false",
        r#" := {"f": 1}"#,
    ]);
    let default = if rest == " := false" { "default " } else { "" };
    format!("{default}{name}{rest}")
}

struct Names {
    functions: Vec<(&'static str, usize)>,
    rules: Vec<&'static str>,
    /// Whether the questions are in a package of their own.
    apart: bool,
}

impl Names {
    fn reference(&self, draw: &mut Draw) -> String {
        if draw.chance(if self.apart { 15 } else { 1 }) {
            let key = draw.of(&["input.f", "_", "input.r"]);
            return format!("data.t[{key}]");
        }
        let mut names = vec!["lib", "lib.h", "lib"];
        names.extend(self.functions.iter().map(|(name, _)| name));
        names.extend(&self.rules);
        let mut parts = draw.of(&names).split('.');
        let mut out = self.package(draw).to_owned();
        out += parts.next().unwrap_or_default();
        for part in parts {
            out += &match draw.below(4) {
                0 => format!(".{part}"),
                1 => format!("[{part:?}]"),
                2 => format!("[input.{part}]"),
                _ => "[_]".into(),
            };
        }
        if draw.chance(20) {
            out += draw.of(&["[_]", ".f", "[input.f]"]);
        }
        out
    }

    fn package(&self, draw: &mut Draw) -> &'static str {
        if self.apart || draw.chance(60) {
            "data.t."
        } else {
            ""
        }
    }

    fn call(&self, draw: &mut Draw) -> String {
        let (name, arity) = self.functions[draw.below(self.functions.len())];
        let args: Vec<String> = (0..arity).map(|_| self.arg(draw)).collect();
        let from = self.package(draw);
        format!("{from}{name}({})", args.join(", "))
    }

    fn arg(&self, draw: &mut Draw) -> String {
        let values = ["1", r#""a""#, "input.k", r#"["a", 1]"#, r#"{"k": "a"}"#];
        match draw.below(9) {
            0 => self.reference(draw),
            1 => "input.zz".into(),
            2 => "input.l".into(),
            3 => "null".into(),
            _ => draw.of(&values).into(),
        }
    }

    fn with(&self, draw: &mut Draw) -> String {
        let (function, _) = self.functions[draw.below(self.functions.len())];
        match draw.below(12) {
            0 => " with input as {}".into(),
            1 => r#" with input.k as "a""#.into(),
            2 => format!(" with data.t.{} as 5", draw.of(&self.rules)),
            3 => " with data.t.lib as input.o".into(),
            4 => format!(" with data.t.{function} as 5"),
            5 => {
                let (other, _) = self.functions[draw.below(self.functions.len())];
                format!(" with data.t.{function} as data.t.{other}")
            }
            6 => r#" with input.f as "g""#.into(),
            _ => String::new(),
        }
    }
}

pub fn case(draw: &mut Draw) -> Case {
    let (many, more) = (1 + draw.below(3), 1 + draw.below(3));
    let functions = draw.some_of(&["f", "g", "lib.f", "lib.g", "lib.h.f"], many);
    let functions: Vec<_> = functions
        .into_iter()
        .map(|name| (name, 1 + draw.below(3) / 2))
        .collect();
    let mut rules = draw.some_of(&["r", "lib.r", "s", "lib.s", "lib.h.r"], more);
    if rules.is_empty() {
        rules.push("r");
    }
    let mut lines = vec!["package t".to_owned()];
    for (name, arity) in &functions {
        for _ in 0..1 + draw.below(3) / 2 {
            lines.push(function(name, *arity, draw));
        }
        if draw.chance(20) {
            let args = ["_", "_, _"][arity - 1];
            lines.push(format!("default {name}({args}) := 0"));
        }
    }
    for name in &rules {
        lines.push(rule(name, draw));
    }
    let names = Names {
        functions,
        rules,
        apart: draw.chance(60),
    };
    let mut asked = vec!["data.t.lib".to_owned()];
    let mut questions = Vec::new();
    for at in 0..3 {
        let what = if draw.chance(60) {
            names.reference(draw)
        } else {
            names.call(draw)
        };
        let with = names.with(draw);
        let plain = what.replace("[_]", ".r");
        questions.push(match draw.below(6) {
            0 => format!("q{at} := [y | y := {what}{with}]"),
            1 => format!("q{at} if {{ {what}{with} }}"),
            2 => format!("q{at} if {{ not {plain}{with} }}"),
            3 => format!("q{at} := {{y | some y in {what}{with}}}"),
            4 => format!("q{at} := [[i, y] | some i, y in {what}{with}]"),
            _ => format!("q{at} := [y | walk({what}, y){with}]"),
        });
    }
    let mut modules = Vec::new();
    ask(questions, names.apart, &mut lines, &mut asked, &mut modules);
    Case {
        modules,
        data: draw.of(&["{}", "{}", r#"{"t": {"zz": 1}}"#]),
        input: draw.of(INPUT),
        asked,
    }
}
