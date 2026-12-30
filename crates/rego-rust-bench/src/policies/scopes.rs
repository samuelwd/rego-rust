//! Nested bodies that use the same few names, most of which have a value. The
//! answers show which body's variable a name refers to.

use super::Case;
use crate::calls::Draw;

const NAMES: &[&str] = &["x", "x", "y", "y", "z", "r"];

fn name(draw: &mut Draw) -> &'static str {
    draw.of(NAMES)
}

/// Returns a term with one value, or a list of values.
fn value(draw: &mut Draw, depth: usize) -> String {
    match draw.below(12) {
        0..3 => draw.of(&["1", "2", "3"]).into(),
        3..7 => name(draw).into(),
        7 => format!("{} + 1", name(draw)),
        8 => format!("input.l[{}]", name(draw)),
        9 => format!("[{}, {}]", name(draw), name(draw)),
        10 => format!("f({})", name(draw)),
        _ => list(draw, depth),
    }
}

/// Returns a collection. Most come from a comprehension with a body of its own.
fn list(draw: &mut Draw, depth: usize) -> String {
    if depth > 2 || draw.below(4) == 0 {
        return match draw.below(4) {
            0 => format!("[{}, 2]", name(draw)),
            1 => "input.l".into(),
            2 => "input.o".into(),
            _ => "[1, 2, 3]".into(),
        };
    }
    let body = body(draw, depth + 1);
    match draw.below(5) {
        0..3 => format!("[{} | {body}]", value(draw, 3)),
        3 => format!("{{{} | {body}}}", name(draw)),
        _ => format!("{{{}: {} | {body}}}", name(draw), name(draw)),
    }
}

fn body(draw: &mut Draw, depth: usize) -> String {
    let count = 1 + draw.below(3);
    let body: Vec<String> = (0..count).map(|_| statement(draw, depth)).collect();
    body.join("; ")
}

fn statement(draw: &mut Draw, depth: usize) -> String {
    let one = name(draw);
    match draw.below(20) {
        0..5 => format!("{one} := {}", value(draw, depth)),
        5..8 => format!("{one} = {}", value(draw, depth)),
        8..13 => {
            let what = match draw.below(6) {
                0 => format!("{one}, {}", name(draw)),
                1 => format!("[{one}, {}]", name(draw)),
                2 => format!(r#"{{"a": {one}}}"#),
                3 => format!("input.l[{one}]"),
                _ => one.into(),
            };
            format!("some {what} in {}", list(draw, depth))
        }
        13 => format!("some {one}; {one} = {}", value(draw, depth)),
        // With `==` in place of `=`, so that the answers can be compared.
        14 | 15 if depth < 3 => format!(
            "every {one} in {} {{ {} }}",
            list(draw, depth),
            body(draw, depth + 1).replace(" = ", " == ")
        ),
        16 => format!("not {one} == {}", draw.of(&["1", "2", "5"])),
        17 => format!("{one} != {}", value(draw, 3)),
        18 => format!("{one} = input.l[{}]", name(draw)),
        _ => format!("{one} > 0"),
    }
}

pub fn case(draw: &mut Draw) -> Case {
    let given = draw.of(&[
        "x := 1",
        "x = 1",
        "y := 2",
        "x := 1; y := 2",
        "some x in [1, 2]",
    ]);
    let mut lines = vec!["package t".to_owned()];
    match draw.below(6) {
        0 => lines.push(format!("p := {} if {{ {given} }}", list(draw, 0))),
        1 => lines.push(format!("p contains {} if {{ {given} }}", list(draw, 0))),
        2 => {
            lines.push("p := q(2)".into());
            lines.push(format!("q(x) := {}", list(draw, 0)));
        }
        3 => {
            lines.push("p := q(2)".into());
            lines.push(format!("q(x) := r if {{ {}; r := x }}", body(draw, 0)));
        }
        _ => lines.push(format!("p := r if {{ {given}; r := {} }}", list(draw, 0))),
    }
    // Gives `z` a meaning outside the bodies.
    match draw.below(4) {
        0 => lines.push("z := 3".into()),
        1 => lines.insert(1, "import input.k as z".into()),
        _ => {}
    }
    lines.push("f(a) := a".into());
    lines.push("n if not p".into());
    Case {
        modules: vec![lines.join("\n") + "\n"],
        data: "{}",
        input: r#"{"k": 2, "l": [2, 1, 3], "o": {"a": 1, "b": 2}}"#,
        asked: vec!["data.t.p".into(), "data.t.n".into()],
    }
}
