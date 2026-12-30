//! Bodies that use a few names, which may or may not get a value from some
//! statement. If OPA refuses a body as unsafe, our engine must not load it. If
//! OPA accepts the statements in another order, our engine must give the same
//! answers.

use super::Case;
use crate::calls::Draw;

const NAMES: &[&str] = &["x", "y", "z", "w"];
const INPUT: &[&str] = &[
    "{}",
    r#"{"k": "a", "l": ["a", "b", 1], "o": {"a": 1, "b": "a"}}"#,
    r#"{"k": 1, "l": [["a", "b"]], "o": {"a": [1, 1]}}"#,
];

fn name(draw: &mut Draw) -> &'static str {
    draw.of(NAMES)
}

fn two(draw: &mut Draw) -> (&'static str, &'static str) {
    let names = draw.some_of(NAMES, 2);
    (names[0], names[1])
}

fn term(draw: &mut Draw, depth: usize) -> String {
    let choice = draw.below(100);
    if choice < 45 || depth > 1 && choice >= 75 {
        return name(draw).into();
    }
    if choice < 60 {
        return draw.of(&["1", r#""a""#, r#""b""#, "true", "null"]).into();
    }
    if choice < 75 {
        return match draw.below(9) {
            0 => "input.k".into(),
            1 => "input.l[_]".into(),
            2 => format!("input.l[{}]", name(draw)),
            3 => format!("input.o[{}]", name(draw)),
            4 => "input.nokey".into(),
            5 => format!("data.d[{}]", name(draw)),
            6 => format!("g[{}]", name(draw)),
            7 => "g".into(),
            _ => format!("input[{}][{}]", name(draw), name(draw)),
        };
    }
    let one = term(draw, depth + 1);
    match choice {
        75..83 => format!("[{one}, {}]", term(draw, depth + 1)),
        83..87 => format!(r#"{{"n": {one}}}"#),
        87..89 => format!("{{{one}: {}}}", term(draw, depth + 1)),
        89..91 => format!("{{{one}, {}}}", term(draw, depth + 1)),
        91 => format!("f({one})"),
        92 => format!("count([{one}])"),
        93 => format!("upper({one})"),
        94 => format!(r#"concat("", [{one}])"#),
        95 | 96 => format!("[{} | {}]", name(draw), statement(draw, depth + 1)),
        97 | 98 => format!("{{{} | {}}}", name(draw), statement(draw, depth + 1)),
        _ => format!("({one} | {})[_]", term(draw, depth + 1)),
    }
}

fn pattern(draw: &mut Draw) -> String {
    let (one, other) = (name(draw), name(draw));
    match draw.below(8) {
        0 => format!("[{one}, {other}]"),
        1 => format!(r#"{{"n": {one}, "m": {other}}}"#),
        _ => one.into(),
    }
}

fn statement(draw: &mut Draw, depth: usize) -> String {
    let (one, other) = (term(draw, depth), term(draw, depth));
    match draw.below(100) {
        0..27 => format!("{} := {one}", pattern(draw)),
        27..52 => format!("{one} = {other}"),
        52..60 => format!("{one} {} {other}", draw.of(&["==", "!=", "<", "in"])),
        60..64 => format!("some {}", name(draw)),
        64..67 => {
            let (a, b) = two(draw);
            format!("some {a}, {b}")
        }
        67..76 => {
            let (a, b) = two(draw);
            let what = match draw.below(3) {
                0 => a.to_owned(),
                1 => format!("{a}, {b}"),
                _ => format!("[{a}, {b}]"),
            };
            let lists = ["input.l", "input.o", r#"[["a", 1], ["b", 2]]"#, &one];
            format!("some {what} in {}", draw.of(&lists))
        }
        // `not true` alone is never made.
        76..79 if one != "true" => format!("not {one}"),
        79..83 => format!("not {one} {} {other}", draw.of(&["=", "=="])),
        83..88 if depth < 2 => {
            let (a, b) = two(draw);
            let what = match draw.below(2) {
                0 => a.to_owned(),
                _ => format!("{a}, {b}"),
            };
            let list = draw.of(&["input.l", "[]", "[1]", &one]).to_owned();
            format!(
                "every {what} in {list} {{ {} }}",
                statement(draw, depth + 1)
            )
        }
        88..93 => match draw.below(3) {
            0 => format!("f({one}, {})", name(draw)),
            1 => format!("walk({one}, [{}, _])", name(draw)),
            _ => format!(r#"split({one}, "", {})"#, name(draw)),
        },
        93..96 => {
            let given = name(draw);
            let input = match draw.below(3) {
                0 => r#"{"k": 1}"#.into(),
                1 => given.to_owned(),
                _ => format!(r#"{{"k": {given}}}"#),
            };
            format!("{one} = {other} with input as {input}")
        }
        _ => one,
    }
}

pub fn case(draw: &mut Draw) -> Case {
    let count = [1, 1, 1, 2, 2, 3][draw.below(6)];
    let body: Vec<String> = (0..count).map(|_| statement(draw, 0)).collect();
    let (one, other) = (name(draw), name(draw));
    let mut lines = vec!["package t".to_owned()];
    let head = match draw.below(6) {
        0 | 1 => "p".into(),
        2 => format!("p := {one}"),
        3 => format!("p contains {}", term(draw, 0)),
        4 => format!("p[{one}] := {other}"),
        _ => {
            let given = draw.of(&["1", r#""a""#, "input.k"]);
            lines.push(format!("p := q({given})"));
            format!("q({one}) := {other}")
        }
    };
    lines.push(format!("{head} if {{ {} }}", body.join("; ")));
    for line in [
        r#"g["a"] := 1"#,
        r#"g["b"] := 2"#,
        "f(a) := a",
        "n if not p",
    ] {
        lines.push(line.into());
    }
    Case {
        modules: vec![lines.join("\n") + "\n"],
        data: r#"{"d": {"a": 1, "b": "a"}}"#,
        input: draw.of(INPUT),
        asked: vec!["data.t.p".into(), "data.t.n".into()],
    }
}
