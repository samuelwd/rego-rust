//! Made-up loops that compare the items of a list with a known value. The
//! evaluator may use a lookup table for such a loop instead of reading the
//! whole list. The lists are long enough to get a table, and hold values that
//! are easy to confuse: 1 and 1.0, "1" and 1, `null` and a missing field.

use crate::calls::Draw;
use rego_rust::{Engine, EvalError, Options, Query, Value};
use std::fmt::Write as _;

/// The rules that every made-up rule can use. The sets and the object come from
/// rules, so that they can have members that JSON doesn't have.
pub const BASE: &str = r#"package calls

flat := {v | some v in data.base.flat}

rows := {row | some row in data.base.rows}

by_id[row.id] := row if some row in data.base.rows

local := [row | some row in data.base.rows; row.n > 2]

bad contains v if {
	some v in data.base.flat
	clash == 1
}

same(v) := v

wanted := input.x

gone := input.none

clash := 1

clash := 2 if input.n == 2

small(v) if v < 3
"#;

/// Values in JSON's notation. A few of them are equal but written differently.
const VALUES: &[&str] = &[
    "1",
    "1.0",
    "1e0",
    "2",
    "0",
    "-0.0",
    "\"1\"",
    "\"a\"",
    "\"ab\"",
    // The same length, first characters, and last characters, so both have the
    // same fingerprint in the engine (`value.rs`).
    "\"a-text-with-1-in-its-middle\"",
    "\"a-text-with-2-in-its-middle\"",
    "\"\"",
    "null",
    "true",
    "false",
    "[1]",
    "[1.0]",
    "[]",
    "{\"k\": 1}",
    "{\"k\": 1.0}",
    "{}",
    "0.1",
    "12345678901234567890",
    "12345678901234567891",
    "12345678901234567890.0",
    "9007199254740993",
    "9007199254740992",
];

/// Returns the data and the input for one seed, as JSON.
pub fn documents(draw: &mut Draw) -> (String, String) {
    let mut data = String::from("{\"base\": {");
    let _ = write!(data, "\"flat\": {}, ", flat(draw, 34));
    let _ = write!(data, "\"rows\": {}, ", rows(draw, 34));
    let pairs = 34 + draw.below(20);
    let pairs = list(pairs, |_| match draw.below(8) {
        0 => value(draw).into(),
        1 => format!("[{}]", value(draw)),
        2 => format!("{{\"a\": {}, \"b\": 2}}", value(draw)),
        _ => format!("[{}, {}]", value(draw), value(draw)),
    });
    let _ = write!(data, "\"pairs\": [{pairs}], ");
    let _ = write!(data, "\"few\": {}, ", rows(draw, 3));
    let _ = write!(data, "\"map\": {}, ", map(draw, 34));
    // Keys that are strings but look like numbers.
    let count = 34 + draw.below(20);
    let numbered = list(count, |at| format!("\"{at}\": {}", row(draw, at)));
    let _ = write!(data, "\"numbered\": {{{numbered}}}, \"empty\": [], ");
    let nests: Vec<String> = (0..3)
        .map(|n| {
            let few = list(4, |at| format!("\"{at}\": {}", row(draw, at)));
            let rows = rows(draw, 32);
            format!("{{\"g\": {n}, \"rows\": {rows}, \"by\": {{{few}}}}}")
        })
        .collect();
    let _ = write!(data, "\"nest\": [{}]}}}}", nests.join(", "));
    let input = format!(
        "{{\"x\": {}, \"y\": {}, \"n\": 2, \"o\": {{\"x\": {}}}, \"flat\": {}, \"rows\": {}, \"few\": {}}}",
        value(draw),
        value(draw),
        value(draw),
        flat(draw, 32),
        rows(draw, 33),
        flat(draw, 3),
    );
    (data, input)
}

/// Returns one of the values. Half of the time it is chosen from the first nine
/// only, so that many are equal.
fn value(draw: &mut Draw) -> &'static str {
    match draw.below(2) {
        0 => VALUES[draw.below(9)],
        _ => VALUES[draw.below(VALUES.len())],
    }
}

fn list(count: usize, mut item: impl FnMut(usize) -> String) -> String {
    let items: Vec<String> = (0..count).map(&mut item).collect();
    items.join(", ")
}

fn flat(draw: &mut Draw, least: usize) -> String {
    let count = least + draw.below(20);
    format!("[{}]", list(count, |_| value(draw).into()))
}

fn rows(draw: &mut Draw, least: usize) -> String {
    let count = least + draw.below(20);
    format!("[{}]", list(count, |at| row(draw, at)))
}

fn map(draw: &mut Draw, least: usize) -> String {
    let count = least + draw.below(20);
    let entry = |at: usize| format!("\"m{at}\": {}", row(draw, at));
    format!("{{{}}}", list(count, entry))
}

/// Returns an object in which some fields may be missing, or sometimes a value
/// that isn't an object.
fn row(draw: &mut Draw, at: usize) -> String {
    if draw.below(12) == 0 {
        return value(draw).into();
    }
    let mut out = format!("{{\"id\": {at}, \"n\": {}", draw.below(6));
    for field in ["f", "g"] {
        if draw.below(6) > 0 {
            let _ = write!(out, ", \"{field}\": {}", value(draw));
        }
    }
    if draw.below(4) > 0 {
        let _ = write!(out, ", \"u\": {{\"id\": {}}}", value(draw));
    }
    if draw.below(4) > 0 {
        let _ = write!(out, ", \"t\": [{}, {}]", value(draw), value(draw));
    }
    out + "}"
}

/// Collections of rows.
const ROWS: &[&str] = &[
    "data.base.rows",
    "data.base.rows",
    "data.base.map",
    "data.base.few",
    "data.base.nest[_].rows",
    "data.base.numbered",
    "data.base.empty",
    "input.rows",
    "rows",
    "by_id",
    "local",
];
/// Collections of plain values.
const FLAT: &[&str] = &["data.base.flat", "input.flat", "input.few", "flat"];
/// Lists that are searched by key, and keys that some of them have.
const KEYED: &[&str] = &[
    "data.base.map",
    "data.base.numbered",
    "data.base.rows",
    "input.rows",
    "rows",
    "by_id",
    "flat",
    "data.base.flat",
];
const KEYS: &[&str] = &[
    "\"m3\"", "3", "3.0", "33", "-1", "3.5", "\"3\"", "1", "1.0", "\"a\"", "null",
];
const FIELDS: &[&str] = &[
    "f", "g", "u.id", "t[0]", "t[1]", "t[1.0]", "t[1e0]", "n", "u", "none",
];

struct Body<'d> {
    draw: &'d mut Draw,
    /// Variables that hold a row.
    rows: Vec<String>,
    /// Variables that can hold any value.
    values: Vec<String>,
    next: usize,
}

/// Returns one rule. Its value has the solutions of its body, in order in an
/// array or in a set, or only shows whether there are any.
pub fn rule(name: &str, draw: &mut Draw) -> String {
    let mut body = Body {
        draw,
        rows: Vec::new(),
        values: Vec::new(),
        next: 0,
    };
    let loops = 1 + body.draw.below(2);
    let mut statements = Vec::new();
    for _ in 0..loops {
        body.search(&mut statements);
    }
    if body.draw.below(5) == 0 {
        let at = body.draw.below(statements.len());
        statements.rotate_left(at);
    }
    let shown: Vec<String> = body.values.iter().chain(&body.rows).cloned().collect();
    let shown = format!("[{}]", shown.join(", "));
    let statements = statements.join("\n\t\t");
    match body.draw.below(8) {
        0 => format!("{name} contains {shown} if {{\n\t\t{statements}\n}}\n"),
        1 => format!("{name} if {{\n\t\t{statements}\n}}\n"),
        2 => format!(
            "{name} := \"no way\" if {{\n\t\tnot no_{name}\n}}\n\nno_{name} if {{\n\t\t{statements}\n}}\n"
        ),
        3 => format!("{name} := {{{shown} |\n\t\t{statements}\n}}\n"),
        _ => format!("{name} := [{shown} |\n\t\t{statements}\n]\n"),
    }
}

impl Body<'_> {
    fn fresh(&mut self, list: fn(&mut Self) -> &mut Vec<String>) -> String {
        self.next += 1;
        let name = format!("v{}", self.next);
        list(self).push(name.clone());
        name
    }

    /// Returns an expression that has a value before the loop starts, or that
    /// has one only sometimes.
    fn known(&mut self) -> String {
        let choice = self.draw.below(16);
        match choice {
            0..3 if !self.values.is_empty() => {
                self.values[self.draw.below(self.values.len())].clone()
            }
            0..6 if !self.rows.is_empty() => {
                let row = self.rows[self.draw.below(self.rows.len())].clone();
                format!("{row}.{}", self.draw.of(FIELDS))
            }
            0..8 => self.draw.of(&["input.x", "input.y", "input.o.x"]).into(),
            8 => "input.none".into(),
            9 => format!("same({})", self.draw.of(&["input.x", "input.y"])),
            10 => "data.base.flat[3]".into(),
            11..14 => self
                .draw
                .of(&["wanted", "wanted", "wanted", "gone", "clash", "by_id[3].f"])
                .into(),
            _ => value(self.draw).into(),
        }
    }

    /// Returns a comparison of `what` with a known value, in either order.
    fn compared(&mut self, what: &str) -> String {
        let known = self.known();
        let op = self
            .draw
            .of(&["==", "==", "==", "==", "==", "=", "=", "!=", "<", ">="]);
        if self.draw.below(3) == 0 {
            return format!("{known} {op} {what}");
        }
        format!("{what} {op} {known}")
    }

    /// Returns a statement between the loop and its comparison that can fail or
    /// be false.
    fn between(&mut self, row: &str) -> String {
        let field = self.draw.of(FIELDS);
        let with = self.draw.of(&["to_number", "count", "same", "small"]);
        match self.draw.below(3) {
            0 => format!("{with}({row}.{field})"),
            1 => format!("not {with}({row}.{field})"),
            _ => format!("{row}.n > 1"),
        }
    }

    /// Adds a loop and the conditions on its items.
    fn search(&mut self, out: &mut Vec<String>) {
        let list = self.draw.of(ROWS);
        let field = self.draw.of(FIELDS);
        let with = if self.draw.below(6) == 0 {
            self.draw.of(&[
                " with data.base.rows as input.rows",
                " with data.base.flat as [1, 1.0, input.x]",
                " with data.base as {\"flat\": [1], \"rows\": input.rows}",
                " with input.x as 1",
                " with input as {\"x\": \"a\", \"rows\": data.base.rows}",
                " with same as 1",
            ])
        } else {
            ""
        };
        match self.draw.below(18) {
            16 | 17 => {
                // Looks up a key in a collection, or in each item that a loop
                // finds. The key is a constant or an expression, which can be
                // undefined or end with an error.
                let value = self.fresh(|b| &mut b.values);
                let key = match self.draw.below(3) {
                    0 => self.draw.of(&["input.n", "wanted", "clash", "input.y"]),
                    _ => self.draw.of(KEYS),
                };
                let list = self.draw.of(&[
                    "data.base.nest[_].by",
                    "data.base.nest[_].rows",
                    "data.base.numbered[_].t",
                    "data.base.numbered[_]",
                    "data.base.numbered",
                    "data.base.rows[_].t",
                    "data.base.pairs[_]",
                    "input.rows[_].t",
                ]);
                out.push(format!("{value} := {list}[{key}]{with}"));
                self.values.pop();
                if self.draw.below(2) == 0 {
                    let one = self.compared(&value);
                    out.push(one);
                }
                self.values.push(value);
            }
            12 => {
                let (key, row) = (self.fresh(|b| &mut b.values), self.fresh(|b| &mut b.rows));
                let list = self.draw.of(KEYED);
                out.push(format!("some {key}, {row} in {list}{with}"));
                let other = match self.draw.below(3) {
                    0 => self.draw.of(&["input.x", "wanted", "clash", "input.none"]),
                    _ => self.draw.of(KEYS),
                };
                out.push(if self.draw.below(3) == 0 {
                    format!("{other} == {key}")
                } else {
                    format!("{key} == {other}")
                });
            }
            13 => {
                // The row or one of its fields gets another name, and a
                // condition on the row may stand between the loop and the
                // comparison.
                let row = self.fresh(|b| &mut b.rows);
                out.push(format!("some {row} in {list}{with}"));
                let own = self.rows.pop();
                if self.draw.below(2) == 0 {
                    out.push(format!("{row}.n != 1"));
                }
                let value = self.fresh(|b| &mut b.values);
                let part = self.draw.of(&["", ".u", ".f"]);
                out.push(format!("{value} := {row}{part}"));
                self.values.pop();
                let below = if part == ".u" { ".id" } else { "" };
                let one = self.compared(&format!("{value}{below}"));
                out.push(one);
                self.values.push(value);
                self.rows.extend(own);
            }
            14 => {
                let known = self.known();
                let value = self.fresh(|b| &mut b.values);
                let list = self.draw.of(&["data.base.pairs", "data.base.pairs", list]);
                out.push(match self.draw.below(4) {
                    0 => format!("[{known}, {value}] = {list}[_]"),
                    1 => format!("[{value}, {known}] = {list}[_]"),
                    2 => format!("{{\"a\": {known}, \"b\": {value}}} = {list}[_]"),
                    _ => format!("[{value}, {value}] = {list}[_]"),
                });
            }
            15 => {
                // Evaluating the list or the other side may end in an error.
                let value = self.fresh(|b| &mut b.values);
                let list = self.draw.of(&["bad", "bad", "data.base.flat", "flat"]);
                out.push(format!("some {value} in {list}"));
                self.values.pop();
                let other = self
                    .draw
                    .of(&["input.none", "input.x", "clash", "gone", "1"]);
                out.push(match self.draw.below(3) {
                    0 => format!("{value}.k == {other}"),
                    1 => format!("{other} == {value}.k"),
                    _ => format!("{value} == {other}"),
                });
                self.values.push(value);
            }
            0..5 => {
                let row = self.fresh(|b| &mut b.rows);
                out.push(match self.draw.below(3) {
                    0 => format!("some {row} in {list}{with}"),
                    1 => {
                        let key = self.fresh(|b| &mut b.values);
                        format!("some {key}, {row} in {list}{with}")
                    }
                    _ => format!("{row} := {list}[_]{with}"),
                });
                // Removes the row for now, so that the row isn't always
                // compared with itself.
                let own = self.rows.pop();
                if self.draw.below(4) == 0 {
                    let between = self.between(&row);
                    out.push(between);
                }
                for _ in 0..1 + self.draw.below(2) {
                    let field = self.draw.of(FIELDS);
                    let one = self.compared(&format!("{row}.{field}"));
                    out.push(one);
                }
                if self.draw.below(4) == 0 {
                    let between = self.between(&row);
                    out.push(between);
                }
                self.rows.extend(own);
            }
            5 | 6 => {
                let key = self.draw.of(&["_", "some"]);
                let key = if key == "some" {
                    let key = self.fresh(|b| &mut b.values);
                    out.push(format!("some {key}"));
                    key
                } else {
                    key.into()
                };
                let (known, what) = (self.known(), format!("{list}[{key}].{field}"));
                let op = self.draw.of(&["==", "==", "=", "!="]);
                out.push(if self.draw.below(3) == 0 {
                    format!("{known} {op} {what}{with}")
                } else {
                    format!("{what} {op} {known}{with}")
                });
            }
            7 => {
                let value = self.fresh(|b| &mut b.values);
                let list = self.draw.of(FLAT);
                out.push(format!("some {value} in {list}{with}"));
                self.values.pop();
                let one = self.compared(&value);
                out.push(one);
                self.values.push(value);
            }
            8 => {
                let (known, list) = (self.known(), self.draw.of(FLAT));
                let not = self.draw.of(&["", "not "]);
                out.push(format!("{not}{known} in {list}{with}"));
            }
            9 => {
                let known = self.known();
                out.push(format!(
                    "every row in {list} {{ row.{field} != {known} }}{with}"
                ));
            }
            10 => {
                let known = self.known();
                let count = self.fresh(|b| &mut b.values);
                out.push(format!(
                    "{count} := [i | some i, row in {list}; row.{field} == {known}]{with}"
                ));
            }
            _ => {
                // Joins a list with itself or with another list, with a loop
                // over each.
                let other = self.draw.of(ROWS);
                let (a, b) = (self.fresh(|b| &mut b.rows), self.fresh(|b| &mut b.rows));
                let (f, g) = (self.draw.of(FIELDS), self.draw.of(FIELDS));
                out.push(format!("some {a} in {list}{with}"));
                out.push(format!("{a}.n == {}", self.draw.below(6)));
                out.push(format!("some {b} in {other}"));
                out.push(if self.draw.below(2) == 0 {
                    format!("{a}.{f} == {b}.{g}")
                } else {
                    format!("{b}.{g} == {a}.{f}")
                });
            }
        }
    }
}

/// Returns the full result of an evaluation as text: the values as written and
/// in order, or the error.
pub fn end(
    engine: &Engine,
    query: &Query,
    data: &Value,
    input: &Value,
    options: &Options,
) -> String {
    match engine.eval(query, data, Some(input), options) {
        Ok(results) => results
            .iter()
            .flat_map(|r| r.values().map(Value::to_string))
            .collect::<Vec<_>>()
            .join("; "),
        Err(EvalError { code, message, .. }) => format!("{}: {message}", code.as_str()),
    }
}
