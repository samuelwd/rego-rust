//! Made-up rules of the language: iteration, negation, comprehensions, `every`,
//! `with`, `else`, functions, and references into rules and data.
//!
//! A body is built from left to right and uses the variables that it already
//! has, so most rules load. In some rules the statements are shuffled, because
//! their order must not matter.

use crate::calls::Draw;
use std::fmt::Write as _;

/// The rules that every made-up rule can use.
pub const BASE: &str = r#"package calls

# From the input, whose types OPA's checker knows nothing of.
d := input.d

tags contains tag if {
	some user in d.users
	some tag in user.roles
}

ages[name] := user.age if some name, user in d.users

deep[name].age.next := user.age + 1 if some name, user in d.users

adult(name) := "yes" if d.users[name].age > 30 else := "no" if d.users[name].age > 18

twice(x) := x * 2

pick(1, _) := "one"

pick(n, x) := x if n > 1

first([x, _]) := x

default level := 0

level := 2 if input.user == "ann"

many contains x if some x in d.nums

many contains x if x := d.grid[_][_]

# Two values for one rule: an error, which nothing may hide.
clash := 1 if input.n

clash := 2 if input.n == 2

# An error for some arguments.
loud(x) := 1 if x != "dev"

loud(x) := 2 if x == 2

s := data.store

# Its keys are numbers, and texts in the data. It goes through an object, so
# that the answers can be compared.
counted[n] := row if some n, row in {0: s.list[0], 1: s.list[1], 2: s.list[2]}

counted[7] := data.store.blocked
"#;

/// Data with keys that look like numbers, and with empty lists.
pub const DATA: &str = r#"{
	"store": {
		"blocked": {
			"7": {"x": true, "2": "two"}, "2": {"n": 1, "1": {"2": true}}, "1": [5, 6, 7],
			"ann": {"1": true}, "1.0": "point", "-1": "minus"
		},
		"list": [{"n": 1, "m": {"2": true}}, {"n": 2, "m": {"7": true, "1.0": 5}}, {"n": "2"}],
		"grid": [[1, 2], [3, 4], [2]],
		"none": [],
		"nil": {}
	}
}"#;

/// Keys that refer to the same place, or look as if they did.
const KEYS: &[&str] = &[
    "1", "1.0", "1e0", "\"1\"", "\"01\"", "2", "2.0", "\"2\"", "7", "\"7\"", "0", "-1", "\"-1\"",
    "input.n", "\"ann\"", "\"n\"", "null", "true",
];

pub const INPUT: &str = r#"{
	"user": "bob", "n": 2, "roles": ["dev", "ops"], "o": {"a": 1, "b": {"c": [1, 2, 3]}},
	"d": {
		"users": {
			"ann": {"age": 31, "roles": ["admin", "dev"], "ok": true},
			"bob": {"age": 25, "roles": [], "ok": false},
			"cyd": {"age": 31, "roles": ["dev"]}
		},
		"list": [1, 2, 2, 3.5, "a", null, false, [1, 2], {"k": 1}],
		"nums": [3, 1, 2, 10, 2.0],
		"grid": [[1, 2], [3, 4], [5, 6]],
		"none": {}
	}
}"#;

struct Body<'d> {
    draw: &'d mut Draw,
    /// The names of the variables that already have a value.
    known: Vec<String>,
    next: usize,
}

/// The first line of a rule that is evaluated in strict mode.
pub const STRICT: &str = "# strict\n";

/// Returns a rule's text. Sometimes the body has no braces, and ends with a
/// condition on the next line or after a `;`. Both engines must agree on
/// whether that condition belongs to the rule or is refused.
pub fn rule(name: &str, draw: &mut Draw) -> String {
    let mut body = Body {
        draw,
        known: Vec::new(),
        next: 0,
    };
    if body.draw.below(12) == 0 {
        return body.loose(name);
    }
    let count = 1 + body.draw.below(4);
    let mut statements = body.statements(count, 0);
    // The order must not matter, but a `:=` after a use of its variable is
    // refused, so the statements are shuffled only sometimes.
    if body.draw.below(4) == 0 {
        for at in (1..statements.len()).rev() {
            let other = body.draw.below(at + 1);
            statements.swap(at, other);
        }
    }
    let head = body.head(name);
    let strict = body.draw.below(4) == 0;
    let mut out = String::from(if strict { STRICT } else { "" });
    let _ = writeln!(out, "{head} if {{");
    for statement in &statements {
        let _ = writeln!(out, "\t{statement}");
    }
    out.push_str("}\n");
    out
}

impl Body<'_> {
    fn fresh(&mut self) -> String {
        self.next += 1;
        format!("x{}", self.next)
    }

    /// Returns a rule's head, whose parts may give variables their values.
    fn head(&mut self, name: &str) -> String {
        match self.draw.below(12) {
            0 | 1 => format!("{name} := [{}, {}]", self.value(1), self.value(1)),
            2 => format!("{name} := {{{}: {}}}", self.value(1), self.value(1)),
            3 => format!("{name}[{}] := {}", self.value(1), self.value(1)),
            4 => format!("{name}[{}].at := {}", self.value(2), self.value(1)),
            5 => {
                let (key, from) = (self.fresh(), self.place());
                format!("{name}[{key}] := {from}[{key}]")
            }
            6 => {
                let (key, from) = (self.fresh(), self.place());
                format!("{name} contains [{key}, {from}[{key}], {}]", self.value(2))
            }
            _ => format!("{name} contains {}", self.value(0)),
        }
    }

    fn loose(&mut self, name: &str) -> String {
        let (first, second) = (self.statement(2), self.statement(2));
        let shown = self.value(2);
        // OPA reads a call on a line of its own as a function, and our engine
        // refuses it, so such a call stays on the rule's line.
        let form = match self.draw.below(8) {
            0 | 4 if second.starts_with("pick(") => 1,
            form => form,
        };
        match form {
            0 => format!("{name} := {shown} if {first}\n{second}\n"),
            1 => format!("{name} := {shown} if {first}; {second}\n"),
            2 => format!("{name} := {shown} if {first}\n; {second}\n"),
            3 => format!("{name} := {shown} if {{ {first} }}; {second}\n"),
            4 => format!("{name} := {shown} if {{ {first} }}\n{second}\n"),
            5 => format!("{name} := {shown} if {{ {first} }} {second}\n"),
            6 => format!("{name} := {shown} if\n{first}\n\n{name}_2 := 1 if {second}\n"),
            _ => format!("{name} := {shown} if {{ {first};\n;{second} }}\n"),
        }
    }

    /// Returns a place in the data or the rules whose keys may look like
    /// numbers.
    fn place(&mut self) -> &'static str {
        self.draw.of(&[
            "data.store.blocked",
            "data.store.blocked[_]",
            "data.store.list",
            "data.store.list[_].m",
            "data.store.grid",
            "data.store.grid[_]",
            "data.store.none",
            "data.store.nil",
            "s.blocked",
            "s.list",
            "counted",
            "counted[_]",
            "input.none",
            "d.nums",
        ])
    }

    /// Returns a key for such a place: one of `KEYS`, or another value.
    fn key(&mut self) -> String {
        match self.draw.below(3) {
            0 => self.value(2),
            _ => self.draw.of(KEYS).into(),
        }
    }

    /// Returns an expression that may end in an error, be undefined, or loop
    /// over a list.
    fn trouble(&mut self) -> String {
        match self.draw.below(12) {
            0..3 => "clash".into(),
            3 => format!("loud({})", self.value(2)),
            4 | 5 => "data.store.none[_]".into(),
            6 => "data.store.list[_].n".into(),
            7 => "input.none".into(),
            8 => "to_number(\"dev\")".into(),
            9 => format!("data.store.grid[_][{}]", self.key()),
            _ => format!("{}[{}]", self.place(), self.key()),
        }
    }

    fn statements(&mut self, count: usize, depth: usize) -> Vec<String> {
        (0..count).map(|_| self.statement(depth)).collect()
    }

    /// Returns the statements of a nested body. The caller must remove their
    /// variables from `known` when the body ends.
    fn nested(&mut self, depth: usize) -> String {
        let count = 1 + self.draw.below(2);
        let statements = self.statements(count, depth + 1);
        statements.join("; ")
    }

    fn statement(&mut self, depth: usize) -> String {
        let deep = depth > 1;
        match self.draw.below(if deep { 12 } else { 18 }) {
            0 | 1 => {
                let domain = self.domain();
                let (key, value) = (self.fresh(), self.fresh());
                self.known.extend([key.clone(), value.clone()]);
                format!("some {key}, {value} in {domain}")
            }
            2 => {
                let domain = self.domain();
                let value = self.fresh();
                self.known.push(value.clone());
                format!("some {value} in {domain}")
            }
            3 => {
                let from = self.draw.of(&[
                    "d.users",
                    "d.grid",
                    "data.calls.deep",
                    "ages",
                    "d.users[_].roles",
                ]);
                let (key, value) = (self.fresh(), self.fresh());
                self.known.extend([key.clone(), value.clone()]);
                format!("{value} := {from}[{key}]")
            }
            4 => {
                let value = self.value(depth);
                let name = self.fresh();
                self.known.push(name.clone());
                format!("{name} := {value}")
            }
            5 | 6 => {
                let (a, b) = (self.value(depth + 1), self.value(depth + 1));
                format!(
                    "{a} {} {b}",
                    self.draw.of(&["==", "!=", "<", ">=", "=", ">"])
                )
            }
            7 => {
                let (first, second) = (self.fresh(), self.fresh());
                let from = self
                    .draw
                    .of(&["d.grid[_]", "[1, 2]", "d.list[_]", "[input.n, level]"]);
                self.known.extend([first.clone(), second.clone()]);
                format!("[{first}, {second}] = {from}")
            }
            8 => {
                let domain = self.domain();
                format!("{} in {domain}", self.value(depth + 1))
            }
            9 => {
                let (place, key) = (self.place(), self.key());
                let name = self.fresh();
                self.known.push(name.clone());
                format!("{name} := {place}[{key}]")
            }
            10 => {
                let (place, key, wanted) = (self.place(), self.key(), self.value(2));
                format!("{place}[{key}] == {wanted}")
            }
            11 => {
                let (a, b) = (self.trouble(), self.trouble());
                match self.draw.below(8) {
                    0 => format!("[{a}, {b}] = [{}, {}]", self.value(2), self.value(2)),
                    1 => format!("pick({a}, {b})"),
                    2 => format!("not pick({a}, {b})"),
                    3 => format!("{a} in [{b}]"),
                    4 => format!("{{\"a\": {a}, \"b\": {b}}}"),
                    5 => format!("{a} = {b}"),
                    6 => {
                        // The pattern must not use existing variables: it would
                        // declare them again, which OPA refuses.
                        let known = std::mem::take(&mut self.known);
                        let (pattern, domain) = (self.trouble(), self.domain());
                        self.known = known;
                        format!("some {pattern} in {domain}")
                    }
                    _ => format!("{a} == {b}"),
                }
            }
            12 | 13 => {
                // Variables that a negated body declares exist only in that
                // body.
                let before = self.known.len();
                let inner = match self.draw.below(3) {
                    0 => format!("{} in {}", self.value(2), self.domain()),
                    1 => format!("{} == {}", self.value(2), self.value(2)),
                    _ => format!("d.users[{}].ok", self.value(2)),
                };
                self.known.truncate(before);
                format!("not {inner}")
            }
            14 => {
                let before = self.known.len();
                let domain = self.domain();
                let (key, value) = (self.fresh(), self.fresh());
                self.known.extend([key.clone(), value.clone()]);
                let inner = self.nested(depth);
                self.known.truncate(before);
                format!("every {key}, {value} in {domain} {{ [{key}, {value}] != 0; {inner} }}")
            }
            15 => {
                let with = self.draw.of(&[
                    "input.user as \"ann\"",
                    "input as {\"n\": 7}",
                    "input.o.b as 5",
                    "d as {\"users\": {}}",
                    "data.calls.level as 9",
                    "twice as 4",
                    "count as twice",
                    "data.extra as {\"q\": 1}",
                    "data.store.none as [clash]",
                    "input.n as 3",
                    "data.store.blocked as {\"1\": 1, \"2\": input.n}",
                ]);
                let name = self.fresh();
                let of = self.draw.of(&[
                    "level",
                    "input",
                    "adult(input.user)",
                    "twice(count([1, 2, 3]))",
                    "tags",
                    "ages",
                    "data.extra",
                    "input.o",
                    "clash",
                    "data.store.none[_]",
                    "data.store.blocked[input.n]",
                    "s.blocked[2]",
                ]);
                self.known.push(name.clone());
                format!("{name} := {of} with {with}")
            }
            16 => format!("count({}) > {}", self.domain(), self.draw.below(3)),
            _ => {
                let name = self.fresh();
                let key = self.value(2);
                self.known.push(name.clone());
                format!("{name} := d.users[{key}].age")
            }
        }
    }

    fn domain(&mut self) -> String {
        if !self.known.is_empty() && self.draw.below(4) == 0 {
            let at = self.draw.below(self.known.len());
            return self.known[at].clone();
        }
        self.draw
            .of(&[
                "d.users",
                "d.list",
                "d.nums",
                "d.grid",
                "tags",
                "ages",
                "many",
                "input.roles",
                "input.o",
                "input.missing",
                "deep",
                "d.none",
                "{1, 2, \"dev\"}",
                "d.users[_]",
                "input.o.b.c",
                "[3, 1]",
                "data.calls.d.grid[1]",
                "data.store.list",
                "data.store.none",
                "data.store.blocked",
                "counted",
            ])
            .into()
    }

    fn value(&mut self, depth: usize) -> String {
        let deep = depth > 1;
        match self.draw.below(if deep { 9 } else { 14 }) {
            0..5 if !self.known.is_empty() => {
                let at = self.draw.below(self.known.len());
                self.known[at].clone()
            }
            0..4 => self
                .draw
                .of(&[
                    "1", "2", "\"dev\"", "\"ann\"", "null", "true", "false", "3.5", "[1, 2]",
                ])
                .into(),
            4 | 5 => self
                .draw
                .of(&[
                    "input.user",
                    "input.n",
                    "level",
                    "tags",
                    "input.o.b",
                    "d.nums",
                    "input.gone",
                    "ages.bob",
                ])
                .into(),
            6 if self.draw.below(3) == 0 => self.trouble(),
            6 => format!("adult({})", self.value(2)),
            7 => format!(
                "{}({})",
                self.draw.of(&[
                    "twice",
                    "count",
                    "sort",
                    "sum",
                    "first",
                    "is_number",
                    "to_number"
                ]),
                self.value(2)
            ),
            8 => format!(
                "pick({}, {})",
                self.draw.of(&["1", "2", "input.n", "0"]),
                self.value(2)
            ),
            9 => format!("[{}, {}]", self.value(depth + 1), self.value(depth + 1)),
            10 => format!("{{\"k\": {}}}", self.value(depth + 1)),
            kind => {
                let before = self.known.len();
                let inner = self.nested(depth);
                let head = self.value(2);
                let out = match kind {
                    11 => format!("[{head} | {inner}]"),
                    12 => format!("{{{head} | {inner}}}"),
                    _ => format!("count([{head} | {inner}])"),
                };
                self.known.truncate(before);
                out
            }
        }
    }
}
