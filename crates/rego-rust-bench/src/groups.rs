//! Made-up policies with many rules of one name. These test the rule index,
//! which must never skip a rule that would have held or would have ended the
//! evaluation.
//!
//! The rules of one policy look at the same few places of the input, or of a
//! function's arguments, and use a small set of strings that begin, end, and
//! contain one another. So an input often matches several of the rules.

use crate::calls::Draw;
use std::fmt::Write as _;

/// One made-up policy with the questions and inputs for it.
pub struct Made {
    pub policy: String,
    /// Rules of the package `made`, each of which is evaluated in a query of
    /// its own.
    pub asked: Vec<&'static str>,
    /// Inputs as JSON. `None` means that there is no input.
    pub inputs: Vec<Option<String>>,
    /// The number of rules that `p`, or the function that `p` calls, has.
    pub rules: usize,
}

/// Rules that the made-up rules can use. `clash` ends the evaluation for some
/// inputs, `n` is a number for some inputs, and `turned` has the same arguments
/// as `startswith`. The key is from RFC 7515, appendix A.3.
const HELPERS: &str = r#"package made

key := {
	"kty": "EC",
	"crv": "P-256",
	"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
	"y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	"d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI",
}

clash := 1 if input.a

clash := 2 if input.b == "a"

n := to_number(input.a)

calm if input.a

calm if input.b

loud(x) := 1 if x

loud(x) := 2 if x == "a"

soft(x) if x != "a"

first contains x if some x in input.l

turned(_, y) if y == "a"

unlike(_, y) := y != "a"

rough(_, y) := 1 if y

rough(_, _) := 2 if input.b == "a"
"#;

/// The signature differs at each call, so a rule that is evaluated twice gives
/// two values.
const SIGNED: &str = r#"io.jwt.encode_sign({"alg": "ES256"}, {}, key)"#;

const TEXTS: &[&str] = &[
    r#""""#,
    r#""a""#,
    r#""ab""#,
    r#""abc""#,
    r#""b""#,
    r#""ba""#,
    r#""aba""#,
    r#""a.b""#,
    r#""a.b.c""#,
    r#""é""#,
    r#""éa""#,
    r#""aé""#,
    r#""日本""#,
    r#""本""#,
    r#""A""#,
    r#"" a""#,
    r#""1""#,
];

const OTHERS: &[&str] = &[
    "1",
    "1.0",
    "1e0",
    "2",
    "0",
    "-1",
    "1.5",
    "12345678901234567890",
    "null",
    "true",
    "false",
    "[]",
    "{}",
    r#"[1, "a"]"#,
    r#"["a", "b"]"#,
    r#"{"k": "a"}"#,
    r#"{"k": 1}"#,
    r#"{"a": "b", "k": "ab"}"#,
];

const GLOBS: &[&str] = &[
    r#""*""#,
    r#""a*""#,
    r#""*a""#,
    r#""a.*""#,
    r#""a.*.c""#,
    r#""**b""#,
    r#""a**c""#,
    r#""ab""#,
    r#""é*""#,
    r#""{a,b}*""#,
    r#""[ab]""#,
    r#""a?""#,
    r#""a[""#,
    r#""\\*a""#,
    r#""{a*""#,
    r#""a}*""#,
];

struct Rules<'d> {
    draw: &'d mut Draw,
    /// The places of the input that this policy's rules look at.
    places: Vec<&'static str>,
    next: usize,
}

/// Makes one policy, with a rule or a function that has many definitions.
pub fn made(draw: &mut Draw) -> Made {
    let function = draw.below(4) == 0;
    let stock: &[&'static str] = if function {
        &["x", "y", "x", "input.a", "x.k"]
    } else {
        &[
            "input.a",
            "input.b",
            "input.a",
            "input.l",
            "input.o.k",
            "input.l[0]",
            "input.m[1]",
            "input.m[\"1\"]",
            "input",
        ]
    };
    let many = [1, 1, 1, 2, 3][draw.below(5)];
    let mut places: Vec<_> = (0..many).map(|_| draw.of(stock)).collect();
    // Two equal numbers as indexes, of which only `1.0` finds an item. The rule
    // index doesn't use such references.
    if !function && draw.below(12) == 0 {
        places.extend(["input.l[1.0]", "input.l[1e0]"]);
    }
    let mut rules = Rules {
        draw,
        places,
        next: 0,
    };
    let mut policy = String::from(HELPERS);
    let count = match rules.draw.below(8) {
        // Enough rules for the index to search for all strings at once.
        0 => 40 + rules.draw.below(20),
        _ => 4 + rules.draw.below(24),
    };
    let shape = rules.draw.below(if function { 3 } else { 5 });
    let head = if function { "f(x, y)" } else { "p" };
    if shape < 3 && rules.draw.below(3) == 0 {
        let default = if function { "f(_, _)" } else { "p" };
        let _ = write!(policy, "\ndefault {default} := {}\n", rules.constant());
    }
    let one = rules.constant();
    for _ in 0..count {
        let rule = rules.rule(head, function, shape, &one);
        let _ = write!(policy, "\n{rule}\n");
    }
    if function {
        policy += "\np := f(input.a, input.b)\n\nafter contains [v, f(v, input.b)] if some v in input.l\n";
    } else {
        policy += "\nafter contains x if x := p\n";
    }
    let value = rules.constant();
    let _ = write!(
        policy,
        r#"
changed := x if x := p with input.a as {value}

emptied := x if x := p with input as {{}}

mocked := x if x := p with startswith as turned with endswith as unlike

fixed := x if x := p with endswith as true with glob.match as false

loose := x if x := p with data.made.calm as "x" with data.made.n as 1
"#
    );
    let inputs = (0..8).map(|at| (at > 0).then(|| rules.input())).collect();
    Made {
        policy,
        asked: vec![
            "p", "after", "changed", "emptied", "mocked", "fixed", "loose",
        ],
        inputs,
        rules: count,
    }
}

impl Rules<'_> {
    fn fresh(&mut self) -> String {
        self.next += 1;
        format!("v{}", self.next)
    }

    fn text(&mut self) -> &'static str {
        self.draw.of(TEXTS)
    }

    /// Returns a constant in a notation that both Rego and JSON read.
    fn constant(&mut self) -> String {
        if self.draw.below(3) == 0 {
            self.draw.of(OTHERS).into()
        } else {
            self.text().into()
        }
    }

    fn place(&mut self) -> &'static str {
        let at = self.draw.below(self.places.len());
        self.places[at]
    }

    fn rule(&mut self, head: &str, function: bool, shape: usize, one: &str) -> String {
        // Sometimes the head matches an argument against a pattern.
        let constant = self.constant();
        let places = self.places.clone();
        let head = match self.draw.below(8) {
            0 if function => {
                // This head has no `x`.
                self.places = vec!["y", "input.b"];
                format!("f({constant}, y)")
            }
            1 if function => format!("f([{constant}, x], y)"),
            2 if function => format!("f({{\"k\": {constant}, \"a\": x}}, y)"),
            _ => head.into(),
        };
        let body = self.body();
        let rule = match shape {
            // All rules have one value, a few different ones, or values that
            // depend on the input.
            0 => format!("{head} := {one} if {{{body}}}{}", self.other(one)),
            1 | 2 => {
                let value = self.value(shape);
                let other = self.value(shape);
                format!("{head} := {value} if {{{body}}}{}", self.other(&other))
            }
            3 => format!("p contains {} if {{{body}}}", self.value(2)),
            _ => {
                let key = self.draw.of(&["\"a\"", "input.b", "input.b"]);
                format!("p[{key}] := {} if {{{body}}}", self.value(1))
            }
        };
        self.places = places;
        rule
    }

    fn other(&mut self, value: &str) -> String {
        match self.draw.below(24) {
            0 => format!(" else := {value}"),
            1..=3 => format!(" else := {value} if {{{}}}", self.body()),
            4 | 5 => {
                let (first, second) = (self.body(), self.body());
                format!(" else := {value} if {{{first}}} else := {value} if {{{second}}}")
            }
            _ => String::new(),
        }
    }

    fn value(&mut self, shape: usize) -> String {
        match self.draw.below(if shape == 1 { 12 } else { 20 }) {
            0..7 => "1".into(),
            7..11 => "1.0".into(),
            11 => "\"a\"".into(),
            12 => "input.b".into(),
            13 => "n".into(),
            14 => "[input.a, true]".into(),
            15 | 16 => SIGNED.into(),
            _ => self.constant(),
        }
    }

    fn body(&mut self) -> String {
        let mut out = Vec::new();
        // In strict mode the first statement can fail. The `print` at the end
        // shows that the rule was evaluated.
        if self.draw.below(24) == 0 {
            let (first, last) = (self.place(), self.constant());
            let condition = self.condition();
            return format!("\n\tupper({first}) != \"-\"\n\t{condition}\n\tprint({last})\n");
        }
        if self.draw.below(6) == 0 {
            out.push(self.aside());
        }
        if self.draw.below(16) != 0 {
            out.push(self.condition());
        }
        if self.draw.below(3) == 0 {
            out.push(self.condition());
        }
        if out.is_empty() || self.draw.below(6) == 0 {
            out.push(self.aside());
        }
        format!("\n\t{}\n", out.join("\n\t"))
    }

    /// Returns a statement about one of the places that the index can use.
    fn condition(&mut self) -> String {
        let place = self.place();
        let (text, constant) = (self.text(), self.constant());
        match self.draw.below(24) {
            0..=2 => format!("{place} == {constant}"),
            3 => format!("{constant} = {place}"),
            4 | 5 => {
                let second = self.constant();
                match self.draw.below(4) {
                    0 => format!("{place} in [{constant}, {second}]"),
                    1 => format!("{place} in {{\"a\": {constant}, \"b\": {second}}}"),
                    _ => format!("{place} in {{{constant}, {second}}}"),
                }
            }
            6..=8 => format!("startswith({place}, {text})"),
            9 | 10 => format!("endswith({place}, {text})"),
            11..=13 => format!("contains({place}, {text})"),
            14 | 15 => {
                let by = self
                    .draw
                    .of(&["[]", "null", r#"["."]"#, r#"["b"]"#, r#"["ab"]"#]);
                format!("glob.match({}, {by}, {place})", self.draw.of(GLOBS))
            }
            16 => format!("{constant} in {place}"),
            17 => format!("{place}[_] == {constant}"),
            18 => {
                let name = self.fresh();
                format!("some {name} in {place}\n\t{name} == {constant}")
            }
            19 => {
                let name = self.fresh();
                let test = self.draw.of(&["startswith", "endswith", "contains"]);
                format!("some {name} in {place}\n\t{test}({name}, {text})")
            }
            20 => {
                let name = self.fresh();
                let place = self.draw.of(&["input.l", place]);
                format!("some {name} in {place}\n\t{name}.k == {text}")
            }
            21 => {
                let name = self.fresh();
                let test = self.draw.of(&["startswith", "endswith", "contains"]);
                format!("{name} := {place}\n\t{test}({name}, {text})")
            }
            22 => {
                let name = self.fresh();
                format!("[{constant}, {name}] = {place}")
            }
            _ => {
                let name = self.fresh();
                format!("{{\"k\": {constant}, \"a\": {name}}} = {place}")
            }
        }
    }

    /// Returns a statement that the index can't use. Some of these statements
    /// fail, some end the evaluation, and some end it only in strict mode.
    fn aside(&mut self) -> String {
        let place = self.place();
        let (text, constant) = (self.text(), self.constant());
        match self.draw.below(22) {
            0 => "clash".into(),
            1 => "clash == 1".into(),
            2 => format!("loud({place})"),
            3 => format!("soft({place})"),
            4 => "calm".into(),
            5 => "n > 0".into(),
            6 => format!("to_number({place}) == 1"),
            7 => format!("not {place} == {constant}"),
            8 => format!("not startswith({place}, {text})"),
            9 => format!("{place} != {constant}"),
            10 => format!("count({place}) > 1"),
            11 => format!("lower({place}) == {text}"),
            12 => format!("replace({place}, \"\", \"-\") != {text}"),
            13 => format!("every e in {place} {{ e != {constant} }}"),
            14 => format!("{constant} in first"),
            15 => format!("startswith({place}, {text}) with input.a as {constant}"),
            16 => format!("regex.match(\"^a\", {place})"),
            17 => format!("startswith({place}, {text}) with startswith as rough"),
            18 => format!("count({{k: v | some k in [1, 1.0]; some v in {place}}}) < 3"),
            19 | 20 => format!("print({constant}, {place})"),
            _ => place.into(),
        }
    }

    fn input(&mut self) -> String {
        let mut fields = Vec::new();
        for name in ["a", "b"] {
            if self.draw.below(8) != 0 {
                let value = self.constant();
                fields.push(format!("\"{name}\": {value}"));
            }
        }
        match self.draw.below(6) {
            0 => {}
            1 => {
                let value = self.constant();
                fields.push(format!("\"l\": {value}"));
            }
            2 => {
                let (first, second) = (self.constant(), self.constant());
                fields.push(format!("\"l\": {{\"x\": {first}, \"k\": {second}}}"));
            }
            _ => {
                let count = self.draw.below(5);
                let items: Vec<String> = (0..count)
                    .map(|_| match self.draw.below(4) {
                        0 => format!("{{\"k\": {}}}", self.text()),
                        _ => self.constant(),
                    })
                    .collect();
                fields.push(format!("\"l\": [{}]", items.join(", ")));
            }
        }
        if self.draw.below(3) != 0 {
            let value = self.constant();
            fields.push(format!("\"o\": {{\"k\": {value}}}"));
        }
        if self.draw.below(3) != 0 {
            let (first, second) = (self.constant(), self.constant());
            fields.push(format!("\"m\": {{\"1\": {first}, \"k\": {second}}}"));
        }
        match self.draw.below(12) {
            // The whole input is a constant, which usually isn't an object.
            0 => self.constant(),
            _ => format!("{{{}}}", fields.join(", ")),
        }
    }
}
