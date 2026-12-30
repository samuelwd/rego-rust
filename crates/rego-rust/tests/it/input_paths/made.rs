//! Made-up policies, held to what `Engine::input_paths` says of them.
//!
//! The input is changed wherever no path leads, and the answer has to stay as it
//! was. This knows nothing of how the paths are found or the input is read. To
//! see that it notices a path that is missing, it takes paths away as well.
//! `REGO_RUST_RUNS` sets how many policies are made.

use rego_rust::{Engine, Options, Value, json};
use std::collections::BTreeSet;

type Paths = BTreeSet<Vec<Value>>;

/// A small random generator (xorshift): the same seed gives the same policies.
struct Draw(u64);

impl Draw {
    fn new(seed: u64) -> Draw {
        Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap_or(0) % bound
    }

    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }

    /// Whether something happens that does so once in so many times.
    fn once_in(&mut self, times: usize) -> bool {
        self.below(times) == 0
    }
}

/// The data. Most of the scalars that are made up stand in it.
const GIVEN: &str = r#"{"given": {
    "pair": ["a", 1],
    "pairs": [["a", 1], ["b", 2], [0, 3], [1, 4], [true, 5]],
    "names": {"a": 1, "b": 2, "c": 3}
}}"#;

const KEYS: [&str; 4] = ["a", "b", "c", "d"];
/// How many rules each package has. A rule reads only those after it.
const RULES: usize = 4;

/// The same without a loop in it, where Rego takes none.
fn single(text: &str) -> String {
    text.replace("[_]", "[0]")
}

/// Writes one policy.
struct Maker {
    draw: Draw,
    /// The package and rule being written.
    package: &'static str,
    rule: usize,
    /// The variables that have a value there.
    vars: Vec<String>,
    named: usize,
    /// How often something is written that hides what is read, once in so many.
    wild: usize,
}

impl Maker {
    fn key(&mut self) -> String {
        match self.draw.below(12) {
            0 => "[0]".into(),
            1 => "[1]".into(),
            2 => format!("[\"{}\"]", self.draw.of(&KEYS)),
            3 if self.draw.once_in(2) => "[_]".into(),
            _ => format!(".{}", self.draw.of(&KEYS)),
        }
    }

    fn input(&mut self) -> String {
        if self.draw.once_in(self.wild) {
            let inner = format!("input.{}", self.draw.of(&KEYS));
            return match self.draw.below(4) {
                0 => "input".into(),
                1 => "input[_]".into(),
                2 => format!("input[{inner}]"),
                _ => format!("input.a[{inner}]"),
            };
        }
        let head = self.draw.of(&["input", "input", "input", "u"]);
        let mut path = format!("{head}.{}", self.draw.of(&KEYS));
        for _ in 0..self.draw.below(3) {
            path += &self.key();
        }
        path
    }

    /// What a later rule or function gives.
    fn other(&mut self, depth: usize) -> String {
        let later = self.rule + 1 + self.draw.below(RULES);
        let below = match self.draw.once_in(8) {
            true => self.key(),
            false => String::new(),
        };
        if later >= RULES {
            // Package `o` has the last word: it reads nothing of `t`.
            return match (self.package, self.draw.below(3)) {
                ("o", _) => self.input(),
                (_, 0) => format!("data.o[{}]", self.input()),
                (_, 1) => "data.o".into(),
                _ => format!("data.o.r{}{below}", self.draw.below(RULES)),
            };
        }
        match self.draw.once_in(2) {
            true => format!("f{later}({})", self.term(depth)),
            false => format!("r{later}{below}"),
        }
    }

    fn term(&mut self, depth: usize) -> String {
        if depth == 0 {
            return match (self.draw.below(6), self.vars.is_empty()) {
                (0, _) => self.draw.of(&["1", "0", "\"a\"", "true", "[]"]).into(),
                (1 | 2, false) => {
                    let var = self.draw.below(self.vars.len());
                    let below = self.draw.of(&["", "", "", "", "", "", ".a", "[0]"]);
                    format!("{}{below}", self.vars[var])
                }
                _ => self.input(),
            };
        }
        let depth = depth - 1;
        match self.draw.below(14) {
            0 => format!("[{}, {}]", self.term(depth), self.term(depth)),
            1 => format!("{{{}}}", self.term(depth)),
            2 => format!(
                "{{\"a\": {}, \"b\": {}}}",
                self.term(depth),
                self.term(depth)
            ),
            3 => {
                let call = self.draw.of(&["count", "type_name", "is_string", "sum"]);
                format!("{call}({})", self.input())
            }
            4 => format!("object.get({}, \"a\", {})", self.input(), self.term(depth)),
            5 => self.comprehension(depth),
            6 => format!("$\"x{{{}}}\"", single(&self.input())),
            7..=9 => self.other(depth),
            _ => self.term(0),
        }
    }

    fn comprehension(&mut self, depth: usize) -> String {
        let outside = self.vars.clone();
        let body = self.body(depth);
        let made = match self.draw.below(3) {
            0 => format!("[{} | {body}]", self.term(0)),
            1 => format!("{{{} | {body}}}", self.term(0)),
            _ => format!("{{type_name({}): 1 | {body}}}", self.term(0)),
        };
        self.vars = outside;
        made
    }

    fn fresh(&mut self) -> String {
        self.named += 1;
        format!("v{}", self.named)
    }

    fn statement(&mut self, depth: usize) -> String {
        let (one, two) = (format!("({})", self.term(depth)), self.term(0));
        match self.draw.below(17) {
            0 | 1 => {
                let var = self.fresh();
                self.vars.push(var.clone());
                format!("{var} := {one}")
            }
            2 => {
                let (key, var) = (self.fresh(), self.fresh());
                self.vars.extend([key.clone(), var.clone()]);
                format!("some {key}, {var} in {}", self.input())
            }
            3 => {
                let var = self.fresh();
                self.vars.push(var.clone());
                let pattern = self.draw.of(&["[V, _]", "{\"a\": V}", "[_, [V]]"]);
                format!("{} = {}", pattern.replace('V', &var), self.input())
            }
            4 => {
                let outside = self.vars.clone();
                let var = self.fresh();
                self.vars.push(var.clone());
                let body = self.body(depth.saturating_sub(1));
                self.vars = outside;
                format!("every {var} in {} {{ {var} != 0; {body} }}", self.input())
            }
            5 => format!("not {}", single(&one)),
            6 => {
                let outside = self.vars.clone();
                let body = self.body(depth.saturating_sub(1));
                self.vars = outside;
                format!("not {{ {body} }}")
            }
            7 => format!("[{one}, {two}] != 0"),
            8 => format!("{one} != {two}"),
            9 => format!("{two} in {one}"),
            10 => {
                let var = self.fresh();
                self.vars.push(var.clone());
                format!("walk({two}, [_, {var}])")
            }
            12 => self.replaced(),
            13 => {
                // The input is part of what something else is matched with.
                let var = self.fresh();
                self.vars.push(var.clone());
                let input = single(&self.input());
                match self.draw.below(4) {
                    0 => format!("[{input}, {var}] = data.given.pair"),
                    1 => format!("[{input}, {var}] = data.given.pairs[_]"),
                    2 => format!("{var} := data.given.pairs[_][{input}]"),
                    _ => format!("{var} := data.given.names[{input}]"),
                }
            }
            11 => single(&format!("{one} or {two} and {}", self.input())),
            _ => one,
        }
    }

    /// A `with`, which has nothing of what its statement gives.
    fn with(&mut self) -> String {
        let value = single(&self.term(0));
        let later = self.rule + 1;
        match self.draw.below(3) {
            0 if self.draw.once_in(self.wild) => format!(" with input.a as {value}"),
            0 | 1 if later < RULES => format!(" with data.{}.r{later} as {value}", self.package),
            _ => format!(" with data.given as {value}"),
        }
    }

    /// A call of a function that has another, or a value, in its place.
    fn replaced(&mut self) -> String {
        let (argument, value) = (self.input(), single(&self.term(0)));
        let later = self.rule + 1;
        let place = if later < RULES {
            format!("f{later}")
        } else {
            value.clone()
        };
        match self.draw.below(3) {
            0 if later + 1 < RULES => {
                let next = later + 1;
                format!("f{later}({argument}) == {value} with f{later} as f{next}")
            }
            1 if later < RULES => format!("f{later}({argument}) with f{later} as {value}"),
            _ => format!("count({argument}) == {value} with count as {place}"),
        }
    }

    fn body(&mut self, depth: usize) -> String {
        let mut out = Vec::new();
        let before = self.vars.len();
        for _ in 0..=self.draw.below(2) {
            // What a `with` puts in place can't use what its statement gives.
            let with = match self.draw.once_in(6) {
                true => self.with(),
                false => String::new(),
            };
            let statement = self.statement(depth);
            let bare = ["some", "every"]
                .iter()
                .any(|word| statement.starts_with(word))
                || statement.contains(") or ");
            out.push(if bare { statement } else { statement + &with });
        }
        // A variable has to be used.
        let new = &self.vars[before.min(self.vars.len())..];
        if !new.is_empty() {
            out.push(format!("[{}] != 0", new.join(", ")));
        }
        out.join("\n")
    }

    fn package(&mut self, package: &'static str) -> String {
        let mut text = format!("package {package}\nimport rego.v2\nimport input.a as u\n");
        self.package = package;
        for rule in 0..RULES {
            self.rule = rule;
            let kind = self.draw.below(3);
            for _ in 0..=self.draw.below(2) {
                self.vars.clear();
                let body = self.body(2);
                let value = self.term(1);
                text += &match kind {
                    0 => format!("r{rule} := {value} if {{ {body} }}\n"),
                    1 => format!("r{rule} contains {value} if {{ {body} }}\n"),
                    _ => format!("r{rule}[type_name({value})] := 1 if {{ {body} }}\n"),
                };
                if kind == 0 && self.draw.once_in(2) {
                    self.vars.clear();
                    text.pop();
                    text += &format!(" else := {}\n", self.term(1));
                }
            }
            if kind == 0 && self.draw.once_in(3) {
                let value = single(&self.input());
                text += &format!("default r{rule} := {{{value} | true}}\n");
            }
            self.vars = vec!["arg".into()];
            let body = self.body(1);
            let value = self.term(1);
            text += &format!("f{rule}(arg) := {value} if {{ {body} }}\n");
            if self.draw.once_in(3) {
                self.vars.clear();
                text += &format!(
                    "f{rule}({}) := {}\n",
                    self.draw.of(&["1", "\"a\"", "[_, 1]"]),
                    single(&self.input())
                );
            }
            if self.draw.once_in(3) {
                text += &format!("default f{rule}(_) := [{} | true]\n", single(&self.input()));
            }
        }
        text
    }

    fn query(&mut self) -> String {
        self.rule = 0;
        self.package = "t";
        self.vars.clear();
        match self.draw.below(5) {
            0 => "x = data".into(),
            1 => format!("x = {}", self.input()),
            2 => format!("x = data.t.r0; y = {}", self.input()),
            _ => format!("x = data.t.r{}", self.draw.below(RULES)),
        }
    }
}

fn made_value(draw: &mut Draw, depth: usize) -> String {
    match draw.below(if depth == 0 { 5 } else { 13 }) {
        0 => "0".into(),
        1 => "1".into(),
        2 => format!("\"{}\"", draw.of(&KEYS)),
        3 => "true".into(),
        4 => draw.of(&["false", "null", "[]", "{}", "\"r1\""]).into(),
        5..=7 => {
            let items = (0..=draw.below(3)).map(|_| made_value(draw, depth - 1));
            format!("[{}]", items.collect::<Vec<_>>().join(","))
        }
        _ => made_object(draw, depth - 1, KEYS.len()),
    }
}

fn made_object(draw: &mut Draw, depth: usize, least: usize) -> String {
    let mut members = Vec::new();
    for key in KEYS {
        if draw.below(KEYS.len()) < least {
            members.push(format!("\"{key}\":{}", made_value(draw, depth)));
        }
    }
    format!("{{{}}}", members.join(","))
}

fn made(draw: &mut Draw) -> Value {
    let text = made_value(draw, 2);
    json::parse(&text).expect("it is JSON")
}

/// What is at a path, if anything is.
fn at<'v>(value: &'v Value, path: &[Value]) -> Option<&'v Value> {
    path.iter().try_fold(value, |value, key| {
        if let Some(mut entries) = value.entries() {
            return entries.find(|(known, _)| *known == key).map(|(_, v)| v);
        }
        let place = key.as_number()?.to_string().parse::<usize>().ok()?;
        value.items()?.get(place)
    })
}

/// The value with everything changed that none of the paths leads to.
fn changed(draw: &mut Draw, value: &Value, paths: &[&[Value]]) -> Value {
    if paths.iter().any(|path| path.is_empty()) {
        return value.clone();
    }
    let leads = |key: &Value| paths.iter().any(|path| path[0] == *key);
    let below = |key: &Value| -> Vec<&[Value]> {
        let through = paths.iter().filter(|path| path[0] == *key);
        through.map(|path| &path[1..]).collect()
    };
    if let Some(entries) = value.entries()
        && paths.iter().any(|path| at(value, &path[..1]).is_some())
    {
        let mut kept = Vec::new();
        for (key, value) in entries {
            if leads(key) {
                kept.push((key.clone(), changed(draw, value, &below(key))));
            }
        }
        for key in KEYS.map(Value::from) {
            if !leads(&key) && !draw.once_in(3) {
                kept.push((key, made(draw)));
            }
        }
        return Value::object(kept);
    }
    if let Some(items) = value.items()
        && paths.iter().any(|path| at(value, &path[..1]).is_some())
    {
        let mut kept = Vec::new();
        for (place, item) in items.iter().enumerate() {
            let key = json::parse(&place.to_string()).expect("a number");
            kept.push(match leads(&key) {
                true => changed(draw, item, &below(&key)),
                false => made(draw),
            });
        }
        return Value::array(kept);
    }
    // Nothing is where the paths lead to, and nothing may be there afterwards.
    loop {
        let other = made(draw);
        if paths.iter().all(|path| at(&other, &path[..1]).is_none()) {
            return other;
        }
    }
}

struct Case {
    text: [String; 2],
    query: String,
    engine: Engine,
    prepared: rego_rust::Query,
}

impl Case {
    fn new(seed: u64) -> Option<Case> {
        let mut maker = Maker {
            draw: Draw::new(seed),
            package: "o",
            rule: 0,
            vars: Vec::new(),
            named: 0,
            wild: 0,
        };
        maker.wild = maker.draw.of(&[60, 400, 4000]);
        let text = [maker.package("t"), maker.package("o")];
        let query = maker.query();
        let modules = [("t.rego", &*text[0]), ("o.rego", &*text[1])];
        // Some have types that can't match, or a variable that has no value.
        let engine = Engine::load(&modules).ok()?;
        let prepared = engine.query(&query).ok()?;
        Some(Case {
            text,
            query,
            engine,
            prepared,
        })
    }

    fn answer(&self, input: Option<&Value>, options: &Options) -> String {
        let data = json::parse(GIVEN).expect("it is JSON");
        let results = self.engine.eval(&self.prepared, &data, input, options);
        format!("{results:?}")
    }

    /// An input, and one changed outside the paths, with two answers.
    fn differs(&self, draw: &mut Draw, paths: &Paths) -> Option<String> {
        let text = made_object(draw, 2, 3);
        let input = json::parse(&text).expect("it is JSON");
        let options = Options::default().with_strict(draw.once_in(2));
        let slices: Vec<&[Value]> = paths.iter().map(Vec::as_slice).collect();
        let other = changed(draw, &input, &slices);
        for path in paths {
            assert_eq!(at(&input, path), at(&other, path), "the change is at fault");
        }
        let (one, two) = (
            self.answer(Some(&input), &options),
            self.answer(Some(&other), &options),
        );
        (one != two).then(|| {
            let [t, o] = &self.text;
            format!(
                "{t}\n{o}\n{}\npaths {paths:?}\n{input}\n{one}\n{other}\n{two}",
                self.query
            )
        })
    }
}

#[test]
fn nothing_outside_the_paths_is_ever_read() {
    let runs = std::env::var("REGO_RUST_RUNS").map_or(1000, |n| n.parse().expect("a number"));
    let (mut loaded, mut known, mut taken, mut noticed) = (0, 0, 0, 0);
    for seed in 1..=runs {
        let Some(case) = Case::new(seed) else {
            continue;
        };
        loaded += 1;
        let Ok(paths) = case.engine.input_paths(&case.prepared) else {
            continue;
        };
        known += 1;
        let mut draw = Draw::new(seed ^ 0xffff);
        for _ in 0..8 {
            if let Some(found) = case.differs(&mut draw, &paths) {
                panic!("seed {seed}: an unreported path is read\n{found}");
            }
        }
        // Without one of the paths it has to be noticed, now and then.
        if let Some(path) = paths.iter().nth(draw.below(paths.len().max(1))) {
            let mut fewer = paths.clone();
            fewer.remove(path);
            taken += 1;
            noticed += u32::from((0..8).any(|_| case.differs(&mut draw, &fewer).is_some()));
        }
    }
    println!("{runs} made, {loaded} loaded, {known} known, {taken} taken, {noticed} noticed");
    assert!(loaded * 5 > runs, "{loaded} of {runs} policies load");
    assert!(known * 4 > loaded, "{known} of {loaded} have known paths");
    assert!(noticed * 8 > taken, "{noticed} of {taken} are noticed");
}
