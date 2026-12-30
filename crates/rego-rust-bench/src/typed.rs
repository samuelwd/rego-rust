//! Made-up policies for the type checker. Most expressions have the type that
//! their place needs, and a few have another type.
//!
//! A policy is built from the types down: each expression is made for a type,
//! from the variables, rules, functions, and built-in functions of that type.
//! About one expression in twenty gets another type, so about half of the
//! policies are refused.

use crate::calls::Draw;

/// The types for which expressions are made.
#[derive(Clone, Debug, PartialEq)]
enum Type {
    Any,
    Null,
    Bool,
    Number,
    Text,
    Array(Box<Type>),
    /// An array of exactly these items.
    Row(Vec<Type>),
    Set(Box<Type>),
    /// An object whose keys are known.
    Record(Vec<(&'static str, Type)>),
    /// An object whose keys are not known.
    Map(Box<Type>, Box<Type>),
    /// A type that is not tracked.
    Unsure,
}

const NAMES: [&str; 4] = ["a", "b", "c", "d"];

struct Maker<'d> {
    draw: &'d mut Draw,
    /// How often an expression gets another type, in percent.
    wrong: usize,
    /// The rules and variables that may be used, with their types.
    named: Vec<(String, Type)>,
    functions: Vec<(String, Vec<Type>, Type)>,
    next: usize,
    /// Whether variables get their values by `=`, so that statements may be in
    /// any order.
    loose: bool,
    /// Whether `_` in a reference is forbidden, as after a `not`.
    still: bool,
    /// Whether the statement is in the body of an `every`. There OPA accepts
    /// any function as the replacement of another in a `with`, and gives no
    /// answer to compare if a call then has too many arguments. So no `with` in
    /// an `every` replaces a function.
    within: bool,
    /// The variables that `some` and `every` declare. Each must be used.
    declared: Vec<String>,
    query: bool,
}

/// Returns a policy of the package `made`, and queries about it.
pub fn made(draw: &mut Draw) -> (String, Vec<String>) {
    let wrong = [0, 1, 3, 6, 12][draw.below(5)];
    let mut maker = Maker {
        draw,
        wrong,
        named: Vec::new(),
        functions: Vec::new(),
        next: 0,
        loose: false,
        still: false,
        within: false,
        declared: Vec::new(),
        query: false,
    };
    let mut lines = vec!["package made".to_string()];
    if maker.chance(30) {
        lines.push("import future.keywords.not".into());
    }
    for _ in 0..1 + maker.draw.below(5) {
        let more = maker.rule();
        if maker.chance(20) {
            // A rule may come before the rules that it reads.
            let at = lines
                .iter()
                .position(|l| !l.starts_with("package") && !l.starts_with("import"));
            lines.splice(at.unwrap_or(lines.len())..at.unwrap_or(lines.len()), more);
        } else {
            lines.extend(more);
        }
    }
    let policy = maker.finished(lines.join("\n") + "\n");
    maker.query = true;
    // A query uses the full path of each name.
    let whole = |name: &str| match name.starts_with("data.") {
        true => name.to_owned(),
        false => format!("data.made.{name}"),
    };
    maker.named.iter_mut().for_each(|one| one.0 = whole(&one.0));
    let functions = maker.functions.iter_mut();
    functions.for_each(|one| one.0 = whole(&one.0));
    let known = maker.named.len();
    let queries = (0..3).map(|_| {
        maker.loose = maker.draw.below(2) == 0;
        let body = maker.body(1);
        maker.named.truncate(known);
        maker.finished(body.join("; "))
    });
    (policy, queries.collect())
}

/// Returns the positions of a name in a text, without those where the name is
/// the start of a longer one.
fn places(text: &str, name: &str) -> Vec<usize> {
    let found = text.match_indices(name).map(|(at, _)| at);
    let ends = |at: &usize| !text[at + name.len()..].starts_with(|c: char| c.is_ascii_digit());
    found.filter(ends).collect()
}

impl Maker<'_> {
    fn chance(&mut self, of_100: usize) -> bool {
        self.draw.below(100) < of_100
    }

    /// Returns the text with `_` in place of each declared variable that
    /// nothing uses.
    fn finished(&mut self, mut text: String) -> String {
        for name in std::mem::take(&mut self.declared) {
            if let [at] = places(&text, &name)[..] {
                text.replace_range(at..at + name.len(), "_");
            }
        }
        text
    }

    fn fresh(&mut self, start: &str) -> String {
        self.next += 1;
        format!("{start}{}", self.next)
    }

    fn scalar(&mut self) -> Type {
        match self.draw.below(8) {
            0 => Type::Null,
            1 => Type::Bool,
            2..5 => Type::Number,
            _ => Type::Text,
        }
    }

    fn some_type(&mut self, depth: usize) -> Type {
        if depth == 0 {
            return self.scalar();
        }
        match self.draw.below(11) {
            0 => Type::Any,
            1 => Type::Array(Box::new(self.some_type(depth - 1))),
            2 => {
                let count = self.draw.below(3);
                Type::Row((0..count).map(|_| self.some_type(depth - 1)).collect())
            }
            3 => Type::Set(Box::new(self.some_type(depth - 1))),
            4 | 5 => {
                let count = self.draw.below(4);
                let names = NAMES.iter().take(count);
                Type::Record(names.map(|n| (*n, self.some_type(depth - 1))).collect())
            }
            6 => {
                let key = if self.chance(80) {
                    Type::Text
                } else {
                    self.scalar()
                };
                Type::Map(Box::new(key), Box::new(self.some_type(depth - 1)))
            }
            _ => self.scalar(),
        }
    }

    /// Returns a type of values that can be iterated over.
    fn some_list(&mut self) -> Type {
        let of = Box::new(self.some_type(1));
        match self.draw.below(5) {
            0 | 1 => Type::Array(of),
            2 => Type::Set(of),
            3 => Type::Map(Box::new(Type::Text), of),
            _ => Type::Record(vec![("a", *of), ("b", self.some_type(1))]),
        }
    }

    /// Returns an expression of the given type, or sometimes of another type.
    fn expr(&mut self, of: &Type, depth: usize) -> String {
        if self.draw.below(1000) < self.wrong * 10 {
            let other = self.some_type(1);
            return self.right(&other, depth);
        }
        self.right(of, depth)
    }

    fn right(&mut self, of: &Type, depth: usize) -> String {
        if self.chance(45)
            && let Some(named) = self.reference(of)
        {
            return named;
        }
        if depth > 0
            && self.chance(30)
            && let Some(call) = self.call(of, depth - 1)
        {
            return call;
        }
        if self.chance(6) {
            return self.input();
        }
        self.written(of, depth.saturating_sub(1))
    }

    fn input(&mut self) -> String {
        let name = self.draw.of(&NAMES);
        match self.draw.below(6) {
            0 => format!("input[\"{name}\"]"),
            1 => format!("data.other.{name}"),
            2 if !self.still => format!("input.{name}[_]"),
            3 => format!("input.{name}.{}", self.draw.of(&NAMES)),
            _ => format!("input.{name}"),
        }
    }

    /// Returns a variable, a rule, or a part of one, that has this type.
    fn reference(&mut self, of: &Type) -> Option<String> {
        let mut found: Vec<String> = Vec::new();
        for (name, has) in &self.named {
            if has == of || *of == Type::Any {
                found.push(name.clone());
            }
            match has {
                Type::Any => found.push(format!("{name}.a")),
                Type::Array(one) if **one == *of => {
                    found.push(format!("{name}[_]"));
                    found.push(format!("{name}[0]"));
                }
                Type::Set(one) if **one == *of => found.push(format!("{name}[_]")),
                Type::Row(all) => {
                    let fits = all.iter().enumerate().filter(|(_, one)| *one == of);
                    found.extend(fits.map(|(at, _)| format!("{name}[{at}]")));
                }
                Type::Record(all) => {
                    let fits = all.iter().filter(|(_, one)| one == of);
                    found.extend(fits.map(|(key, _)| format!("{name}.{key}")));
                }
                Type::Map(key, one) if **one == *of => {
                    found.push(format!("{name}[_]"));
                    if **key == Type::Text {
                        found.push(format!("{name}.a"));
                    }
                }
                _ => {}
            }
        }
        if self.still {
            found.retain(|text| !text.contains("[_]"));
        }
        if found.is_empty() {
            return None;
        }
        Some(found.swap_remove(self.draw.below(found.len())))
    }

    /// Returns a call whose result has this type.
    fn call(&mut self, of: &Type, depth: usize) -> Option<String> {
        let own: Vec<_> = self
            .functions
            .iter()
            .filter(|f| f.2 == *of)
            .cloned()
            .collect();
        if !own.is_empty() && self.chance(60) {
            let (name, args, _) = &own[self.draw.below(own.len())];
            return Some(self.call_of(name, args, depth));
        }
        let (number, text, any) = (Type::Number, Type::Text, Type::Any);
        let list = |of: &Type| Type::Array(Box::new(of.clone()));
        let (name, args): (&str, Vec<Type>) = match of {
            Type::Number => match self.draw.below(8) {
                0 => ("count", vec![self.some_list()]),
                1 => ("sum", vec![list(&number)]),
                2 => ("max", vec![list(&number)]),
                3 => ("abs", vec![number]),
                4 => ("to_number", vec![text]),
                5 => ("indexof", vec![text.clone(), text]),
                _ => {
                    let sign = self.draw.of(&["+", "-", "*", "/", "%"]);
                    let left = self.expr(&number, depth);
                    return Some(format!("({left} {sign} {})", self.expr(&number, depth)));
                }
            },
            Type::Text => match self.draw.below(8) {
                0 => ("concat", vec![text.clone(), list(&text)]),
                1 => ("lower", vec![text]),
                2 => ("sprintf", vec![text, list(&any)]),
                3 => ("type_name", vec![any]),
                4 => ("json.marshal", vec![any]),
                5 => ("substring", vec![text, number.clone(), number]),
                6 => ("replace", vec![text.clone(), text.clone(), text]),
                _ => {
                    let part = self.some_type(1);
                    let part = self.expr(&part, 0);
                    return Some(format!("$\"x{{{part}}}\""));
                }
            },
            Type::Bool => match self.draw.below(6) {
                0 => ("startswith", vec![text.clone(), text]),
                1 => ("is_string", vec![any]),
                2 => ("json.is_valid", vec![text]),
                3 => ("regex.match", vec![text.clone(), text]),
                _ => return Some(format!("({})", self.compare(depth))),
            },
            Type::Array(one) => match self.draw.below(6) {
                0 => ("array.concat", vec![of.clone(), of.clone()]),
                1 if **one == text => ("split", vec![text.clone(), text]),
                2 if **one == number => ("numbers.range", vec![number.clone(), number]),
                3 => ("sort", vec![of.clone()]),
                _ => return Some(self.comprehension(of, depth)),
            },
            Type::Set(one) => match self.draw.below(5) {
                0 => {
                    let sign = self.draw.of(&["&", "|", "-"]);
                    let left = self.expr(of, depth);
                    return Some(format!("({left} {sign} {})", self.expr(of, depth)));
                }
                1 => ("union", vec![Type::Set(Box::new(of.clone()))]),
                2 if **one == text => {
                    let map = Type::Map(Box::new(text), Box::new(any));
                    ("object.keys", vec![map])
                }
                _ => return Some(self.comprehension(of, depth)),
            },
            Type::Map(..) => match self.draw.below(4) {
                0 => ("object.union", vec![of.clone(), of.clone()]),
                1 => ("object.filter", vec![of.clone(), list(&text)]),
                _ => return Some(self.comprehension(of, depth)),
            },
            Type::Any => match self.draw.below(3) {
                0 => ("json.unmarshal", vec![text]),
                1 => {
                    let map = self.some_type(1);
                    let map = Type::Map(Box::new(text.clone()), Box::new(map));
                    ("object.get", vec![map, text, any])
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(self.call_of(name, &args, depth))
    }

    fn call_of(&mut self, name: &str, args: &[Type], depth: usize) -> String {
        let args: Vec<String> = args.iter().map(|one| self.expr(one, depth)).collect();
        format!("{name}({})", args.join(", "))
    }

    fn comprehension(&mut self, of: &Type, depth: usize) -> String {
        let (known, loose, still) = (self.named.len(), self.loose, self.still);
        self.still = false;
        let body = self.body(depth.min(1)).join("; ");
        let text = match of {
            Type::Array(one) => format!("[{} | {body}]", self.expr(one, depth)),
            Type::Set(one) => format!("{{{} | {body}}}", self.expr(one, depth)),
            Type::Map(key, one) => {
                let key = self.expr(key, 0);
                format!("{{{key}: {} | {body}}}", self.expr(one, depth))
            }
            _ => self.written(of, depth),
        };
        self.named.truncate(known);
        (self.loose, self.still) = (loose, still);
        text
    }

    /// Returns a literal of this type.
    fn written(&mut self, of: &Type, depth: usize) -> String {
        let several = |s: &mut Self, one: &Type| {
            let count = s.draw.below(3);
            let all: Vec<String> = (0..count).map(|_| s.expr(one, depth)).collect();
            all
        };
        match of {
            Type::Any | Type::Unsure => {
                let one = self.scalar();
                self.written(&one, depth)
            }
            Type::Null => "null".into(),
            Type::Bool => self.draw.of(&["true", "false"]).into(),
            Type::Number => self.draw.of(&["0", "1", "2.5", "-3"]).into(),
            Type::Text => self.draw.of(&["\"a\"", "\"b\"", "\"\"", "`c`"]).into(),
            Type::Array(one) => format!("[{}]", several(self, one).join(", ")),
            Type::Set(one) => match &several(self, one)[..] {
                [] => "set()".into(),
                all => format!("{{{}}}", all.join(", ")),
            },
            Type::Row(all) => {
                let all: Vec<String> = all.iter().map(|one| self.expr(one, depth)).collect();
                format!("[{}]", all.join(", "))
            }
            Type::Record(all) => {
                let mut entries = Vec::new();
                for (key, one) in all {
                    entries.push(format!("\"{key}\": {}", self.expr(one, depth)));
                }
                format!("{{{}}}", entries.join(", "))
            }
            Type::Map(key, one) => {
                let count = self.draw.below(3);
                let mut entries = Vec::new();
                for at in 0..count {
                    let key = match at {
                        0 => self.expr(key, 0),
                        _ => format!("\"{at}\""),
                    };
                    entries.push(format!("{key}: {}", self.expr(one, depth)));
                }
                format!("{{{}}}", entries.join(", "))
            }
        }
    }

    fn compare(&mut self, depth: usize) -> String {
        let of = self.some_type(1);
        let sign = self.draw.of(&["==", "==", "!=", "<", ">="]);
        let left = self.expr(&of, depth);
        format!("{left} {sign} {}", self.expr(&of, depth))
    }

    /// Returns a new variable, which may be used from now on.
    fn variable(&mut self, of: Type) -> String {
        let name = self.fresh("v");
        self.named.push((name.clone(), of));
        name
    }

    /// Returns a new variable that a `some` or an `every` declares.
    fn declare(&mut self, of: Type) -> String {
        let name = self.variable(of);
        self.declared.push(name.clone());
        name
    }

    /// Returns a pattern that destructures a value of this type.
    fn pattern(&mut self, of: &Type) -> String {
        match of {
            Type::Row(all) => {
                let all: Vec<String> = all.iter().map(|one| self.pattern(one)).collect();
                format!("[{}]", all.join(", "))
            }
            Type::Record(all) => {
                let mut entries = Vec::new();
                for (key, one) in all {
                    entries.push(format!("\"{key}\": {}", self.pattern(one)));
                }
                format!("{{{}}}", entries.join(", "))
            }
            _ if self.chance(10) => "_".into(),
            _ => self.variable(of.clone()),
        }
    }

    fn body(&mut self, depth: usize) -> Vec<String> {
        let count = 1 + self.draw.below(4);
        let mut lines: Vec<String> = (0..count).map(|_| self.statement(depth)).collect();
        if self.loose && self.chance(60) {
            let at = self.draw.below(lines.len());
            lines.rotate_left(at);
        }
        lines
    }

    fn statement(&mut self, depth: usize) -> String {
        // The `with` is made first, so that its value can't use a variable of
        // the statement.
        let with = self.chance(8).then(|| self.with());
        let text = self.plain(depth);
        match with {
            Some(with) => format!("{text} {with}"),
            None => text,
        }
    }

    fn with(&mut self) -> String {
        let value = self.some_type(1);
        let still = std::mem::replace(&mut self.still, true);
        let value = self.expr(&value, 1);
        self.still = still;
        // In OPA, an inner body of a query might never end if the replacement
        // of a document reads that document. So in queries, no replacement
        // reads documents of the package.
        let value = match self.query && value.contains("data.made.") {
            true => "null".into(),
            false => value,
        };
        let rules: Vec<String> = self
            .named
            .iter()
            .filter(|(name, _)| {
                let name = name.strip_prefix("data.made.").unwrap_or(name);
                name.starts_with('r') && !name.contains('.')
            })
            .map(|(name, _)| name.clone())
            .collect();
        match self.draw.below(6) {
            0 => format!("with input as {value}"),
            1 | 2 if !rules.is_empty() => {
                let name = rules[self.draw.below(rules.len())].clone();
                let start = if name.starts_with("data") {
                    ""
                } else {
                    "data.made."
                };
                format!("with {start}{name} as {value}")
            }
            3 | 4 if !self.functions.is_empty() && !self.within => {
                let at = self.draw.below(self.functions.len());
                let name = self.functions[at].0.clone();
                let target = if self.chance(50) {
                    let own = self.draw.below(self.functions.len());
                    self.functions[own].0.clone()
                } else {
                    self.draw
                        .of(&["count", "lower", "startswith", "concat", "time.now_ns"])
                        .into()
                };
                match self.chance(70) {
                    true => format!("with {target} as {name}"),
                    false => format!("with {target} as {value}"),
                }
            }
            _ => format!("with input.{} as {value}", self.draw.of(&NAMES)),
        }
    }

    fn plain(&mut self, depth: usize) -> String {
        match self.draw.below(16) {
            0..4 => {
                let of = self.some_type(2);
                let value = self.expr(&of, depth);
                let pattern = match self.chance(25) {
                    true => self.pattern(&of),
                    false => self.variable(of),
                };
                match (self.loose, self.chance(30)) {
                    (false, _) if pattern == "_" => value,
                    (false, _) => format!("{pattern} := {value}"),
                    (true, true) => format!("{value} = {pattern}"),
                    (true, false) => format!("{pattern} = {value}"),
                }
            }
            4 | 5 => {
                let list = self.some_list();
                let value = self.expr(&list, depth);
                let (key, one) = parts(&list);
                if self.chance(60) {
                    return format!("some {} in {value}", self.declare(one));
                }
                let key = self.declare(key);
                format!("some {key}, {} in {value}", self.declare(one))
            }
            6..9 => self.compare(depth),
            9 => {
                let list = self.some_list();
                let (key, one) = parts(&list);
                let value = self.expr(&one, 0);
                let list = self.expr(&list, depth);
                match self.chance(60) {
                    true => format!("{value} in {list}"),
                    false => format!("{}, {value} in {list}", self.expr(&key, 0)),
                }
            }
            10 if depth > 0 => {
                let known = self.named.len();
                let list = self.some_list();
                let value = self.expr(&list, 0);
                let (key, one) = parts(&list);
                let own = match self.chance(60) {
                    true => self.declare(one),
                    false => format!("{}, {}", self.declare(key), self.declare(one)),
                };
                let within = std::mem::replace(&mut self.within, true);
                let body = self.body(0).join("; ");
                self.within = within;
                self.named.truncate(known);
                format!("every {own} in {value} {{ {body} }}")
            }
            11 => {
                let (known, still) = (self.named.len(), self.still);
                self.still = true;
                let of = self.some_type(1);
                let what = match self.chance(50) {
                    true => self.compare(0),
                    false => self.expr(&of, 1),
                };
                self.named.truncate(known);
                self.still = still;
                // OPA drops `not true` if it is the only statement of a body,
                // so `not false` is used instead.
                let what = if what == "true" { "false" } else { &what };
                format!("not {what}")
            }
            // A reference with a variable as its key. The variable gets its
            // type from the reference.
            12 | 13 => {
                let Some((name, of)) = self.any_list() else {
                    return self.compare(depth);
                };
                let (key, one) = parts(&of);
                let key = self.variable(key);
                if self.loose {
                    let value = self.variable(one);
                    return format!("{value} = {name}[{key}]");
                }
                format!("some {key}; {name}[{key}]")
            }
            14 if !self.functions.is_empty() => {
                let at = self.draw.below(self.functions.len());
                let (name, args, result) = self.functions[at].clone();
                let mut args: Vec<String> = args.iter().map(|one| self.expr(one, 0)).collect();
                if self.loose && self.chance(50) {
                    args.push(self.variable(result));
                }
                format!("{name}({})", args.join(", "))
            }
            _ => {
                let of = self.some_type(1);
                self.expr(&of, depth)
            }
        }
    }

    fn any_list(&mut self) -> Option<(String, Type)> {
        let lists = self.named.iter().filter(|(_, of)| {
            matches!(
                of,
                Type::Array(_) | Type::Set(_) | Type::Map(..) | Type::Any | Type::Record(_)
            )
        });
        let lists: Vec<_> = lists.cloned().collect();
        if lists.is_empty() {
            return None;
        }
        Some(lists[self.draw.below(lists.len())].clone())
    }

    fn rule(&mut self) -> Vec<String> {
        let known = self.named.len();
        let name = self.fresh("r");
        let mut lines = Vec::new();
        let first = if self.chance(50) {
            name.clone()
        } else {
            format!("data.made.{name}")
        };
        match self.draw.below(10) {
            0..3 => {
                let of = self.some_type(2);
                if self.chance(20) {
                    lines.push(format!(
                        "default {name} := {}",
                        self.draw.of(&["1", "\"a\"", "set()", "{}", "[]", "null"])
                    ));
                }
                for _ in 0..1 + self.draw.below(2) {
                    let text = self.rule_of(&name, " := ", &of, known);
                    lines.push(text);
                }
                self.named.push((first, of));
            }
            3 => {
                let of = self.some_type(1);
                for _ in 0..1 + self.draw.below(2) {
                    lines.push(self.rule_of(&name, " contains ", &of, known));
                }
                self.named.push((first, Type::Set(Box::new(of))));
            }
            4..6 => {
                let (key, of) = (Type::Text, self.some_type(1));
                let sign = if self.chance(80) { ":=" } else { "contains" };
                for _ in 0..1 + self.draw.below(3) {
                    let (body, key) = (self.rule_body(), self.expr(&key, 1));
                    let value = self.expr(&of, 1);
                    lines.push(format!("{name}[{key}] {sign} {value} if {{ {body} }}"));
                    self.named.truncate(known);
                }
                let of = match sign {
                    ":=" => of,
                    _ => Type::Set(Box::new(of)),
                };
                self.named
                    .push((first, Type::Map(Box::new(key), Box::new(of))));
            }
            // Objects whose entries are defined one by one, some of them
            // several levels deep.
            6 => {
                let of = self.some_type(1);
                let sign = if self.chance(85) { ":=" } else { "contains" };
                for _ in 0..1 + self.draw.below(3) {
                    let key = match self.draw.below(6) {
                        0 => ".a",
                        1 => ".b",
                        2 => ".a.b",
                        3 => "[x].a",
                        4 => ".a[x]",
                        _ => "[x][x]",
                    };
                    let given = Type::Text;
                    let given = self.expr(&given, 0);
                    let body = self.rule_body();
                    let value = self.expr(&of, 1);
                    let x = if key.contains('x') {
                        format!("x := {given}; ")
                    } else {
                        String::new()
                    };
                    lines.push(format!("{name}{key} {sign} {value} if {{ {x}{body} }}"));
                    self.named.truncate(known);
                }
                self.named.push((format!("{first}.a"), Type::Unsure));
                if self.chance(50) {
                    self.named.push((
                        first,
                        Type::Map(Box::new(Type::Text), Box::new(Type::Unsure)),
                    ));
                }
            }
            _ => {
                let name = format!("f{}", self.next);
                let args: Vec<Type> = (0..1 + self.draw.below(2))
                    .map(|_| self.some_type(1))
                    .collect();
                let result = self.some_type(1);
                for _ in 0..1 + self.draw.below(2) {
                    let patterns: Vec<String> = args
                        .iter()
                        .map(|one| match self.chance(10) {
                            true => self.scalar_text(),
                            false => self.pattern(one),
                        })
                        .collect();
                    let head = format!("{name}({})", patterns.join(", "));
                    lines.push(self.rule_of(&head, " := ", &result, known));
                }
                if self.chance(10) {
                    let wild: Vec<&str> = args.iter().map(|_| "_").collect();
                    lines.push(format!("default {name}({}) := 1", wild.join(", ")));
                }
                self.functions.push((name, args, result));
            }
        }
        lines
    }

    fn scalar_text(&mut self) -> String {
        let of = self.scalar();
        self.written(&of, 0)
    }

    fn rule_body(&mut self) -> String {
        self.loose = self.chance(40);
        self.body(2).join("; ")
    }

    fn rule_of(&mut self, head: &str, sign: &str, of: &Type, known: usize) -> String {
        let body = self.rule_body();
        let value = self.expr(of, 1);
        self.named.truncate(known);
        let mut text = format!("{head}{sign}{value} if {{ {body} }}");
        if sign == " := " && self.chance(12) {
            let value = self.expr(of, 1);
            let body = self.rule_body();
            text.push_str(&format!(" else := {value} if {{ {body} }}"));
            self.named.truncate(known);
        }
        text
    }
}

/// Returns the types of the keys and of the values of a type.
fn parts(of: &Type) -> (Type, Type) {
    match of {
        Type::Array(one) => (Type::Number, (**one).clone()),
        Type::Set(one) => ((**one).clone(), (**one).clone()),
        Type::Map(key, one) => ((**key).clone(), (**one).clone()),
        Type::Record(all) => match &all[..] {
            [first, rest @ ..] if rest.iter().all(|one| one.1 == first.1) => {
                (Type::Text, first.1.clone())
            }
            _ => (Type::Text, Type::Unsure),
        },
        Type::Any => (Type::Any, Type::Any),
        _ => (Type::Unsure, Type::Unsure),
    }
}
