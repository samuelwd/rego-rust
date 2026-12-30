//! Made-up calls of the built-in functions that OPA has and our engine
//! supports, except a few whose answers can't be compared.
//!
//! The arguments follow the types that OPA declares (`opa capabilities`). They
//! are drawn from lists of strings and numbers that are known to be difficult
//! for built-in functions.

mod lists;
mod raw;
mod texts;

use crate::figures;
use lists::*;
use rego_rust::{Engine, Value, json};
use std::fmt::Write as _;

/// A small random generator (xorshift): the same seed gives the same calls.
pub struct Draw(u64);

impl Draw {
    pub fn new(seed: u64) -> Draw {
        Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// Returns a number below `bound`, or zero if `bound` is zero.
    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap_or(0) % bound.max(1)
    }

    pub fn of<'t>(&mut self, list: &[&'t str]) -> &'t str {
        list[self.below(list.len())]
    }
}

/// Built-in functions whose answer depends on the machine, the time, or chance,
/// those that write to OPA's own output, and the operators `eq` and `assign`.
const LEFT_OUT: &[&str] = &[
    "rand.intn",
    "uuid.rfc4122",
    "time.now_ns",
    "print",
    "trace",
    "eq",
    "assign",
];

/// Returns the strings and numbers that a built-in function is given, chosen by
/// its name.
fn pools(name: &str) -> (&'static [&'static str], &'static [&'static str]) {
    let starts = |prefix: &str| name.starts_with(prefix);
    match name {
        "numbers.range" | "numbers.range_step" | "strings.count" | "substring" | "bits.lsh" => {
            (WORDS, SMALL)
        }
        "sprintf" => (FORMATS, NUMBERS),
        "uuid.parse" => (IDS, SMALL),
        "to_number" | "format_int" | "abs" => (FIGURES, NUMBERS),
        _ if starts("units.") => (AMOUNTS, NUMBERS),
        _ if starts("graphql.") => (GRAPHQL, SMALL),
        _ if name.ends_with("_schema") => (SCHEMAS, SMALL),
        "rego.parse_module" => (MODULES, SMALL),
        "regex.globs_match" => (GLOBS, SMALL),
        "strings.render_template" => (TEMPLATES, SMALL),
        _ if starts("regex.") => (REGEXES, SMALL),
        _ if starts("glob.") => (PATHS, SMALL),
        _ if starts("net.") => (ADDRESSES, SMALL),
        _ if starts("semver.") => (VERSIONS, SMALL),
        _ if starts("time.") => (DATES, TIMES),
        _ if starts("json.") || starts("yaml.") => (DOCUMENTS, SMALL),
        _ if starts("base64") || starts("hex.") || starts("urlquery.") || starts("uri.") => {
            (ENCODED, SMALL)
        }
        _ => (WORDS, NUMBERS),
    }
}

/// The text of one call, and the name of the built-in function that it calls.
pub struct Call {
    pub name: String,
    pub text: String,
}

/// Makes `each` calls of every built-in function that `opa capabilities` lists,
/// `Engine::load` accepts, and `LEFT_OUT` doesn't name. A function without
/// arguments gets one call. The second result has the names of the functions
/// that were left out. With `raw`, about half of the strings have changed
/// bytes, and most of these are not UTF-8. Each answer is then written in
/// Rego's notation, which shows its bytes.
pub fn all(
    capabilities: &Value,
    each: usize,
    draw: &mut Draw,
    raw: bool,
) -> (Vec<Call>, Vec<String>) {
    let mut calls = Vec::new();
    let mut left = Vec::new();
    let builtins = capabilities.get_str("builtins").and_then(Value::items);
    for builtin in builtins.unwrap_or_default() {
        let text = |key: &str| builtin.get_str(key).and_then(Value::as_str);
        let Some(name) = text("name") else { continue };
        let args = builtin
            .get_str("decl")
            .and_then(|d| d.get_str("args"))
            .and_then(Value::items)
            .unwrap_or_default();
        // Our engine refuses every schema that has a string that isn't UTF-8,
        // so there is no answer to compare.
        let endless = raw && name == "json.match_schema";
        if endless || LEFT_OUT.contains(&name) || !takes(name, args.len()) {
            left.push(name.to_string());
            continue;
        }
        // A function without arguments always gives the same answer, so one
        // call is enough.
        let count = if args.is_empty() { 1 } else { each };
        let pools = Pools::new(name, raw);
        for _ in 0..count {
            let mut text = format!("{name}(");
            for (at, arg) in args.iter().enumerate() {
                let comma = if at == 0 { "" } else { ", " };
                let term = term(arg, pools, 0, draw);
                // OPA's type checker sees `object.get` as a value of any type.
                // So it accepts every call, and the built-in function itself
                // checks its arguments.
                let _ = write!(text, "{comma}object.get({{}}, 1, {term})");
            }
            // A relation has several answers, so the call collects all of them.
            if builtin.get_str("relation").and_then(Value::as_bool) == Some(true) {
                text = format!("[x | {text}, x)]");
            } else if name == "to_number" {
                // The numbers are compared as strings, because JSON can't write
                // `5.` or `+5`.
                text = format!("sprintf(\"%v\", [{text})])");
            } else {
                text.push(')');
            }
            if raw && name != "to_number" {
                text = format!("sprintf(\"%v\", [[{text}]])");
            }
            calls.push(Call {
                name: name.into(),
                text,
            });
        }
    }
    (calls, left)
}

fn takes(name: &str, args: usize) -> bool {
    let args = vec!["1"; args].join(", ");
    Engine::load(&[("a.rego", &format!("package a\np := {name}({args})"))]).is_ok()
}

/// The values from which the arguments of a built-in function are drawn.
#[derive(Clone, Copy)]
struct Pools {
    texts: &'static [&'static str],
    numbers: &'static [&'static str],
    /// Makes another string of the kind that the function reads.
    made: Option<fn(&mut Draw) -> String>,
    /// Whether an object may have a key that isn't a string. Only some built-in
    /// functions are tested with such keys.
    any_key: bool,
    /// Whether some strings are not UTF-8.
    raw: bool,
}

impl Pools {
    fn new(name: &str, raw: bool) -> Pools {
        let (texts, numbers) = pools(name);
        let made: Option<fn(&mut Draw) -> String> = match name {
            "sprintf" => Some(texts::format),
            "to_number" | "yaml.unmarshal" | "yaml.is_valid" => Some(figures::text),
            "graph.reachable" | "graph.reachable_paths" => Some(texts::node),
            "time.parse_duration_ns" => Some(texts::duration),
            "json.unmarshal" | "json.is_valid" => Some(|draw| match draw.below(4) {
                0 => figures::text(draw),
                _ => texts::json(draw),
            }),
            "json.filter" | "json.remove" | "json.patch" => Some(texts::path),
            // These functions only get texts from their lists. A made-up `/0`
            // network, for example, would expand to four billion addresses.
            "regex.globs_match" | "net.cidr_expand" => None,
            _ if name.starts_with("regex.") => Some(texts::regex),
            _ if name.starts_with("glob.") => Some(texts::glob),
            _ if name.starts_with("uri.") => Some(texts::address),
            "net.cidr_merge" => Some(texts::block4),
            _ if name.starts_with("net.") => Some(texts::block),
            _ if name.starts_with("semver.") => Some(texts::version),
            _ if name.starts_with("units.") => Some(texts::amount),
            _ if ["base64", "hex.", "urlquery."]
                .iter()
                .any(|p| name.starts_with(p)) =>
            {
                Some(texts::encoded)
            }
            _ => None,
        };
        Pools {
            texts,
            numbers,
            made,
            any_key: ["object.", "json.marshal"]
                .iter()
                .any(|p| name.starts_with(p)),
            raw,
        }
    }

    /// Returns a string, written as in Rego and JSON. With `raw`, half of the
    /// strings are calls of `hex.decode` instead.
    fn text(self, draw: &mut Draw) -> String {
        let text = match self.made {
            Some(made) if draw.below(2) == 0 => made(draw),
            _ => draw.of(self.texts).into(),
        };
        if self.raw && draw.below(2) == 0 {
            return raw::string(text, draw);
        }
        json::to_json(&Value::from(text))
    }
}

/// Returns a term of the given type, or sometimes of another one. The type is
/// written as in `opa capabilities`.
fn term(kind: &Value, pools: Pools, depth: usize, draw: &mut Draw) -> String {
    let text = |key: &str| kind.get_str(key).and_then(Value::as_str);
    // Sometimes a value of another type is used.
    if draw.below(40) == 0 {
        return anything(pools, depth, draw);
    }
    let some = |draw: &mut Draw| if depth > 2 { 0 } else { draw.below(4) };
    match text("type").unwrap_or("any") {
        "string" => pools.text(draw),
        "number" => number(pools, draw),
        "boolean" => draw.of(&["true", "false"]).into(),
        "null" => "null".into(),
        "array" => {
            let list: Vec<String> = match (
                kind.get_str("static").and_then(Value::items),
                kind.get_str("dynamic"),
            ) {
                (Some(items), _) => items
                    .iter()
                    .map(|t| term(t, pools, depth + 1, draw))
                    .collect(),
                (None, Some(item)) => (0..some(draw))
                    .map(|_| term(item, pools, depth + 1, draw))
                    .collect(),
                (None, None) => Vec::new(),
            };
            format!("[{}]", list.join(", "))
        }
        "set" => {
            let any = Value::null();
            let of = kind.get_str("of").unwrap_or(&any);
            let list: Vec<String> = (0..some(draw))
                .map(|_| term(of, pools, depth + 1, draw))
                .collect();
            if list.is_empty() {
                "set()".into()
            } else {
                format!("{{{}}}", list.join(", "))
            }
        }
        "object" => {
            let any = Value::null();
            let dynamic = kind.get_str("dynamic");
            let value = dynamic.and_then(|d| d.get_str("value")).unwrap_or(&any);
            let mut entries: Vec<String> = Vec::new();
            for field in kind
                .get_str("static")
                .and_then(Value::items)
                .unwrap_or_default()
            {
                let key = field.get_str("key").map(json::to_json).unwrap_or_default();
                entries.push(format!(
                    "{key}: {}",
                    term(
                        field.get_str("value").unwrap_or(&any),
                        pools,
                        depth + 1,
                        draw
                    )
                ));
            }
            // All keys differ, because OPA refuses an object that has the same
            // key twice.
            let last = if pools.any_key {
                draw.of(&["\"c\"", "1", "1.0", "[1]"])
            } else {
                "\"c\""
            };
            let last = match pools.raw {
                true => draw.of(raw::KEYS),
                false => last,
            };
            for key in ["\"a\"", "\"b\"", last].iter().take(some(draw)) {
                entries.push(format!("{key}: {}", term(value, pools, depth + 1, draw)));
            }
            format!("{{{}}}", entries.join(", "))
        }
        _ => match kind.get_str("of").and_then(Value::items) {
            Some(kinds) if !kinds.is_empty() => {
                term(&kinds[draw.below(kinds.len())], pools, depth, draw)
            }
            _ => anything(pools, depth, draw),
        },
    }
}

/// Returns a number from the pool. If the pool is `NUMBERS`, half of the
/// numbers are made up.
fn number(pools: Pools, draw: &mut Draw) -> String {
    if pools.numbers.len() == NUMBERS.len() && draw.below(2) == 0 {
        return figures::number(draw);
    }
    draw.of(pools.numbers).into()
}

fn anything(pools: Pools, depth: usize, draw: &mut Draw) -> String {
    let deeper = depth + 1;
    match draw.below(if depth > 1 { 5 } else { 8 }) {
        0 | 1 => pools.text(draw),
        2 | 3 => number(pools, draw),
        4 => draw.of(&["true", "false", "null"]).into(),
        5 => format!(
            "[{}, {}]",
            anything(pools, deeper, draw),
            anything(pools, deeper, draw)
        ),
        6 => format!(
            "{{\"a\": {}, \"b\": {}}}",
            anything(pools, deeper, draw),
            anything(pools, deeper, draw)
        ),
        _ => format!(
            "{{{}, {}}}",
            anything(pools, deeper, draw),
            anything(pools, deeper, draw)
        ),
    }
}
