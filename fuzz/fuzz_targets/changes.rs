#![no_main]
//! Changes a document at made-up paths, several times in a row. A refused
//! change must leave the value as it was, and a clone must never change. The
//! result must equal the same document parsed again, also in an evaluation,
//! whatever lookup tables the earlier evaluations have built.

use libfuzzer_sys::fuzz_target;
use rego_rust::{Bindings, ChangeError, Engine, EvalError, Options, Query, Value, json};
use std::sync::LazyLock;

const POLICY: &str = r#"
package fuzz

mine := [b.role | some b in data.list; b.user == input.user]
at := [i | some i; data.list[i].role == input.role]
named := [k | some k; data.map[k].role == input.role]
direct := data.map[input.user]
item := data.list[input.n].user
member if input.user in data.list
both := [b.user, count(data.list)] if { some b in data.map; b.user == input.user; b.role == "a" }
"#;

static ENGINE: LazyLock<(Engine, Query)> = LazyLock::new(|| {
    let engine = Engine::load(&[("fuzz.rego", POLICY)]).expect("the policy loads");
    let query = "x = {k: v | some k in {\"mine\", \"at\", \"named\", \"direct\", \"item\", \"member\", \"both\"}; v := data.fuzz[k]}";
    let query = engine.query(query).expect("the query loads");
    (engine, query)
});

/// The fuzzer's bytes, followed by zeros.
struct Bytes<'b>(&'b [u8]);

impl<'b> Bytes<'b> {
    fn next(&mut self) -> usize {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        usize::from(*first)
    }

    fn below(&mut self, most: usize) -> usize {
        self.next() % most
    }

    fn text(&mut self) -> String {
        let length = self.next().min(self.0.len());
        let (text, rest) = self.0.split_at(length);
        self.0 = rest;
        String::from_utf8_lossy(text).into_owned()
    }

    fn key(&mut self) -> String {
        const KEYS: [&str; 24] = [
            "a", "b", "user", "role", "list", "map", "0", "1", "2", "31", "40", "-", "+1", "01",
            "1.0", "-0", "", "~", "/", "%41", "a~1b", "\u{e9}", "1e0", "99",
        ];
        match self.next() {
            255 => "long ".repeat(1 + self.next()),
            254 => self.text(),
            at => KEYS[at % KEYS.len()].into(),
        }
    }

    fn value(&mut self, depth: usize) -> Value {
        let count = self.below(6);
        match self.below(if depth == 0 { 7 } else { 13 }) {
            0 => Value::null(),
            1 => (self.below(2) == 0).into(),
            2 => i64::try_from(self.next()).expect("a byte").into(),
            3 => {
                const NUMBERS: [&str; 5] = ["1.0", "1e0", "-2.50", "12345678901234567890", "1E400"];
                json::parse(NUMBERS[self.below(5)]).unwrap_or(Value::null())
            }
            4..=6 => self.key().into(),
            7..=8 => Value::array((0..count).map(|_| self.value(depth - 1)).collect()),
            9 => self.rows(),
            10 => {
                // Up to 1,020 levels, which is more than a document may have
                // and more than the path leaves room for.
                let levels = self.next() * 4;
                (0..levels).fold(Value::null(), |below, _| Value::array(vec![below]))
            }
            _ => {
                let entry = |_| (self.key().into(), self.value(depth - 1));
                Value::object((0..count).map(entry).collect())
            }
        }
    }

    fn row(&mut self) -> Value {
        let user = ["a", "b", "c"][self.below(3)];
        let fields = [("user", user.into()), ("role", self.value(0))];
        Value::object(fields.map(|(k, v)| (k.into(), v)).to_vec())
    }

    /// Returns 28 to 47 rows, which are sometimes too few for a lookup table.
    /// They repeat a few rows that are made from the bytes.
    fn rows(&mut self) -> Value {
        let some: Vec<Value> = (0..4).map(|_| self.row()).collect();
        let count = 28 + self.below(20);
        Value::array(
            (0..count)
                .map(|at| some[at * (at + 1) / 2 % 4].clone())
                .collect(),
        )
    }

    fn document(&mut self) -> Value {
        let Some(rows) = self.rows().items().map(<[Value]>::to_vec) else {
            return Value::object(Vec::new());
        };
        let names = (0..rows.len()).map(|at| at.to_string().into());
        Value::object(vec![
            ("list".into(), Value::array(rows.clone())),
            ("map".into(), Value::object(names.zip(rows).collect())),
            (self.key().into(), self.value(4)),
        ])
    }

    /// Returns a path that leads some way into the value, and can continue
    /// where nothing exists.
    fn path(&mut self, value: &Value) -> Vec<Value> {
        let (mut at, mut path) = (value, Vec::new());
        for _ in 0..self.below(6) {
            if let Some(items) = at.items().filter(|items| !items.is_empty()) {
                let place = self.below(items.len());
                path.push(match self.below(4) {
                    0 => Value::from(i64::try_from(place).expect("a small number")),
                    _ => place.to_string().into(),
                });
                at = &items[place];
            } else if let Some(mut entries) = at.entries().filter(|e| e.len() > 0) {
                let (key, below) = entries.nth(self.below(entries.len())).expect("it is there");
                path.push(key.clone());
                at = below;
            } else {
                break;
            }
        }
        match self.next() {
            0..128 => {}
            128..250 => path.push(self.key().into()),
            250..252 => path.push(self.value(1)),
            252..254 => {
                let key = Value::from(self.key());
                path.extend(vec![key; 4 * self.next()]);
            }
            _ => path.extend([self.key().into(), self.key().into()]),
        }
        path
    }

    fn operation(&mut self, value: &Value) -> Value {
        let path = match self.below(16) {
            0 => self.text(),
            _ => {
                let mut out = String::new();
                for key in self.path(value) {
                    let key = key.as_str().map_or_else(|| key.to_string(), str::to_owned);
                    out = out + "/" + &key.replace('~', "~0").replace('/', "~1");
                }
                out
            }
        };
        let op = match self.below(16) {
            0 => "move",
            1..=6 => "add",
            7..=11 => "replace",
            _ => "remove",
        };
        let mut fields = vec![("op".into(), op.into()), ("path".into(), path.into())];
        if op != "remove" {
            fields.push(("value".into(), self.value(3)));
        }
        Value::object(fields)
    }
}

/// Finds a key as a reference into `data` does, where a number is used as its
/// text.
fn read<'v>(value: &'v Value, path: &[Value]) -> Option<&'v Value> {
    path.iter().try_fold(value, |value, key| {
        let text = key.as_number().map(ToString::to_string);
        let text = text.as_deref().or(key.as_str());
        match value.items() {
            Some(items) => items.get(place(text?)?),
            None => (text.and_then(|text| value.get_str(text))).or_else(|| value.get(key)),
        }
    })
}

/// Returns the place in an array that a text names. `1`, `+1`, `01`, and `1.0`
/// name the same place.
fn place(text: &str) -> Option<usize> {
    let bare = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (whole, zeros) = bare.split_once('.').unwrap_or((bare, ""));
    if !(1..20).contains(&bare.len())
        || whole.contains(|c: char| !c.is_ascii_digit())
        || zeros.contains(|c| c != '0')
    {
        return None;
    }
    let at = format!("0{whole}").parse().ok()?;
    (at == 0 || !text.starts_with('-')).then_some(at)
}

fn ask(data: &Value, input: &Value) -> Result<Vec<Bindings>, EvalError> {
    let options = Options::default().with_now_ns(0);
    ENGINE.0.eval(&ENGINE.1, data, Some(input), &options)
}

/// Returns the value as text, because equal numbers can be written in two ways.
fn written(value: &Value) -> String {
    json::to_json(value)
}

fuzz_target!(|bytes: &[u8]| {
    let mut bytes = Bytes(bytes);
    let mut value = bytes.document();
    if json::parse(&written(&value)).is_err() {
        // The value has more levels than a document can have.
        return;
    }
    let mut clones: Vec<(Value, String)> = Vec::new();
    for _ in 0..12 {
        if bytes.0.is_empty() {
            break;
        }
        if bytes.below(3) == 0 {
            clones.push((value.clone(), written(&value)));
        }
        let input = Value::object(vec![
            ("user".into(), ["a", "b", "c", "0"][bytes.below(4)].into()),
            ("role".into(), bytes.value(0)),
            (
                "n".into(),
                i64::try_from(bytes.below(50)).expect("small").into(),
            ),
        ]);
        if bytes.below(2) == 0 {
            // Repeats the evaluation often enough for the engine to build
            // lookup tables.
            for _ in 0..9 {
                let _ = ask(&value, &input);
            }
        }
        let before = written(&value);
        let result: Result<(), ChangeError> = match bytes.below(4) {
            0 | 1 => {
                let (path, new) = (bytes.path(&value), bytes.value(3));
                let result = value.set_path(path.iter().cloned(), new.clone());
                if result.is_ok() {
                    assert_eq!(read(&value, &path), Some(&new));
                }
                result
            }
            2 => {
                let path = bytes.path(&value);
                let there = read(&value, &path).is_some();
                let result = value.remove_path(path.iter().cloned());
                assert_eq!(there && !path.is_empty(), result.is_ok());
                result
            }
            _ => {
                let count = 1 + bytes.below(3);
                let patch = (0..count).map(|_| bytes.operation(&value)).collect();
                value.apply_patch(&Value::array(patch))
            }
        };
        let after = written(&value);
        if let Err(error) = result {
            assert_eq!(after, before);
            assert!(error.to_string().len() < 1_200);
        }
        // A value with too many levels couldn't be parsed.
        let fresh = json::parse(&after).expect("what is written is a document");
        assert_eq!(fresh, value);
        assert_eq!(fresh.to_string(), value.to_string());
        assert_eq!(ask(&value, &input), ask(&fresh, &input));
        for (clone, text) in &clones {
            assert_eq!(&written(clone), text);
        }
    }
});
