//! What an evaluation may take of memory while rules, comprehensions, `with`
//! and queries collect, against the limit on size.
//!
//! Each shape below makes as much as its limits let it, in a process of its own,
//! as the kernel tells the peak of a whole process (`VmHWM`). `tests/bounds` does
//! the same for the built-in functions. `MEMORY_REPORT=1` prints what each took,
//! `MEMORY_SIZE=268435456` sets the limit on size, `MEMORY_ONLY=with` runs those
//! whose names begin so.
#![cfg(target_os = "linux")]

use rego_rust::{Engine, EvalCode, Limits, Options, Value};
use std::process::Command;

/// The limit on size, unless somebody asks for another.
const SIZE: u64 = 8 << 20;

/// The most that an evaluation may take: so many times the limit, and what an
/// allocator keeps for itself.
const TIMES: f64 = 3.0;
const BESIDE: u64 = 4 << 20;

/// Every pair of 3,000 numbers: more than any of these may keep.
const PAIRS: &str = "some i in input.a; some j in input.a";

/// Their rules say the same again and again, so with a large limit they keep
/// little and end.
const REPEATED: [&str; 2] = ["object with conflicts", "set of one number"];

/// Names, with the rules and the question. `$` stands for `PAIRS`.
const SHAPES: &[(&str, &str, &str)] = &[
    (
        "set of numbers",
        "p contains x if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "set of one number",
        "p contains x if { $; x := 1 }",
        "x = data.t.p",
    ),
    ("set of pairs", "p contains [i, j] if { $ }", "x = data.t.p"),
    (
        "set of texts",
        "p contains x if { $; x := format_int((i * 3000) + j, 10) }",
        "x = data.t.p",
    ),
    (
        "set of empty arrays",
        "p contains x if { $; x := [1 | j < 0] }",
        "x = data.t.p",
    ),
    (
        "object",
        "p[x] := j if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "object of texts",
        "p[x] := 1 if { $; x := format_int((i * 3000) + j, 10) }",
        "x = data.t.p",
    ),
    (
        "object of objects",
        "p[x].a := j if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "object in three levels",
        "p[x][i][j] := 1 if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "object of sets",
        "p[x] contains 1 if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "object of one set",
        "p[1] contains x if { $; x := (i * 3000) + j }",
        "x = data.t.p",
    ),
    (
        "object with conflicts",
        "p[x] := i if { $; x := j }\nq := p.none",
        "x = data.t.q",
    ),
    (
        "object in a package",
        "a.b[x] := j if { $; x := (i * 3000) + j }",
        "x = data.t",
    ),
    ("array of arrays", "p := [[i, j] | $]", "x = data.t.p"),
    (
        "array of empty arrays",
        "p := [[1 | j < 0] | $]",
        "x = data.t.p",
    ),
    ("array of objects", "p := [{\"a\": i} | $]", "x = data.t.p"),
    (
        "array of empty sets",
        "p := [{1 | j < 0} | $]",
        "x = data.t.p",
    ),
    (
        "array of short texts",
        "p := [format_int(i, 10) | $]",
        "x = data.t.p",
    ),
    (
        "array of long numbers",
        "p := [x | $; x := (i * 100000000000000000000) + j]",
        "x = data.t.p",
    ),
    (
        "array of fractions",
        "p := [x | $; x := (i / 7) + j]",
        "x = data.t.p",
    ),
    ("answers", "", "some i in input.a; some j in input.a"),
    (
        "answers with long names",
        "",
        "i_long_name_of_a_variable_of_a_question = input.a[x]; j = input.a[y]",
    ),
    (
        "with over data",
        "p := [d | $; d := data.big with data.big.z as i]",
        "x = data.t.p",
    ),
    (
        "with over data, below",
        "p := [d | $; d := data.far with data.far.big.z as i]",
        "x = data.t.p",
    ),
    (
        "with over input",
        "p := [d | $; d := input with input.z as i]",
        "x = data.t.p",
    ),
    (
        "with over rules",
        "r.s contains i if some i in input.l\np := [d | $; d := data.t.r with input.l as [i, j]]",
        "x = data.t.p",
    ),
    (
        "with over rules and data",
        "p := [d | $; d := data.big with input.l as [i]]",
        "x = data.t.p",
    ),
    (
        "with over a package",
        "p := [d | $; d := data.t with input.l as [i]]\n",
        "x = data.other.p",
    ),
    (
        "walk",
        "p := [x | $; walk(input.deep, [x, _])]",
        "x = data.t.p",
    ),
    (
        "walk of pairs",
        "p := [x | $; walk(input.deep, x)]",
        "x = data.t.p",
    ),
    (
        "tables",
        "p := [l | $; l := [x | some x in input.l]; every k in [101, 102, 103, 104, 105, 106, 107, 108] { every m in [1, 2, 3, 4] { not has(l, k + m) } }]\nhas(l, k) if k in l",
        "x = data.t.p",
    ),
    (
        "tables of objects",
        "p := [l | $; l := [{\"k\": x} | some x in input.l]; every k in [101, 102, 103, 104, 105, 106, 107, 108] { every m in [1, 2, 3, 4] { not has(l, k + m) } }]\nhas(l, k) if { some i; l[i].k == k }",
        "x = data.t.p",
    ),
];

fn main_of(shape: &str) {
    let (_, rules, query) = SHAPES
        .iter()
        .find(|(name, ..)| *name == shape)
        .expect("a shape");
    let policy = format!("package t\n{}", rules.replace('$', PAIRS));
    let big = "package big\nr contains x if some x in input.l";
    let other = "package other\nimport data.t.r\np := [d | some i in input.a; some j in input.a; d := data.t.r with input.l as [i, j]]";
    let modules = [
        ("t.rego", &*policy),
        ("big.rego", big),
        ("other.rego", other),
    ];
    let modules = if rules.contains("d := data.t with") {
        vec![
            ("t.rego", "package t\nr contains x if some x in input.l"),
            modules[2],
        ]
    } else if rules.contains("data.big with input") {
        modules[..2].to_vec()
    } else {
        modules[..1].to_vec()
    };
    let engine = Engine::load(&modules).unwrap_or_else(|error| panic!("{shape}: {error}"));
    let numbers = |count: i64| Value::array((0..count).map(Value::from).collect());
    let nested = (0..60).fold(Value::from(1), |below, _| Value::array(vec![below]));
    let input = Value::object(vec![
        ("a".into(), numbers(3000)),
        ("l".into(), numbers(64)),
        ("deep".into(), nested),
    ]);
    let big = (0..300).map(|at| (Value::from(format!("k{at}")), Value::from(at)));
    let big = Value::object(big.collect());
    let data = Value::object(vec![
        ("big".into(), big.clone()),
        ("far".into(), Value::object(vec![("big".into(), big)])),
    ]);
    let query = engine.query(query).expect("a query");
    let limits = Limits::default().with_size(size()).with_steps(1 << 40);
    let options = Options::default().with_limits(limits);
    let before = peak();
    let ended = engine.eval(&query, &data, Some(&input), &options);
    let took = peak() - before;
    let code = ended.err().map_or("none".to_owned(), |error| {
        assert_eq!(error.code, EvalCode::Size, "{shape}: {error}");
        "size".to_owned()
    });
    println!("took {took} {code}");
}

/// The most memory that this process has had, in bytes.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("a status");
    let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    let number = line.and_then(|line| line.trim().split(' ').next()?.parse::<u64>().ok());
    number.expect("a peak") * 1024
}

fn size() -> u64 {
    let asked = std::env::var("MEMORY_SIZE").ok();
    asked.and_then(|size| size.parse().ok()).unwrap_or(SIZE)
}

#[test]
fn what_is_collected_keeps_to_the_limit_on_size() {
    if let Ok(shape) = std::env::var("MEMORY_SHAPE") {
        main_of(&shape);
        return;
    }
    let only = std::env::var("MEMORY_ONLY").unwrap_or_default();
    let mut bad = String::new();
    for (name, ..) in SHAPES.iter().filter(|(name, ..)| name.starts_with(&only)) {
        let output = Command::new(std::env::current_exe().expect("a program"))
            .args([
                "--exact",
                "what_is_collected_keeps_to_the_limit_on_size",
                "--nocapture",
            ])
            .env("MEMORY_SHAPE", name)
            .output()
            .expect("it starts");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let told = text
            .lines()
            .find_map(|line| line.split_once("took ")?.1.split_once(' '));
        let Some((took, code)) = told else {
            bad += &format!(
                "{name}: {text}{}\n",
                String::from_utf8_lossy(&output.stderr)
            );
            continue;
        };
        let took: u64 = took.parse().expect("a number");
        let times = took as f64 / size() as f64;
        if std::env::var("MEMORY_REPORT").is_ok() {
            eprintln!("{times:6.2} times  {code:5} {name}");
        }
        if took > (size() as f64 * TIMES) as u64 + BESIDE
            || (code != "size" && !REPEATED.contains(name))
        {
            bad += &format!("{name}: {times:.2} times the limit on size, ended by {code}\n");
        }
    }
    assert!(bad.is_empty(), "\n{bad}");
}

/// A body was copied once for each body around it: 370 KB took 1.3 GB while it
/// loaded, 3,600 bytes for each byte. Now each shape takes at most 700.
#[test]
fn a_nested_policy_takes_little_while_it_loads() {
    let name = "a_nested_policy_takes_little_while_it_loads";
    let shapes = ["[$ | $]", "[1 | x := $]", "[1 | every x in [1] { x; $ }]"];
    if let Ok(shape) = std::env::var("MEMORY_LOAD") {
        let around = shapes[shape.parse::<usize>().expect("a number")];
        let (open, close) = around.rsplit_once('$').expect("a place");
        let open = open.replace('$', "1");
        let names: Vec<String> = (0..20_000).map(|i| format!("b{i} := {i}")).collect();
        let depth = 100;
        let body = format!("[1 | {}]", names.join("; "));
        let policy = format!(
            "package t\np := {}{body}{}",
            open.repeat(depth),
            close.repeat(depth)
        );
        let before = peak();
        assert!(Engine::load(&[("t.rego", &policy)]).is_ok());
        println!("took {} end", (peak() - before) / policy.len() as u64);
        return;
    }
    for (at, shape) in shapes.iter().enumerate() {
        let output = Command::new(std::env::current_exe().expect("a program"))
            .args(["--exact", name, "--nocapture"])
            .env("MEMORY_LOAD", at.to_string())
            .output()
            .expect("it starts");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let took = text
            .lines()
            .find_map(|line| line.split_once("took ")?.1.strip_suffix(" end"));
        let took: u64 = took.expect(&text).parse().expect("a number");
        assert!(took < 700, "{shape}: {took} for each byte");
    }
}

/// A search leaves caches of up to 4 MiB with its pattern, for each thread. They would add up
/// to 2.4 GB for the patterns of this schema, and to 1 GB in the schemas that an engine keeps.
/// All that are kept have one limit, however many schemas and threads there are.
#[cfg(feature = "json-schema")]
#[test]
fn schemas_keep_few_caches_of_their_patterns() {
    let name = "schemas_keep_few_caches_of_their_patterns";
    if std::env::var("MEMORY_SCHEMA").is_ok() {
        let patterns: Vec<String> = (0..1000)
            .map(|at| format!(r#"{{"pattern": "{at}z|[ab]+a[ab]{{12}}\\pN"}}"#))
            .collect();
        let schema = format!(r#"{{"anyOf": [{}]}}"#, patterns.join(","));
        // Letters in no order, so that each search needs thousands of states.
        let mut state = 88_172_645_463_325_252_u64;
        let mut letter = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if state >> 33 & 1 == 1 { 'a' } else { 'b' }
        };
        let text: String = (0..20_000).map(|_| letter()).collect();
        let input = Value::object(vec![
            ("schema".into(), schema.into()),
            ("text".into(), format!("\"{text}\"").into()),
        ]);
        let policy = "package t\np := json.match_schema(input.text, input.schema)[0]";
        let engine = Engine::load(&[("t.rego", policy)]).expect("it loads");
        let query = engine.query("data.t.p = false").expect("a query");
        let before = peak();
        let (data, options) = (Value::object(vec![]), Options::default());
        let answers = engine.eval(&query, &data, Some(&input), &options);
        assert_eq!(answers.expect("it ends").len(), 1);
        let one = (peak() - before) >> 20;
        let (engine, query, text) = (&engine, &query, &text);
        std::thread::scope(|scope| {
            for thread in 0..8 {
                scope.spawn(move || {
                    for number in 0..10 {
                        let one = |at| {
                            format!(r#"{{"pattern": "{thread}{number}{at}|[ab]+a[ab]{{9}}\\pN"}}"#)
                        };
                        let all: Vec<String> = (0..50).map(one).collect();
                        let input = Value::object(vec![
                            (
                                "schema".into(),
                                format!(r#"{{"anyOf": [{}]}}"#, all.join(",")).into(),
                            ),
                            ("text".into(), format!("\"{}\"", &text[..2000]).into()),
                        ]);
                        let answers =
                            engine.eval(query, &Value::null(), Some(&input), &Options::default());
                        assert_eq!(answers.expect("it ends").len(), 1);
                    }
                });
            }
        });
        assert!(one < 64, "{one} MiB for one schema");
        println!("took {} end", (peak() - before) >> 20);
        return;
    }
    let output = Command::new(std::env::current_exe().expect("a program"))
        .args(["--exact", name, "--nocapture"])
        .env("MEMORY_SCHEMA", "1")
        .output()
        .expect("it starts");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let took = text
        .lines()
        .find_map(|line| line.split_once("took ")?.1.strip_suffix(" end"));
    let took: u64 = took.expect(&text).parse().expect("a number");
    assert!(took < 128, "{took} MiB");
}
