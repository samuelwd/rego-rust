//! Arguments that are expensive for a function: long values, long values inside
//! others, parts that occur many times, and expensive constructs of each
//! language that a function parses.

use rego_rust::{Value, json};

/// Named argument values. Small examples come first where the kind has any.
pub type Shapes = Vec<(String, Value)>;

fn read(text: &str) -> Value {
    json::parse(text).expect("a shape is JSON")
}

fn list(items: impl Iterator<Item = String>) -> Vec<Value> {
    items.map(Value::from).collect()
}

fn object(entries: Vec<(&str, Value)>) -> Value {
    Value::object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn numbered(count: usize, text: impl Fn(usize) -> String) -> String {
    (0..count).map(text).collect()
}

/// Returns texts of a kind. Most are about `n` bytes long and repeat a piece of
/// the language.
fn texts(kind: &str, n: usize) -> Vec<(String, String)> {
    let many = |unit: &str| unit.repeat(n / unit.len());
    let around = |open: &str, unit: &str, close: &str| format!("{open}{}{close}", many(unit));
    let nested = |open: &str, close: &str, levels: usize| {
        format!("{}{}", open.repeat(levels), close.repeat(levels))
    };
    let units: &[&str] = match kind {
        "string" => &[
            "a", "ab", "é", "\u{ffff}", "\u{0}", "\n", " ", "%", "\"", "<", ".", "/", "ß", "'",
            "$1", "${a}", "$", "\\", "\\n", "0", "9", "-", "_", "=", "&", "#", "(", "[", "{", ":",
            "a\n", " a", "1.", "\u{2028}", "&amp;", "%41",
        ],
        "pattern" => &[
            "a",
            "a?",
            "a*",
            "a|",
            "(a)",
            "(a)?",
            "\\d",
            "\\w",
            "\\pL",
            "(?i:\\pL)",
            "(?i:\\p{any})",
            "[a-z]",
            "[^a]",
            ".*",
            "\\b",
            "\u{4e00}",
            "x{9}",
            "$",
            "(?i)k",
            "(?:a|b|c)",
            "\\p{Greek}",
            "(",
        ],
        "glob" => &[
            "a", "*", "*a", "**", "**a", "?", "{a,b}", "{a,", "[a-z]", "[!ab]", "[a]*", "[a-z]+",
            ".+", "é", "\\*",
        ],
        "json" | "schema" => &["[", "{\"a\":", "1", "\"", " ", "\\", "-"],
        "yaml" => &[
            "a", "- ", "a: 1\n", "- 1\n", "[", "{a: ", "? ", "|", "&a ", "*a ", "!a ", "# ", "\n",
            "\\x41", "\"", "'", "a\n\n",
        ],
        "query" | "sdl" => &[
            "{a",
            "a",
            "\"",
            "#",
            "@a ",
            "query{a}",
            "...",
            "type A{a:A}",
            ",",
        ],
        "module" => &[
            "a if b\n",
            "x := 1\n",
            "import data.a\n",
            "[",
            "(",
            "#",
            "# METADATA\n",
            "\"",
            "`",
            "a.",
            "1+",
            "not ",
        ],
        "template" => &[
            "{{",
            "{{.}}",
            "{{if .}}{{end}}",
            "{{range .}}{{end}}",
            "{{$a := .}}",
            "a",
            "{{print .}}",
            "{{/*",
        ],
        "format" => &[
            "%v", "%s", "%d", "%999d", "%.999f", "%[1]v", "%", "a", "%q", "%x", "%08.3f",
        ],
        "url" => &[
            "a", "a/", "%41", "a=b&", "&a", "a&", "=&", "a:", "?", "#", "[", "%ff", "é", "../", ";",
        ],
        "base64" => &["QUJD", "QUJD\n", "=", "ab", "_-", "g", "/w"],
        "pem" => &[
            "a",
            "-",
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n",
            "QUJD",
        ],
        "token" => &["QUJD", ".", "eyJh", "a.b.c", "{"],
        "version" => &[
            "1",
            "1.",
            "1h",
            "1h1ns",
            "2006-01-02T15:04:05Z07:00 ",
            "January",
            "a",
            ".0",
            "-1",
            "1.5d",
            " ",
            "0",
        ],
        "cidr" => &["1", "1.", ":", "::", "1/", "a"],
        _ => &["a"],
    };
    let mut out: Vec<(String, String)> = units
        .iter()
        .map(|unit| (format!("{unit:?} x {}", n / unit.len()), many(unit)))
        .collect();
    let more: Vec<(&str, String)> = match kind {
        "string" => vec![("one", "x".into()), ("empty", String::new())],
        "pattern" => vec![
            ("one", ".".into()),
            ("nothing", "a*?".into()),
            ("tail", ".*[^A-Z]|[A-Z]".into()),
            ("groups", "(.*)(.*)(.*)(.*)(.*)x".into()),
            ("counted", "(a{1,30}){1,30}".into()),
            // The cost depends on the number of groups and not on the length,
            // so the number doesn't depend on `n`.
            ("a thousand groups", format!("{}z", "(a)?".repeat(1_000))),
            ("many groups", format!("{}z", "(a)?".repeat(20_000))),
            ("repeated groups", format!("{}z", "(a){0,1000}".repeat(9))),
            ("deep", format!("{}a{}", "(".repeat(200), ")".repeat(200))),
            ("words", "[\\pL\\pN]{100}x".into()),
            ("names", numbered(300, |i| format!("(?P<n{i}>a)?"))),
        ],
        "glob" => vec![
            ("one", "*".into()),
            ("words", format!("{{{}b}}", many("ab,"))),
        ],
        "json" => vec![
            ("numbers", around("[", "1,", "1]")),
            ("exponents", around("[", "1e300,", "1]")),
            ("small", around("[", "1.5e-30000,", "1]")),
            ("digits", many("7")),
            ("fraction", format!("0.{}", many("7"))),
            ("halves", around("[", "\"\\ud800\",", "1]")),
            ("nested", nested("[", "]", 990)),
            ("empties", around("[", "[],", "1]")),
            (
                "keys",
                format!(
                    "{{{}\"a\":1}}",
                    numbered(n / 12, |i| format!("\"k{i}\":{i},"))
                ),
            ),
        ],
        "yaml" => vec![
            ("keys", numbered(n / 10, |i| format!("k{i}: {i}\n"))),
            (
                "flow",
                format!("{{{}}}", numbered(n / 10, |i| format!("k{i}: {i}, "))),
            ),
            ("aliases", format!("a: &a [1]\nb: [{}1]", many("*a,"))),
            (
                "merges",
                format!(
                    "a: &a {{b: 1}}\n{}",
                    numbered(n / 14, |i| format!("c{i}: {{<<: *a}}\n"))
                ),
            ),
            // The parser holds everything in a list in brackets until the list
            // ends.
            ("anchored pairs", around("[", "&a a: &a a,", "]")),
            ("anchored maps", around("[", "&a {a},", "]")),
            ("anchored items", around("[", "&a a,", "]")),
            ("tagged pairs", around("[", "!a a: !a a,", "]")),
            ("pairs", around("[", "a: a,", "]")),
            ("empty values", around("[", "b: ,", "]")),
            ("words", around("[", "a b1,1a", "]")),
            ("values alone", around("[", ",b: ", "]")),
            ("words on lines", around("[", "|\n  a\n,", "]")),
            ("comments", around("[", "a #\n", "]")),
            ("markers", around("[", "a b\n...\n", "]")),
            ("no values", around("[", ":,", "]")),
            ("no keys", around("{", "?,", "}")),
            ("no items", around("[", ",", "]")),
            ("quoted", around("[", "\"\"", "]")),
            ("quoted and plain", around("[", "\"\"a", "]")),
            (
                "names",
                format!("[{}]", numbered(n / 12, |i| format!("&n{i} a,"))),
            ),
            ("text", around("{", "\"a\": \"b\", ", "}")),
            ("nested", around("[", "[],", "]")),
            ("lists", many("- -\n")),
            ("block", format!("a: |\n{}", many("  x\n"))),
            ("folded", format!("a: >\n{}", many("  x\n\n"))),
            ("escapes", around("\"", "\\x41", "\"")),
            ("plain", format!("a {}", many("b\n\n "))),
            (
                "steps",
                format!(
                    "a: &a [x, x]\n{}",
                    numbered(26, |i| {
                        let name = |i: usize| char::from(b'a' + u8::try_from(i).unwrap_or(0));
                        if i == 0 {
                            String::new()
                        } else {
                            format!("{0}: &{0} [*{1}, *{1}]\n", name(i), name(i - 1))
                        }
                    })
                ),
            ),
        ],
        "query" => vec![
            ("small", "{a}".into()),
            (
                "fields",
                format!("{{{}}}", numbered(n / 8, |i| format!("f{i} "))),
            ),
            ("same", around("{", "a ", "}")),
            (
                "fragments",
                format!(
                    "{{...F0}} {}",
                    numbered(n / 50, |i| format!(
                        "fragment F{i} on Query {{ ...F{} a }} ",
                        i + 1
                    ))
                ),
            ),
            ("deep", nested("{a", "}", 200)),
            (
                "arguments",
                format!("{{a({})}}", numbered(n / 10, |i| format!("b{i}:1 "))),
            ),
        ],
        "sdl" => vec![
            ("small", "type Query {a: Int}".into()),
            (
                "fields",
                format!(
                    "type Query {{a: Query {}}}",
                    numbered(n / 14, |i| format!("f{i}: Int "))
                ),
            ),
            (
                "interfaces",
                format!(
                    "type Query {{a: Int}} {}",
                    numbered(n / 60, |i| {
                        let above = if i > 0 {
                            format!(" implements I{}", i - 1)
                        } else {
                            String::new()
                        };
                        format!("interface I{i}{above} {{a: Int}} ")
                    })
                ),
            ),
            (
                "union",
                format!(
                    "type Query {{a: U}} {} union U = {}",
                    numbered(n / 60, |i| format!("type T{i} {{a: Int}} ")),
                    numbered(n / 60, |i| format!("|T{i}"))
                ),
            ),
            (
                "inputs",
                format!(
                    "type Query {{a: Int}} {}",
                    numbered(n / 40, |i| format!("input A{i} {{a: A{}!}} ", i + 1))
                ),
            ),
            (
                "described",
                format!("\"\"\"{}\"\"\" type Query {{a: Int}}", many("\n  a")),
            ),
        ],
        "module" => vec![
            ("small", "package a\n".into()),
            (
                "rules",
                format!(
                    "package a\n{}",
                    numbered(n / 24, |i| format!("p{i} if input.a == {i}\n"))
                ),
            ),
            (
                "notes",
                format!("package a\n{}", many("# METADATA\n# title: a\na := 1\n\n")),
            ),
            ("list", format!("package a\nx := [{}1]", many("1, "))),
            (
                "statements",
                format!("package a\nx if {{ {}1 }}\n", many("1;")),
            ),
            ("shortest", format!("package a\n{}", many("p:=1\n"))),
            ("lines", format!("package a\np if {{\n{}}}\n", many("a\n"))),
            (
                "changed inputs",
                format!(
                    "package a\np if {{\n{}}}\n",
                    many("aax[a] with input as 1\n")
                ),
            ),
            (
                "templates",
                format!("package a\np if {{\n{}}}\n", many("$\"{a}\"\n")),
            ),
            (
                "template rules",
                format!("package a\n{}", many("p:=$`{a}`\n")),
            ),
            ("comments", format!("package a\n{}", many("#\n"))),
            (
                "deep",
                format!("package a\nx := {}1{}", "[".repeat(200), "]".repeat(200)),
            ),
        ],
        "template" => vec![
            ("loops", "{{range .}}{{range $}}{{.}}{{end}}{{end}}".into()),
            ("wide", "{{range .}}{{printf \"%999999d\" 1}}{{end}}".into()),
            (
                "escapes",
                "{{range .}}{{html $}}{{js $}}{{urlquery $}}{{end}}".into(),
            ),
            ("pipe", format!("{{{{ . {} }}}}", "| print ".repeat(500))),
            ("many pipes", format!("{{{{1{}}}}}", many("|len"))),
            ("many operands", format!("{{{{print{}}}}}", many(" 1"))),
        ],
        "format" => vec![
            ("one", "%v".into()),
            ("wide", many("%999999d")),
            ("starred", many("%*d")),
        ],
        "url" => vec![
            ("small", "http://a/b?c=d".into()),
            ("long", format!("http://a/{}?{}", many("%41"), many("a=b&"))),
        ],
        "pem" => vec![(
            "one",
            around(
                "-----BEGIN CERTIFICATE-----\n",
                "QUJD",
                "\n-----END CERTIFICATE-----\n",
            ),
        )],
        "token" => vec![
            ("small", "eyJhbGciOiJIUzI1NiJ9.e30.QUJD".into()),
            (
                "payload",
                format!("eyJhbGciOiJIUzI1NiJ9.{}.QUJD", many("QUJD")),
            ),
        ],
        "version" => vec![
            ("small", "1.2.3".into()),
            ("RFC3339", "2020-01-01T00:00:00Z".into()),
            ("fraction", format!("2020-01-01T00:00:00.{}Z", many("1"))),
            ("parts", format!("1.2.3-{}a", many("a."))),
            ("unit", format!("{}Ki", many("1"))),
        ],
        "cidr" => vec![
            ("small", "10.0.0.0/30".into()),
            ("wide", "10.0.0.0/8".into()),
            ("wide6", "::/64".into()),
        ],
        _ => vec![],
    };
    // The small texts come first.
    out.extend(more.into_iter().map(|(name, text)| (name.into(), text)));
    out.sort_by_key(|(_, text)| text.is_empty() || text.len() > 60);
    out
}

fn numbers(n: usize) -> Shapes {
    let digits = "7".repeat(n);
    let mut out = Shapes::new();
    for text in [
        "2",
        "0",
        "-1",
        "1.5",
        "16",
        "100000",
        "9223372036854775807",
        "1e18",
        "1e30000",
        "1e-30000",
    ] {
        out.push((text.into(), read(text)));
    }
    out.push(("digits".into(), read(&digits)));
    out.push(("fraction".into(), read(&format!("0.{digits}"))));
    out
}

/// Returns nested lists. Each list has the next one twice, so a large value
/// takes little memory.
fn doubled(levels: usize) -> Value {
    let twice = |below: Value, _| Value::array(vec![below.clone(), below]);
    (0..levels).fold(Value::array(vec!["abcdefgh".into()]), twice)
}

/// Returns an object whose key is a list with such an object, and so on. A key
/// is written as text, so every level doubles the escapes of the levels inside.
fn keyed(levels: usize) -> Value {
    (0..levels).fold("a\"".into(), |below, _| {
        Value::object(vec![(Value::array(vec![below]), 1.into())])
    })
}

fn deep(levels: usize) -> Value {
    (0..levels).fold(Value::array(vec![]), |below, _| Value::array(vec![below]))
}

fn members(n: usize) -> Vec<(&'static str, Vec<Value>)> {
    let long = Value::from("a".repeat(n));
    let digits = read(&"7".repeat(n / 5));
    let count = |each: usize| 0..n / each;
    let number = |i: usize| Value::from(i64::try_from(i).unwrap_or(0));
    vec![
        ("few", vec!["a".into(), "b".into()]),
        ("none", vec![]),
        ("numbers", count(8).map(number).collect()),
        ("texts", list(count(8).map(|i| format!("k{i}")))),
        ("same text", vec!["a".into(); n / 8]),
        ("one long text", vec![long.clone()]),
        ("a long text many times", vec![long; 2000]),
        (
            "long texts",
            list((0..40).map(|i| format!("{}{i}", "a".repeat(n / 4)))),
        ),
        ("digits many times", vec![digits; 500]),
        (
            "exponents",
            count(16).map(|i| read(&format!("{i}e29990"))).collect(),
        ),
        (
            "many exponents",
            count(16)
                .map(|i| {
                    read(&format!(
                        "1e{}",
                        i64::try_from(i % 60_000).unwrap_or(0) - 30_000
                    ))
                })
                .collect(),
        ),
        (
            "lists",
            (0..200)
                .map(|i| Value::array(count(1000).map(|k| number(k * (i + 1))).collect()))
                .collect(),
        ),
        (
            "one list many times",
            vec![Value::array(count(100).map(number).collect()); 2000],
        ),
        (
            "sets",
            (0..200)
                .map(|i| Value::set(count(1000).map(|k| number(k * (i + 1))).collect()))
                .collect(),
        ),
        (
            "objects",
            (0..200)
                .map(|i| {
                    Value::object(
                        count(1000)
                            .map(|k| (format!("k{}", k * (i + 1)).into(), number(k)))
                            .collect(),
                    )
                })
                .collect(),
        ),
        (
            "raw",
            count(8)
                .map(|i| {
                    Value::from_bytes(vec![0xff, i.to_le_bytes()[0], i.to_le_bytes()[1], b'a'])
                })
                .collect(),
        ),
        (
            "doubled",
            vec![doubled(20), doubled(20), Value::set(vec![doubled(20)])],
        ),
        ("deep", vec![deep(990); 20]),
        ("keyed", vec![keyed(28)]),
    ]
}

fn objects(n: usize) -> Shapes {
    let count = |each: usize| 0..n / each;
    let number = |i: usize| Value::from(i64::try_from(i).unwrap_or(0));
    let long = |unit: &str| Value::from(unit.repeat(n / unit.len()));
    let of = |entries: Vec<(Value, Value)>| Value::object(entries);
    let many = Value::array(vec!["".into(); n / 8]);
    let raw = Value::from_bytes(b"\xff&".repeat(n / 2));
    [
        ("small", object(vec![("a", "b".into())])),
        ("empty", Value::object(vec![])),
        (
            "keys",
            of(count(16)
                .map(|i| (format!("k{i}").into(), number(i)))
                .collect()),
        ),
        (
            "text values",
            of(count(16)
                .map(|i| (format!("{}{i}", "a".repeat(i % 50)).into(), "b".into()))
                .collect()),
        ),
        (
            "number keys",
            of(count(16).map(|i| (number(i), "a".into())).collect()),
        ),
        (
            "list keys",
            of(count(32)
                .map(|i| (Value::array(vec![1.into(), number(i)]), "a".into()))
                .collect()),
        ),
        (
            "a long key with many items",
            of(vec![(long("&"), many.clone())]),
        ),
        ("a raw key with many items", of(vec![(raw, many)])),
        (
            "long keys and values",
            of((0..40)
                .map(|i| (format!("{}{i}", "a".repeat(n / 4)).into(), long("a")))
                .collect()),
        ),
        ("one long value", object(vec![("a", long("a"))])),
        ("doubled", object(vec![("a", doubled(20))])),
        ("deep", object(vec![("a", deep(990))])),
        ("keyed", keyed(28)),
        ("keyed less", keyed(16)),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value))
    .collect()
}

/// Returns arguments in formats used by particular built-in functions, such
/// as graphs, time values, and lists of paths.
fn special(kind: &str, n: usize) -> Shapes {
    let long = |unit: &str| Value::from(unit.repeat(n / unit.len()));
    let number = |i: usize| Value::from(i64::try_from(i).unwrap_or(0));
    let named = |entries: Vec<(&str, Value)>| -> Shapes {
        entries
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect()
    };
    match kind {
        "time" => {
            let time =
                |parts: Vec<Value>| Value::array([vec![(1_i64 << 60).into()], parts].concat());
            named(vec![
                ("small", number(1)),
                ("a zone", time(vec!["America/New_York".into()])),
                ("a long zone", time(vec![long("a/")])),
                ("a layout", time(vec!["UTC".into(), long("2006-01-02 ")])),
                ("days", time(vec!["UTC".into(), long("Monday ")])),
                ("fractions", time(vec!["UTC".into(), long(".000")])),
                ("no layout", time(vec!["UTC".into(), long("J")])),
            ])
        }
        "layout" => named(vec![
            ("small", object(vec![("pretty", true.into())])),
            ("a long indent", object(vec![("indent", long("x"))])),
            ("a long prefix", object(vec![("prefix", long("x"))])),
            ("a long option", Value::object(vec![(long("x"), 1.into())])),
            (
                "an option in keys",
                Value::object(vec![(keyed(28), 1.into())]),
            ),
        ]),
        "request" => {
            let request = |url: Value, more: Vec<(&str, Value)>| {
                let method = vec![("method", "get".into()), ("url", url)];
                object([method, more].concat())
            };
            let url = || Value::from("http://a/");
            let headers = Value::object(
                (0..n / 16)
                    .map(|i| (format!("h{i}").into(), "a  b".into()))
                    .collect(),
            );
            named(vec![
                ("small", request(url(), vec![])),
                (
                    "a long url",
                    request(format!("http://a/{}", "a=b&".repeat(n / 4)).into(), vec![]),
                ),
                (
                    "a long query",
                    request(format!("http://a/?{}", "%41&".repeat(n / 4)).into(), vec![]),
                ),
                (
                    "a long path",
                    request(format!("http://a/{}", "../a/".repeat(n / 5)).into(), vec![]),
                ),
                ("a long body", request(url(), vec![("body", long("\""))])),
                ("a raw body", request(url(), vec![("raw_body", long("a"))])),
                ("headers", request(url(), vec![("headers", headers)])),
                (
                    "a long header",
                    request(
                        url(),
                        vec![("headers", Value::object(vec![(long("A"), long(" "))]))],
                    ),
                ),
                (
                    "a doubled body",
                    request(url(), vec![("body", doubled(20))]),
                ),
                ("a keyed body", request(url(), vec![("body", keyed(28))])),
            ])
        }
        "aws" => {
            let config = |key: Value, session: Value| {
                object(vec![
                    ("aws_access_key", "a".into()),
                    ("aws_secret_access_key", key),
                    ("aws_service", "s3".into()),
                    ("aws_region", "b".into()),
                    ("aws_session_token", session),
                ])
            };
            named(vec![
                ("small", config("a".into(), "".into())),
                ("a long key", config(long("a"), "".into())),
                ("a long session", config("a".into(), long("a"))),
            ])
        }
        "key" => named(vec![
            (
                "small",
                object(vec![("kty", "oct".into()), ("k", "QUJD".into())]),
            ),
            (
                "a long key",
                object(vec![("kty", "oct".into()), ("k", long("QUJD"))]),
            ),
        ]),
        "graph" => {
            let node = |i: usize| Value::from(format!("k{i}"));
            let graph = |count: usize, to: &dyn Fn(usize) -> Vec<Value>| {
                Value::object((0..count).map(|i| (node(i), Value::array(to(i)))).collect())
            };
            named(vec![
                ("small", graph(2, &|i| vec![node(i + 1)])),
                ("a chain", graph(n / 16, &|i| vec![node(i + 1)])),
                (
                    "two each",
                    graph(n / 16, &|i| vec![node(i + 1), node(i + 2)]),
                ),
                ("all", graph(40, &|_| (0..40).map(node).collect())),
                (
                    "long names",
                    Value::object(vec![(long("a"), Value::array(vec![long("a"); 1000]))]),
                ),
            ])
        }
        "sets" => members(n)
            .into_iter()
            .map(|(name, items)| {
                (
                    name.to_owned(),
                    Value::set(vec![
                        Value::set(items.clone()),
                        Value::set(items.into_iter().step_by(2).collect()),
                    ]),
                )
            })
            .collect(),
        "paths" => {
            let path = |unit: &str| Value::array(vec![long(unit); 200]);
            named(vec![
                ("small", Value::array(vec!["a/b".into()])),
                (
                    "many",
                    Value::array(list((0..n / 16).map(|i| format!("a/b/{i}/c")))),
                ),
                ("long", path("a/")),
                ("escaped", path("~1")),
                (
                    "lists",
                    Value::array(vec![Value::array(vec!["a".into(); n / 8]); 200]),
                ),
                (
                    "long keys",
                    Value::array(list((0..200).map(|i| format!("{}{i}", "a".repeat(n / 8))))),
                ),
            ])
        }
        "patches" => {
            let patch = |op: &str, path: Value, more: (&str, Value)| {
                object(vec![("op", op.into()), ("path", path), more])
            };
            named(vec![
                (
                    "small",
                    Value::array(vec![patch("add", "/k".into(), ("value", 1.into()))]),
                ),
                (
                    "adds",
                    Value::array(vec![patch("add", "/k1".into(), ("value", 1.into())); 5000]),
                ),
                (
                    "copies",
                    Value::array(
                        (0..40)
                            .map(|i| patch("copy", format!("/x{i}").into(), ("from", "".into())))
                            .collect(),
                    ),
                ),
                (
                    "tests",
                    Value::array(vec![patch("test", "/a".into(), ("value", long("a"))); 5000]),
                ),
                (
                    "long paths",
                    Value::array(vec![patch("add", long("/a"), ("value", 1.into())); 1000]),
                ),
            ])
        }
        "cidrs" => {
            let v4 = |i: usize| {
                format!(
                    "{}.{}.{}.0/{}",
                    i % 223 + 1,
                    i / 256 % 256,
                    i % 256,
                    8 + i % 20
                )
            };
            let v6 = |i: usize| format!("{:x}:{:x}::/{}", i % 65535, i / 7 % 65535, 16 + i % 100);
            named(vec![
                ("small", Value::array(vec!["10.0.0.0/8".into()])),
                ("many", Value::array(list((0..n / 16).map(v4)))),
                ("many of 128 bits", Value::array(list((0..n / 16).map(v6)))),
                (
                    "nested",
                    Value::array(
                        (0..n / 16)
                            .map(|i| Value::array(vec![v4(i).into(), number(i)]))
                            .collect(),
                    ),
                ),
                ("a long one", Value::array(vec![long("1"); 2000])),
                ("a long key", Value::object(vec![(long("1"), long("1"))])),
                (
                    "keys",
                    Value::object((0..n / 16).map(|i| (number(i), v4(i).into())).collect()),
                ),
            ])
        }
        _ => vec![],
    }
}

/// Returns JSON schemas that cause much work. Some are small, and some grow
/// with `n`.
fn schemas(n: usize) -> Shapes {
    let texts = [
        ("small", r#"{"type": "string"}"#.to_owned()),
        ("itself", r##"{"$ref": "#"}"##.into()),
        ("unique", r#"{"uniqueItems": true}"#.into()),
        (
            "formats",
            r#"{"items": {"format": "regex"}, "format": "regex"}"#.into(),
        ),
        (
            "all",
            format!(
                r#"{{"allOf": [{}{{}}]}}"#,
                r#"{"type": "object"},"#.repeat(n / 18)
            ),
        ),
        (
            "groups",
            format!(r#"{{"pattern": "{}z"}}"#, "(a)?".repeat(1_000)),
        ),
        (
            "patterns",
            format!(
                r#"{{"patternProperties": {{{}"a": {{}}}}}}"#,
                numbered(300, |i| format!(r#""(a|b){{{}}}c": {{}},"#, i % 90))
            ),
        ),
        (
            "deep",
            format!("{}{{}}{}", r#"{"items":"#.repeat(300), "}".repeat(300)),
        ),
        (
            "values",
            format!(r#"{{"enum": [{}1]}}"#, "[1,2],".repeat(n / 6)),
        ),
        ("a long type", format!(r#"{{"type": "{}"}}"#, "a".repeat(n))),
        (
            "a long name",
            format!(r#"{{"{}": 1, "required": ["{0}"]}}"#, "a".repeat(n)),
        ),
        (
            "divisor",
            format!(
                r#"{{"multipleOf": 1e-300, "maximum": {}}}"#,
                "9".repeat(2000)
            ),
        ),
        (
            "doubling",
            format!(
                r##"{{"definitions": {{{}"z": {{}}}}, "$ref": "#/definitions/d0"}}"##,
                numbered(500, |i| {
                    let to = if i < 499 { i + 1 } else { i };
                    let one = format!(r##"{{"$ref": "#/definitions/d{to}"}}"##);
                    format!(r#""d{i}": {{"allOf": [{one}, {one}]}},"#)
                })
            ),
        ),
    ];
    texts
        .into_iter()
        .map(|(name, text)| (name.into(), read(&text)))
        .collect()
}

/// Returns the arguments of a kind. `n` sets the size of the long ones.
pub fn shapes(kind: &str, n: usize) -> Shapes {
    let lists = |make: fn(Vec<Value>) -> Value| -> Shapes {
        members(n)
            .into_iter()
            .map(|(name, items)| (name.to_owned(), make(items)))
            .collect()
    };
    let strings = |kind: &str| -> Shapes {
        texts(kind, n)
            .into_iter()
            .map(|(name, text)| (name, text.into()))
            .collect()
    };
    let mut out = match kind {
        "number" => numbers(n),
        "array" => lists(Value::array),
        "set" => lists(Value::set),
        "list" => [lists(Value::array), lists(Value::set)].concat(),
        "object" => objects(n),
        "strings" => [strings("string"), lists(Value::array)].concat(),
        "schema" => [schemas(n), objects(n)].concat(),
        "document" => [objects(n), lists(Value::array)].concat(),
        "any" => {
            let some = strings("string").into_iter().step_by(4);
            [
                objects(n),
                lists(Value::array),
                lists(Value::set),
                numbers(n),
                some.collect(),
            ]
            .concat()
        }
        "time" | "layout" | "request" | "aws" | "key" | "graph" | "sets" | "paths" | "patches"
        | "cidrs" => special(kind, n),
        text => {
            let mut out = strings(text);
            out.push(("raw".into(), Value::from_bytes(b"a\xff".repeat(n / 2))));
            if text != "string" {
                out.extend(strings("string").into_iter().step_by(5));
            }
            out
        }
    };
    if matches!(kind, "key" | "layout" | "aws" | "request" | "graph") {
        out.extend(objects(n));
    }
    out
}
