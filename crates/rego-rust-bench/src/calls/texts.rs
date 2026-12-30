//! Made-up strings in the small languages that built-in functions read. Most of
//! them are valid, and some break a rule.

use super::Draw;

type Make = fn(&mut Draw) -> String;

/// Returns up to `most` pieces, joined together.
fn some(draw: &mut Draw, most: usize, piece: Make) -> String {
    (0..draw.below(most + 1)).map(|_| piece(draw)).collect()
}

/// Returns an item of the list one time in six, and an empty string otherwise.
fn rarely<'t>(draw: &mut Draw, list: &[&'t str]) -> &'t str {
    if draw.below(6) == 0 {
        draw.of(list)
    } else {
        ""
    }
}

/// Returns a format for `sprintf`, with flags, widths and precisions beyond the
/// allowed range, arguments by position, and most verbs.
pub fn format(draw: &mut Draw) -> String {
    let verb = |draw: &mut Draw| {
        let mut out = String::from("%");
        out += &some(draw, 2, |draw| draw.of(&["+", "-", "#", " ", "0"]).into());
        out += rarely(draw, &["[1]", "[2]", "[0]", "[", "[x]"]);
        out += draw.of(&[
            "", "", "", "1", "5", "08", "20", "*", "70000", "1000000", "1000001",
        ]);
        out += draw.of(&[
            "", "", ".", ".0", ".1", ".3", ".20", ".*", ".400", ".65536", ".1000001",
        ]);
        out += draw.of(&[
            "d", "v", "s", "q", "x", "X", "e", "E", "f", "F", "g", "G", "b", "c", "o", "O", "U",
            "t", "T", "w", "%", "z", "\u{e9}", "",
        ]);
        out + draw.of(&["", "", "|", " "])
    };
    some(draw, 3, verb)
}

/// Returns a regular expression. The Unicode class of cased letters is never
/// used, because our engine ends the evaluation with an error if that class is
/// combined with `(?i)`.
pub fn regex(draw: &mut Draw) -> String {
    let flags = rarely(draw, &["(?i)", "(?s)", "(?m)", "(?U)", "(?im)", "(?i-s)"]);
    format!("{flags}{}", either(draw, 0))
}

fn either(draw: &mut Draw, depth: usize) -> String {
    let mut out = row(draw, depth);
    while draw.below(5) == 0 {
        out.push('|');
        out += &row(draw, depth);
    }
    out
}

fn row(draw: &mut Draw, depth: usize) -> String {
    let count = draw.below(4);
    (0..count)
        .map(|_| piece(draw, depth) + repeat(draw))
        .collect()
}

fn repeat(draw: &mut Draw) -> &'static str {
    if draw.below(3) > 0 {
        return "";
    }
    draw.of(&[
        "*", "+", "?", "*?", "+?", "??", "{2}", "{0}", "{1,2}", "{1,}", "{2,}?", "{,2}", "{2,1}",
        "{1001}", "{01}", "{1", "{a}", "**", "a{0}*",
    ])
}

fn piece(draw: &mut Draw, depth: usize) -> String {
    match draw.below(if depth > 2 { 6 } else { 8 }) {
        0..=2 => letter(draw),
        3 => draw.of(&[".", "^", "$", "\\b", "\\B", "\\A", "\\z"]).into(),
        4 => escape(draw).into(),
        5 => {
            let not = draw.of(&["", "", "^"]);
            let first = rarely(draw, &["]", "-"]);
            let members = some(draw, 3, member);
            let end = if draw.below(30) == 0 { "" } else { "]" };
            format!("[{not}{first}{members}{end}")
        }
        _ => {
            let open = draw.of(&[
                "(",
                "(",
                "(?:",
                "(?i:",
                "(?s:",
                "(?m:",
                "(?-i:",
                "(?P<n>",
                "(?<n>",
                "(?P<n1>",
                "(?P<a-b>",
                "(?P<\u{e9}>",
                "(?=",
                "(?<=",
                "(?i-:",
                "(?x:",
                "(?)",
            ]);
            let end = if draw.below(30) == 0 { "" } else { ")" };
            format!("{open}{}{end}", either(draw, depth + 1))
        }
    }
}

fn letter(draw: &mut Draw) -> String {
    draw.of(&[
        "a",
        "b",
        "c",
        "k",
        "S",
        "0",
        "9",
        "_",
        " ",
        "-",
        ",",
        ":",
        "/",
        "\u{e9}",
        "\u{17f}",
        "\u{212a}",
        "\u{3b9}",
        "\u{345}",
        "\n",
        "\u{1f600}",
        "}",
        "]",
        "{",
        "\\.",
        "\\-",
        "\\[",
    ])
    .into()
}

fn escape(draw: &mut Draw) -> &'static str {
    draw.of(&[
        "\\d",
        "\\D",
        "\\w",
        "\\W",
        "\\s",
        "\\S",
        "\\x41",
        "\\x{e9}",
        "\\x{}",
        "\\x{110000}",
        "\\07",
        "\\1",
        "\\8",
        "\\a",
        "\\t",
        "\\v",
        "\\e",
        "\\_",
        "\\\u{e9}",
        "\\h",
        "\\Z",
        "\\Qa.b\\E",
        "\\Qa",
        "\\E",
        "\\C",
        "\\pL",
        "\\PL",
        "\\pN",
        "\\p{Greek}",
        "\\p{^Lu}",
        "\\P{Lu}",
        "\\p{lu}",
        "\\p{Any}",
        "\\p{Nope}",
        "\\p{Uppercase}",
        "\\p",
    ])
}

/// Returns a member of a character class (`[…]`).
fn member(draw: &mut Draw) -> String {
    match draw.below(5) {
        0 | 1 => letter(draw),
        2 => escape(draw).into(),
        3 => draw
            .of(&["[:alpha:]", "[:^digit:]", "[:nope:]", "[:", "[", "[=a=]"])
            .into(),
        _ => draw
            .of(&[
                "a-z",
                "A-Z",
                "0-9",
                "a-",
                "-z",
                "z-a",
                "!--",
                "a-\\d",
                "\\d-a",
                "\\x41-\\x5A",
                "&&",
                "~~",
                "--",
            ])
            .into(),
    }
}

/// Returns a glob, including characters that have another meaning in regular
/// expressions.
pub fn glob(draw: &mut Draw) -> String {
    fn piece(draw: &mut Draw) -> String {
        draw.of(&[
            "*",
            "*",
            "**",
            "?",
            "a",
            "b",
            "c",
            ".",
            ":",
            "/",
            "a.b",
            "\u{e9}",
            "[abc]",
            "[!a]",
            "[a-c]",
            "[!a-c]",
            "{a,b}",
            "{a*,b?}",
            "{,a}",
            "{a,{b,c}}",
            "\\*",
            "\\{",
            "\\\\",
            "^",
            "$",
            "+",
            "|",
            "(",
            ")",
            "(?i)",
            "-",
            ",",
            "[",
            "]",
            "{",
            "}",
            " ",
        ])
        .into()
    }
    some(draw, 5, piece)
}

/// Returns one of only four node names, so that paths meet.
pub fn node(draw: &mut Draw) -> String {
    draw.of(&["a", "b", "c", "d"]).into()
}

/// Returns a path to a place that may or may not exist.
pub fn path(draw: &mut Draw) -> String {
    some(draw, 4, |draw| {
        draw.of(&["a", "/a", "/b", "/c", "/0", "/1", "/-", "/", "/a~1b", "/~0"])
            .into()
    })
}

/// Returns a duration, including the units that only OPA has.
pub fn duration(draw: &mut Draw) -> String {
    let part = |draw: &mut Draw| {
        let digits = draw.of(&[
            "0",
            "1",
            "1.5",
            ".5",
            "5.",
            "0.1",
            "0.3333333333333333333",
            "007",
            "106751",
            "2562047",
            "9223372036854775807",
            "9223372036854775808",
            "1.2.3",
            "",
        ]);
        let unit = draw.of(&[
            "ns", "us", "\u{b5}s", "\u{3bc}s", "ms", "s", "m", "h", "d", "w", "y", "D", "",
        ]);
        format!("{digits}{unit}")
    };
    format!("{}{}", rarely(draw, &["-", "+"]), some(draw, 3, part))
}

/// Returns a JSON text, which may be invalid, with halves of surrogate pairs
/// and with numbers written in many ways.
pub fn json(draw: &mut Draw) -> String {
    json_at(draw, 0)
}

fn json_at(draw: &mut Draw, depth: usize) -> String {
    let space = |draw: &mut Draw| rarely(draw, &[" ", "\n", "\t"]);
    let end = |draw: &mut Draw, usual| if draw.below(40) == 0 { "," } else { usual };
    match draw.below(if depth > 2 { 4 } else { 6 }) {
        0 => draw.of(&["null", "true", "false", "nul"]).into(),
        1 | 2 => draw
            .of(&[
                "0",
                "-0",
                "1",
                "-1",
                "1.0",
                "1.50",
                "1E2",
                "1e2",
                "1e+2",
                "1E-07",
                "-0.0",
                "0e0",
                "01",
                "1.",
                ".5",
                "+1",
                "1e400",
                "123456789012345678901234567890",
                "1e",
            ])
            .into(),
        3 => {
            let text = some(draw, 3, |draw| {
                draw.of(&[
                    "a",
                    "\u{e9}",
                    "\u{1f600}",
                    "\\n",
                    "\\/",
                    "\\\\",
                    "\\\"",
                    "\\u0041",
                    "\\ud83d\\ude00",
                    "\\ud800",
                    "\\udc00",
                    "\\uD83D",
                    "\\u00",
                    "\\x",
                    "\t",
                    "\u{7f}",
                    "<",
                    "\u{2028}",
                ])
                .into()
            });
            format!("\"{text}\"")
        }
        4 => {
            let items: Vec<String> = (0..draw.below(4))
                .map(|_| space(draw).to_string() + &json_at(draw, depth + 1))
                .collect();
            format!("[{}{}", items.join(","), end(draw, "]"))
        }
        _ => {
            let entry = |draw: &mut Draw| {
                let key = draw.of(&["\"a\"", "\"b\"", "\"\\u0061\"", "\"\\ud800\"", "\"\""]);
                format!("{key}{}:{}", space(draw), json_at(draw, depth + 1))
            };
            let entries: Vec<String> = (0..draw.below(4)).map(|_| entry(draw)).collect();
            format!("{{{}{}", entries.join(","), end(draw, "}"))
        }
    }
}

/// Returns a URL or a part of one.
pub fn address(draw: &mut Draw) -> String {
    let first = draw.of(&["http://", "https://", "//", "x://", "", ""]);
    let part = |draw: &mut Draw| {
        draw.of(&[
            "a.example",
            "HOST",
            "u:p@",
            "@",
            ":80",
            ":",
            ":8a",
            "[::1]",
            "[::1%25eth0]",
            "[::ffff:1.2.3.4]",
            "[1.2.3.4]",
            "[",
            "]",
            "/a",
            "/b c",
            "/%2F",
            "/%41",
            "%zz",
            "%",
            "%25",
            "%C3%A9",
            "\u{e9}",
            "?",
            "?x=1",
            "#",
            "#f",
            "..",
            "*",
            "+",
            ";",
            "=",
            "<",
            "\"",
            "\\",
            "^",
            "{",
            "|",
            " ",
            "\t",
            "\u{7f}",
            "&",
            "mailto:",
        ])
        .into()
    };
    format!("{first}{}", some(draw, 4, part))
}

/// Returns an IPv4 address, with or without a prefix length. Some are invalid.
pub fn block4(draw: &mut Draw) -> String {
    let count = [4, 4, 4, 4, 3, 5][draw.below(6)];
    let part = |draw: &mut Draw| {
        let usual = draw.of(&["0", "1", "10", "127", "128", "192", "224", "255"]);
        match rarely(draw, &["256", "01", "a"]) {
            "" => usual,
            odd => odd,
        }
    };
    let parts: Vec<&str> = (0..count).map(|_| part(draw)).collect();
    parts.join(".") + prefix(draw)
}

fn prefix(draw: &mut Draw) -> &'static str {
    draw.of(&[
        "",
        "",
        "/0",
        "/8",
        "/23",
        "/24",
        "/31",
        "/32",
        "/33",
        "/64",
        "/95",
        "/96",
        "/120",
        "/128",
        "/129",
        "/024",
        "/",
        "/-1",
        "/a",
        "/255.0.0.0",
    ])
}

/// Returns an IPv4 or IPv6 address, including IPv4 addresses written as IPv6.
/// Some are invalid.
pub fn block(draw: &mut Draw) -> String {
    match draw.below(4) {
        0 | 1 => block4(draw),
        2 => draw.of(&["::ffff:", "::", "1::"]).to_string() + &block4(draw),
        _ => {
            let count = [8, 8, 7, 4, 3, 9][draw.below(6)];
            let part = |draw: &mut Draw| draw.of(&["0", "1", "fe80", "ffff", "", "10000", "AB"]);
            let parts: Vec<&str> = (0..count).map(|_| part(draw)).collect();
            parts.join(":") + prefix(draw)
        }
    }
}

/// Returns a semantic version. Some are invalid.
pub fn version(draw: &mut Draw) -> String {
    let part = |draw: &mut Draw| {
        draw.of(&[
            "0",
            "1",
            "2",
            "10",
            "01",
            "",
            "x",
            "-1",
            "9223372036854775807",
            "9223372036854775808",
        ])
    };
    let count = [3, 3, 3, 3, 2, 4][draw.below(6)];
    let parts: Vec<&str> = (0..count).map(|_| part(draw)).collect();
    let more = |draw: &mut Draw| {
        draw.of(&[
            "-", "-a", "-1", "-01", "-a.b", "-a.1", "-a.", ".2", "+", "+b", "+b.1", "-rc-1",
            "-\u{e9}",
        ])
        .into()
    };
    format!(
        "{}{}{}",
        rarely(draw, &["v", " "]),
        parts.join("."),
        some(draw, 2, more)
    )
}

/// Returns a string that may be base64, hexadecimal, or a query string.
pub fn encoded(draw: &mut Draw) -> String {
    some(draw, 6, |draw| {
        draw.of(&[
            "Y", "WJj", "YWJj", "YQ", "=", "==", "-", "_", "+", "/", "\n", "\r", " ", "0", "a",
            "6f", "G", "%41", "%", "%C3%A9", "&", "a=1", ";", "\u{e9}",
        ])
        .into()
    })
}

/// Returns an amount with a unit. Either part can be missing or invalid.
pub fn amount(draw: &mut Draw) -> String {
    let number = draw.of(&[
        "1",
        "0",
        "10",
        "1.5",
        ".5",
        "5.",
        "1e3",
        "1E",
        "-1",
        "+1",
        "0x1",
        "1_0",
        "007",
        "",
        "1.2.3",
        "0.0001",
        "123456789012345678901234567890",
    ]);
    let unit = draw.of(&[
        "",
        "m",
        "k",
        "K",
        "Ki",
        "ki",
        "KI",
        "KB",
        "KiB",
        "kib",
        "M",
        "MB",
        "Mi",
        "G",
        "g",
        "Gi",
        "T",
        "P",
        "PiB",
        "E",
        "e",
        "Ei",
        "b",
        "B",
        "u",
        "n",
        "Q",
        "\u{17f}",
        "\u{212a}",
        "\u{212a}i",
    ]);
    let quote = rarely(draw, &["\"", " "]);
    format!("{quote}{number}{}{unit}{quote}", rarely(draw, &[" "]))
}
