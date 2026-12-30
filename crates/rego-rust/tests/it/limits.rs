//! Tests that each limit ends an evaluation with its own error.

use crate::{answers, empty, p, p_with, refusal};
use rego_rust::{Engine, EvalCode, Limits, LoadCode, Options, Value, json};

/// Returns the code of the error that ends an evaluation with these limits.
#[track_caller]
fn ends(policy: &str, limits: Limits) -> EvalCode {
    let options = Options::default().with_limits(limits);
    match answers(policy, "{}", &options) {
        Ok(all) => panic!("it answers {all:?}"),
        Err(error) => error.code,
    }
}

#[test]
fn a_search_ends_when_its_steps_run_out() {
    let limits = Limits::default().with_steps(100_000);
    for policy in [
        "p if { some a in xs; some b in xs; some c in xs; a + b + c == 0 }",
        "p := count([1 | some a in xs; some b in xs; a == b + 5000])",
        "p := {[a, b] | some a in xs; some b in xs}",
        "p if every a in xs { some b in xs; b > 1000 - a }",
    ] {
        let policy = format!("xs := numbers.range(1, 1000)\n{policy}");
        assert_eq!(ends(&policy, limits), EvalCode::Budget, "{policy}");
    }
}

#[test]
fn values_end_when_their_size_runs_out() {
    let limits = Limits::default().with_size(1_000_000);
    for policy in [
        "p := numbers.range(1, 1000000000)",
        "p := net.cidr_expand(\"10.0.0.0/8\")",
        "p := net.cidr_expand(\"::ffff:10.0.0.1/31\")",
        "p := net.cidr_expand(\"::/0\")",
        "p := sprintf(\"%999999d %999999d\", [1, 1])",
        // Each step multiplies the length of the text.
        "a := \"0123456789abcdef\"\nb := replace(a, \"\", a)\nc := replace(b, \"\", b)\np := replace(c, \"\", c)",
    ] {
        assert_eq!(ends(policy, limits), EvalCode::Size, "{policy}");
    }
}

/// Returns rules that each hold the previous rule's value twice: `x0`, `x1 :=
/// [x0, x0]`, and so on.
fn doubled(name: &str, times: usize) -> String {
    let mut policy = format!("{name}0 := [\"x\"]\n");
    for i in 1..=times {
        let before = i - 1;
        policy += &format!("{name}{i} := [{name}{before}, {name}{before}]\n");
    }
    policy
}

#[test]
fn a_value_ends_at_the_size_it_would_have_written_out() {
    let policy = doubled("x", 60);
    for p in [
        "p := x60",
        "p if x60 < x59",
        "p := {x60}",
        "p := {x60: 1}",
        "p := sprintf(\"%v\", [x60])",
        "p := $\"{x60}\"",
        "p if { some x in [x60]; x == input }",
        "p if { count(input) == 2 with input as [x60, x60] }",
    ] {
        let code = ends(&format!("{policy}{p}"), Limits::default());
        assert_eq!(code, EvalCode::Size, "{p}");
    }
    // A value below the limit works like any other value.
    assert_eq!(
        crate::p(&format!("{}p := count(x20)", doubled("x", 20))),
        "2"
    );
}

#[test]
fn a_template_string_ends_at_the_size_limit_while_it_is_written() {
    let limits = Limits::default().with_size(1_000_000);
    // The length of the text is a tenth of the limit.
    let text = "t := replace(sprintf(\"%100000d\", [1]), \" \", \"a\")\n";
    let one = format!("{text}p := count($\"{{t}}\")");
    assert_eq!(crate::p(&one), "100000");
    let many = format!("{text}p := $\"{}\"", "{t}".repeat(12));
    assert_eq!(ends(&many, limits), EvalCode::Size);
}

/// Text inside a list is quoted as Go quotes it. Characters that Go doesn't
/// print are written as escapes.
#[test]
fn text_in_a_template_string_is_quoted_as_go_does() {
    let policy = r#"p := $"{["\u00ad\u200b\u00a0\u2028é日\u0000\u007f\u0378\ufeff😀\"\\\n\t"]}""#;
    let expected = r#"["\u00ad\u200b\u00a0\u2028é日\x00\x7f\u0378\ufeff😀\"\\\n\t"]"#;
    assert_eq!(crate::p(policy), json::to_json(&expected.into()));
}

#[test]
fn comparing_large_values_takes_steps() {
    // Two values with a size of at least 2 MiB, which take a few hundred bytes
    // of memory.
    let policy = doubled("x", 16) + &doubled("y", 16);
    let limits = Limits::default().with_steps(10_000);
    for p in [
        "p if x16 == y16",
        "p if x16 < y16",
        "p if [x16] = [y16]",
        "p := count({x16, y16})",
        "p := count({v | some v in [x16, y16]})",
        "p := count({x16: 1, y16: 1})",
        "p := count({v: 1 | some v in [x16, y16]})",
        "p if x16 in [y16]",
        "p if x16 in {y16}",
        "p if { some v in [y16]; v == x16 }",
        "p if { some v in [y16]; v != x16 }",
        "p contains v if some v in [x16, y16]",
        "p[v] := 1 if some v in [x16, y16]",
        "p := x16\np := y16",
        "p if { some v in [x16]; {y16: 1}[v] }",
        "f(y) if y == x16\np if f(y16)",
    ] {
        let code = ends(&format!("{policy}{p}"), limits);
        assert_eq!(code, EvalCode::Budget, "{p}");
    }
    // Comparisons that are decided at once count no steps.
    for p in ["p if x16 != y15", "p if x16 != \"a\"", "p if x16 == x16"] {
        let options = Options::default().with_limits(limits);
        let all = answers(&format!("{policy}{p}"), "{}", &options).map_err(|e| e.code);
        assert_eq!(all, Ok(vec!["true".to_string()]), "{p}");
    }
}

#[test]
fn a_chain_of_rules_ends_at_its_depth() {
    let mut policy = String::from("p := r0\n");
    for i in 0..200 {
        policy += &format!("r{i} := r{}\n", i + 1);
    }
    policy += "r200 := 1\n";
    let limits = Limits::default().with_depth(100);
    assert_eq!(ends(&policy, limits), EvalCode::Depth);
    let all = answers(&policy, "{}", &Options::default()).expect("the default depth is enough");
    assert_eq!(all, ["1"]);
}

#[test]
fn two_values_for_one_rule_are_a_conflict() {
    assert_eq!(
        ends("p := 1\np := 2", Limits::default()),
        EvalCode::Conflict
    );
    assert_eq!(
        ends(
            "p := {k: v | some k, v in {\"a\": 1}} if true\np := 2",
            Limits::default()
        ),
        EvalCode::Conflict
    );
    assert_eq!(
        ends("p := {1: x | some x in [1, 2]}", Limits::default()),
        EvalCode::Conflict
    );
}

#[test]
fn strict_mode_ends_at_a_built_in_that_fails() {
    let options = Options::default().with_strict(true);
    let error = answers("p := 1 / 0", "{}", &options).expect_err("strict");
    assert_eq!(error.code.as_str(), "eval_builtin_error");
    let error = answers("p := count(input.n)", r#"{"n": 1}"#, &options).expect_err("strict");
    assert_eq!(error.code.as_str(), "eval_type_error");
}

/// Tests nested terms around a variable that never gets a value. Fuzzing found
/// that the time to refuse such a policy doubled with each further `-`.
#[test]
fn a_nested_term_with_an_unsafe_variable_is_refused_at_once() {
    let nested = |open: &str, close: &str| {
        let (open, close) = (open.repeat(60), close.repeat(60));
        format!("p if {open}x{close}")
    };
    for (policy, code) in [
        (nested("(0 - ", ")"), LoadCode::UnsafeVar),
        (nested("[1, ", "]"), LoadCode::UnsafeVar),
        (nested("abs(", ")"), LoadCode::UnsafeVar),
        (nested("{1: ", "}"), LoadCode::UnsafeVar),
        // Every level could give a variable a value, which could cause another
        // try.
        (nested("[", ", xs[_], xs[v]]"), LoadCode::UnsafeVar),
        (each_level_binds(60), LoadCode::UnsafeVar),
    ] {
        let source = format!("package test\nxs := [1]\n{policy}");
        let error = Engine::load(&[("test.rego", &source)])
            .err()
            .unwrap_or_else(|| panic!("it loads: {policy}"));
        assert_eq!(error.code, code, "{policy}: {error}");
    }
}

fn each_level_binds(levels: usize) -> String {
    let close: String = (0..levels).map(|i| format!(", xs[v{i}]]")).collect();
    format!("p if {}x{close}", "[".repeat(levels))
}

/// A term can use a variable that gets its value from a later term.
#[test]
fn a_later_term_gives_an_earlier_one_its_variable() {
    let policy = "xs := [1, 2]\np := {pair | pair := [[[i]], xs[i]]}";
    let all = answers(policy, "{}", &Options::default()).expect("it is evaluated");
    assert_eq!(
        all,
        answers("p := {[[[0]], 1], [[[1]], 2]}", "{}", &Options::default())
            .expect("it is evaluated")
    );
}

/// The range of a number must be checked without computing its value, which can
/// have about 100,000 bits. For 20,000 numbers of that size, that takes 3 ms
/// instead of 1.6 s.
#[test]
fn numbers_with_large_exponents_are_read_quickly() {
    let started = crate::Clock::start();
    for number in ["1e19000", "1e-19000", "-3e30000"] {
        let text = format!("[{}]", vec![number; 50_000].join(","));
        assert!(json::parse(&text).is_ok());
    }
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// The parser returns to the number each time it tries another meaning of a
/// `|`, but must read the digits only once.
#[test]
fn a_number_is_read_once_however_often_it_is_parsed() {
    let policy = format!(
        "package t\np := {}{}",
        "d([x |".repeat(100),
        "7".repeat(30_000)
    );
    let started = crate::Clock::start();
    assert!(Engine::load(&[("t.rego", &policy)]).is_err());
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// Returns a limit on steps with which `p` has a result. It is the smallest one
/// if it is below 20, and otherwise at most a twentieth too high.
#[track_caller]
fn steps(policy: &str, input: &str) -> u64 {
    let answers_in = |steps: u64| {
        let limits = Limits::default().with_steps(steps);
        let options = Options::default().with_limits(limits);
        match answers(policy, input, &options) {
            Ok(all) => {
                assert_eq!(all.len(), 1, "{policy}");
                true
            }
            Err(error) => {
                assert_eq!(error.code, EvalCode::Budget, "{policy}");
                false
            }
        }
    };
    let mut enough = 1;
    while !answers_in(enough) {
        enough *= 2;
    }
    let mut short = enough / 2;
    while enough - short > 1 + enough / 20 {
        let middle = u64::midpoint(short, enough);
        *(if answers_in(middle) {
            &mut enough
        } else {
            &mut short
        }) = middle;
    }
    enough
}

/// Long numbers: `e` has seven bytes of text and almost 100,000 bits.
fn long_numbers() -> String {
    let (nines, ones) = ("9".repeat(30_000), "1".repeat(30_000));
    format!(r#"{{"e": 1e30000, "d": {nines}, "f": 0.{ones}, "t": 1e-30000, "s": "{nines}"}}"#)
}

/// Each of these calls takes between 0.1 ms and several milliseconds, so the
/// steps must reflect the length of the numbers and not only the length of
/// their text.
#[test]
fn arithmetic_counts_the_length_of_its_numbers() {
    let input = long_numbers();
    for call in [
        "input.e + input.t",
        "input.e - input.t",
        "input.e + 1",
        "input.e * input.e",
        "input.d * input.d",
        "input.f * input.f",
        "1 / input.e",
        "input.d / input.f",
        "input.d % 7",
        "abs(input.e)",
        "round(input.f)",
        "ceil(input.f)",
        "floor(input.t)",
        "sum([input.e, input.t])",
        "sum([input.e, input.d])",
        "product([input.e, input.d])",
        "bits.and(input.e, input.d)",
        "bits.or(input.e, input.d)",
        "bits.xor(input.e, input.d)",
        "bits.negate(input.d)",
        "bits.lsh(1, 100000)",
        "bits.rsh(input.d, 1)",
        "numbers.range(input.d, input.d)",
        "numbers.range_step(input.d, input.d, 1)",
        "format_int(input.d, 16)",
        "units.parse(substring(input.s, 0, 10000))",
        "units.parse_bytes(concat(\".\", [\"1\", substring(input.s, 0, 9000)]))",
    ] {
        let counted = steps(&format!("p := count([{call}])"), &input);
        assert!(counted > 60_000, "{call}: {counted}");
    }
}

/// A range with equal ends has one number, whose text also counts. `bits.and` reads two
/// numbers and writes one too.
#[test]
fn a_range_counts_all_of_its_numbers() {
    let counted = |call: &str| steps(&format!("p := count([{call}])"), &long_numbers());
    let written = counted("bits.and(input.d, input.d)");
    for call in [
        "numbers.range(input.d, input.d)",
        "numbers.range_step(input.d, input.d, 1)",
    ] {
        let own = counted(call);
        assert!(own >= written, "{call}: {own} of {written}");
    }
}

/// The steps for a list of numbers are counted while the result is computed, so
/// the evaluation can end before the list does.
#[test]
fn long_sums_and_products_end() {
    let started = crate::Clock::start();
    let list = |number: &str, count| format!(r#"{{"n": [{}]}}"#, vec![number; count].join(","));
    let digits = "7".repeat(300);
    for (call, input) in [
        ("sum(input.n)", list("1e30000", 10_000)),
        ("sum(input.n)", list("1.5e30000", 10_000)),
        ("sum(input.n)", list("1e-30000", 10_000)),
        ("product(input.n)", list(&digits, 4_000)),
        ("product(input.n)", list("1e300", 4_000)),
    ] {
        let error = answers(&format!("p := {call}"), &input, &Options::default());
        let code = error.err().map(|error| error.code);
        assert_eq!(code, Some(EvalCode::Budget), "{call}");
    }
    // Each number is the square of the previous one.
    let mut policy = String::from("x0 := input.n[0]\n");
    for i in 1..25 {
        policy += &format!("x{i} := x{0} * x{0}\n", i - 1);
    }
    let error = answers(
        &(policy + "p := x24 > 1"),
        &list("1e30000", 1),
        &Options::default(),
    );
    assert_eq!(error.map_err(|error| error.code), Err(EvalCode::Budget));
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// Numbers are compared, sorted, and hashed by their text. Computing their
/// values would take 10 ms for a set of four such numbers, and more than 20 s
/// for these loops. Ordinary numbers of every kind must not count more steps
/// because of this.
#[test]
fn long_numbers_are_compared_quickly_and_ordinary_ones_cost_nothing_more() {
    let started = crate::Clock::start();
    let policy = "ns := [input.e, input.d, input.f, input.t]
p := count([1 | some i in numbers.range(1, 2000)
  input.e != input.d; input.f < input.d; {input.e, input.d, input.f, input.t} != {i}
  sort(ns)[0] == input.t; max(ns) == input.e; {n: 1 | some n in ns}[input.d] == 1
  format_int(input.e, 10) != \"\"])";
    let options =
        Options::default().with_limits(Limits::default().with_steps(u64::MAX).with_size(u64::MAX));
    let all = answers(policy, &long_numbers(), &options).expect("it is evaluated");
    assert_eq!(all, ["2000"]);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());

    // The steps of calls on ordinary numbers, from before the length of a
    // number counted. They must stay the same.
    for (call, count) in [
        ("1 + 2", 2),
        ("0.1 + 0.2", 2),
        ("1.5 * -2.75e10", 2),
        ("9223372036854775807 + 1", 3),
        ("123456789012345678901234567890 - 0.5", 4),
        ("1e20 / 3", 2),
        ("1e20 % 7", 2),
        ("sum([1.5, 2e3, 3])", 6),
        ("product([99999999999999, 1e15, 3])", 6),
        ("sort([1.5, 2e3, 3])", 9),
        ("bits.and(255, 7)", 2),
        ("format_int(255, 16)", 2),
    ] {
        assert_eq!(steps(&format!("p := {call}"), "{}"), count, "{call}");
    }
}

/// A long text can occur many times in a list, and equal texts are compared to
/// their ends.
#[test]
fn sorting_and_sets_count_the_texts_they_compare() {
    let input = format!(r#"{{"s": "{}"}}"#, "a".repeat(1_000_000));
    let limits = Limits::default().with_size(u64::MAX);
    let options = Options::default().with_limits(limits);
    let started = crate::Clock::start();
    for call in ["sort(xs)", "max(xs)"] {
        let policy =
            format!("xs := [input.s | some i in numbers.range(1, 200000)]\np := count({call})");
        let ended = answers(&policy, &input, &options).map_err(|error| error.code);
        assert_eq!(ended, Err(EvalCode::Budget), "{call}");
    }
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
}

/// Tests exponents at the limits of 64 bits, where adding a length would
/// overflow. Test builds check for overflows. Zero can have any exponent, as in
/// OPA. All other numbers with such exponents are refused.
#[test]
fn exponents_at_the_ends_of_64_bits_are_read_without_an_overflow() {
    let most = "9223372036854775807";
    let least = "-9223372036854775808";
    let use_it = |x: &str| {
        format!(
            "p := [x == 0, x + 1, x * 3, sum([x, 1.5]), product([x, 2]), abs(x), round(x),
                ceil(x), floor(x), format_int(x, 16), bits.lsh(x, 3), count(sprintf(\"%d%x%v\", [x, x, x])) > 2] if {{
                x := {x}
            }}"
        )
    };
    for zero in ["0", "0.0", "0.00", "-0", "-0.0"] {
        for power in [most, least, "2147483648", "-2147483649"] {
            let text = format!("{zero}e{power}");
            let input = format!(r#"{{"x": {text}, "t": "{text}"}}"#);
            let x = [
                "input.x",
                "json.unmarshal(input.t)",
                "to_number(input.t)",
                "yaml.unmarshal(input.t)",
                &text,
            ];
            for x in x {
                let got = p_with(&use_it(x), &input);
                let like = "[true, 1, 0, 1.5, 0, 0, 0, 0, 0, \"0\", 0, true]";
                assert_eq!(got.replace("-0", "0"), like, "{text} {x}");
            }
        }
    }
    for digits in ["1", "10", "1.5", "-1.5", "0.001", "123.456", "9"] {
        for power in [most, least, "9223372036854775806", "-9223372036854775800"] {
            let text = format!("{digits}e{power}");
            assert!(json::parse(&text).is_err(), "{text}");
            assert!(json::parse(&format!("[{text}]")).is_err(), "{text}");
            assert!(!refusal(&format!("p := {text}")).is_empty(), "{text}");
            let input = format!(r#"{{"t": "{text}"}}"#);
            // OPA reads some of these as zero.
            for call in ["json.unmarshal", "to_number"] {
                let policy = format!("p := {call}(input.t)");
                let error = answers(&policy, &input, &Options::default()).expect_err(&text);
                assert_eq!(error.code, EvalCode::Size, "{call} {text}");
            }
            assert_eq!(p_with("p := units.parse(input.t)", &input), "undefined");
            // The text is valid JSON. In YAML, a number that is too small for a
            // `float64` is zero with its sign, and one that is too large is a
            // string.
            assert_eq!(p_with("p := json.is_valid(input.t)", &input), "true");
            let got = p_with("p := yaml.unmarshal(input.t)", &input);
            let is_small = power.starts_with('-');
            let zero = if digits.starts_with('-') { "-0" } else { "0" };
            let like = if is_small {
                zero.into()
            } else {
                format!("{text:?}")
            };
            assert_eq!(got, like, "{text}");
        }
    }
    assert_eq!(p("p := json.is_valid(\"[1e30104\")"), "false");
    assert_eq!(p("p := bits.lsh(0, 9223372036854775807)"), "0");
}

#[test]
fn an_annotation_that_nests_too_deep_is_not_called_wrong_yaml() {
    let deep = format!("{}1{}", "[".repeat(300), "]".repeat(300));
    let policy =
        format!("package t\n# METADATA\n# custom:\n#   x: {deep}\np := rego.metadata.rule()");
    let error = Engine::load(&[("t.rego", &policy)]).expect_err("too deep");
    assert_eq!(error.code, LoadCode::TooLarge, "{error}");
}

/// The steps are counted before the number is computed. When they weren't, a
/// million calls like the first one took 20 seconds and counted no steps.
#[test]
fn a_hexadecimal_text_is_measured_before_it_is_read() {
    let limits = Limits::default().with_steps(1000);
    assert_eq!(
        ends("p := to_number(\"0x1p-16384\")", limits),
        EvalCode::Budget
    );
    let started = crate::Clock::start();
    let many = "p := count([1 | some i in numbers.range(1, 100000); to_number(\"0x1p16383\") > i])";
    assert_eq!(p(many), "0");
    let took = started.elapsed();
    assert!(took.as_secs() < 10, "{took:?}");
}

/// Matching counts the length of the pattern. Otherwise, matching 20,000 rows
/// against a pattern of 10,000 keys takes 41 seconds, and only counts the steps
/// for 20,000 variables.
#[test]
fn a_match_counts_the_length_of_its_pattern() {
    let list = |of: &dyn Fn(usize) -> String| (0..1000).map(of).collect::<Vec<_>>().join(", ");
    let object = list(&|i| format!("\"k{i}\": v{i}"));
    let row = list(&|i| format!("\"k{i}\": {i}"));
    let array = list(&|i| format!("v{i}"));
    let numbers = list(&|i| i.to_string());
    for (pattern, item) in [
        (format!("{{{object}}}"), format!("{{{row}}}")),
        (format!("[{array}]"), format!("[{numbers}]")),
    ] {
        let policy = format!(
            "p := count([1 | some i in numbers.range(1, 100); {pattern} = input.row; v0 < i])"
        );
        let input = format!("{{\"row\": {item}}}");
        let within = |steps| {
            let options = Options::default().with_limits(Limits::default().with_steps(steps));
            answers(&policy, &input, &options).map_err(|error| error.code)
        };
        assert_eq!(within(50_000), Err(EvalCode::Budget));
        assert!(within(1_000_000).is_ok());
    }
}

/// The memory that a parser needs in addition to the values counts, so the
/// smallest sufficient limit is larger than the size of the value.
#[test]
fn what_a_parser_holds_counts_in_the_size() {
    let options = |size| Options::default().with_limits(Limits::default().with_size(size));
    let needs = |call: &str, given: Value| {
        let policy = format!("package t\np := count({call})\n");
        let engine = Engine::load(&[("t.rego", &*policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("a query");
        let input = Value::object(vec![("given".into(), given)]);
        let (mut below, mut enough) = (0_u64, 1 << 30);
        while enough - below > 1000 {
            let most = u64::midpoint(below, enough);
            match engine.eval(&query, &empty(), Some(&input), &options(most)) {
                Ok(_) => enough = most,
                Err(error) => {
                    assert_eq!(error.code, EvalCode::Size, "{error}");
                    below = most;
                }
            }
        }
        enough
    };
    // The value alone needs 173 KB.
    let list = format!("[{}]", "1,".repeat(1000));
    let brackets = needs("yaml.unmarshal(input.given)", list.into());
    assert!(brackets > 200_000, "{brackets}");
    // The value alone needs 1.67 MB.
    let rules = format!("package a\n{}", "a if b\n".repeat(1000));
    let rules = needs(r#"rego.parse_module("a", input.given)"#, rules.into());
    assert!(rules > 2_000_000, "{rules}");
    // The value alone needs 700 KB.
    let line = format!("package a\na if {{{}b}}\n", "b;".repeat(1000));
    let line = needs(r#"rego.parse_module("a", input.given)"#, line.into());
    assert!(line > 900_000, "{line}");
    if cfg!(any(
        feature = "crypto",
        feature = "fips",
        feature = "fips-aws-lc"
    )) {
        // The token alone needs 41 KB. Until it is signed, its payload also
        // exists as JSON.
        let sign = r#"io.jwt.encode_sign({"alg": "HS256"}, {"a": input.given}, {"kty": "oct", "k": "bWFkZS11cC1zZWNyZXQ"})"#;
        let token = needs(sign, "a".repeat(30_000).into());
        assert!(token > 60_000, "{token}");
    }
}

/// Tests that a policy with too many nested bodies is refused, and doesn't overflow
/// the stack. The limit must apply to each way to nest a body.
#[test]
fn deeply_nested_bodies_are_refused() {
    const IMPORTS: &str = "import future.keywords.not\nimport future.keywords.and\n\
                           import future.keywords.or\n\n";
    let kinds = [
        ("every x in [1] { x == 1; ", "true", " }"),
        ("every x in [1] { ", "x == 1", "; x == 1 }"),
        ("not { ", "false", " }"),
        ("x := [y | y := 1; ", "true", "]"),
        ("every x in [y | y := 1; ", "true", "] { x == 1 }"),
        ("count([1 | ", "true", "]) == 1"),
        ("true and { ", "true", " }"),
        ("{ ", "true", " } or true"),
        ("not (", "true", ")"),
    ];
    for (open, middle, close) in kinds {
        let load = |levels: usize| {
            let body = format!("{}{middle}{}", open.repeat(levels), close.repeat(levels));
            let policy = format!("package t\n\n{IMPORTS}p if {{ {body} }}\n");
            std::thread::Builder::new()
                .stack_size(1024 * 1024)
                .spawn(move || Engine::load(&[("t.rego", &policy)]).map(|_| ()))
                .expect("a thread starts")
                .join()
                .expect("the policy is read")
        };
        assert!(load(50).is_ok(), "{open}: {:?}", load(50));
        for levels in [1_000, 20_000] {
            let error = load(levels).expect_err("the policy is refused");
            assert_eq!(error.code, LoadCode::TooLarge, "{open}: {error}");
        }
    }
}
