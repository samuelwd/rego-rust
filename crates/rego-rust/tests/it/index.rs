//! The rule index: what it reads, and that policies and inputs made to be
//! large or slow do not make it so. That it changes no answer is held by the
//! bench crate's `tests/it/groups.rs` too, on made-up policies.

use crate::answers;
use rego_rust::{Engine, EvalCode, EvalError, Limits, Options, Value, json};
use std::fmt::Write as _;

/// `count` rules of the set `p`, whose bodies have their number for `N`.
fn rules(count: usize, body: &str) -> String {
    let mut policy = String::from("package t\n");
    for at in 0..count {
        let body = body.replace('N', &at.to_string());
        let _ = writeln!(policy, "p contains {at} if {{ {body} }}");
    }
    policy
}

/// What `p` is looked up by, or `none`.
#[track_caller]
fn looked_up_by(policy: &str) -> String {
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let lines = engine.indexes();
    let own = lines
        .iter()
        .find_map(|line| line.strip_prefix("data.t.p: "));
    own.unwrap_or("none").into()
}

/// How many members `p` has, with the index and without: both must agree.
#[track_caller]
fn counted(policy: &str, input: &str, steps: u64) -> Result<String, EvalError> {
    let modules = [("t.rego", policy)];
    let input = json::parse(input).expect("the input is JSON");
    let options = Options::default().with_limits(Limits::default().with_steps(steps));
    let count = |engine: Engine, options: &Options| {
        let query = engine
            .query("x := count(data.t.p)")
            .expect("the query loads");
        let results = engine.eval(&query, &Value::object(Vec::new()), Some(&input), options)?;
        Ok(results[0]["x"].to_string())
    };
    let with = count(Engine::load(&modules).expect("the policy loads"), &options);
    let plain = Engine::load_unindexed(&modules).expect("the policy loads");
    let without: Result<String, EvalError> = count(plain, &Options::default());
    if let (Ok(with), Ok(without)) = (&with, &without) {
        assert_eq!(with, without);
    }
    with
}

#[test]
fn the_index_reads_every_form_that_policies_use() {
    let one = "5 by input[\"t\"]; 0 always";
    let each = "5 by input[\"t\"][_]; 0 always";
    for (body, by) in [
        ("input.t == N", one),
        ("N = input.t", one),
        ("input.t in {\"x\", N}", one),
        ("input.t in [\"x\", N]", one),
        ("startswith(input.t, \"N\")", one),
        ("endswith(input.t, \"N\")", one),
        ("contains(input.t, \"N\")", one),
        ("glob.match(\"N*\", [\":\"], input.t)", one),
        ("glob.match(\"a:*:N\", [\":\"], input.t)", one),
        ("x := input.t; startswith(x, \"N\")", one),
        ("N in input.t", each),
        ("input.t[_] == N", each),
        ("some x in input.t; x == N", each),
        ("some x in input.t; startswith(x, \"N\")", each),
        (
            "some x in input.t; x.k == N",
            "5 by input[\"t\"][_][\"k\"]; 0 always",
        ),
        ("[N, x] = input.t", "5 by input[\"t\"][0]; 0 always"),
        ("{\"k\": N} = input.t", "5 by input[\"t\"][\"k\"]; 0 always"),
        // The place that tells the rules apart, not the first one.
        ("input.kind == \"x\"; input.t == N", one),
        // What comes before cannot end the evaluation.
        ("count(input.l) > 1; input.t == N", one),
        ("calm; input.t == N", one),
    ] {
        let policy = rules(5, body) + "\ncalm if input.a\n\ncalm if input.b\n";
        assert_eq!(looked_up_by(&policy), by, "{body}");
    }
    let function = rules(0, "")
        + "p := f(input.t)\nf(1) := 1\nf(2) := 2\nf(x) := 3 if x == 3\nf(x) := 4 if startswith(x, \"a\")\n";
    let engine = Engine::load(&[("t.rego", &function)]).expect("the policy loads");
    assert_eq!(engine.indexes(), ["data.t.f: 4 by argument 0; 0 always"]);
}

#[test]
fn what_is_not_certain_is_always_tried() {
    let hundred: Vec<String> = (0..101).map(|i| i.to_string()).collect();
    let large = format!("input.t in {{{}, 9N}}", hundred.join(", "));
    let long = format!("contains(input.t, \"{}N\")", "a".repeat(5000));
    for body in [
        "not input.t == N",
        "input.t != N",
        "input.t > N",
        "every x in input.t { x == N }",
        "lower(input.t) == \"N\"",
        "regex.match(\"^N\", input.t)",
        "glob.match(\"{a,N}*\", [], input.t)",
        "glob.match(\"a[N\", [], input.t)",
        "glob.match(\"N*\", [\"ab\"], input.t)",
        "startswith(input.t, \"N\") with input.t as \"0\"",
        "startswith(\"N\", input.t)",
        "input.t == data.t.other[N]",
        // `clash` may end the evaluation, and so may what `replace` cuts.
        "clash; input.t == N",
        "replace(input.a, \"\", \"-\") == \"x\"; input.t == N",
        &large,
        &long,
    ] {
        let policy = rules(5, body)
            + "\nother := [1, 1, 1, 1, 1]\n\nclash := 1 if input.a\n\nclash := 2 if input.b\n";
        assert_eq!(looked_up_by(&policy), "none", "{body}");
    }
    // Three are too few.
    assert_eq!(looked_up_by(&rules(3, "input.t == N")), "none");
}

/// Four rules that give `p` nothing for this input, so that there is an index.
const FILL: &str = "p := 9 if input.t == \"q\"\np := 9 if input.t == \"r\"\np := 9 if input.t == \"s\"\np := 9 if input.t == \"u\"\n";

#[test]
fn the_index_hides_no_error_and_keeps_the_order() {
    let strict = Options::default().with_strict(true);
    let code = |policy: &str, options: &Options| {
        answers(policy, r#"{"t": "x", "a": "n"}"#, options).map_err(|e| e.code)
    };
    // The first rule is always tried, and its conflict comes before `true`.
    let clash = "clash := 1 if input.a\nclash := 2 if input.t\n";
    let policy = format!(
        "{clash}{}p := 9 if clash\np := 9 if input.t == \"x\"\n",
        FILL
    );
    assert_eq!(code(&policy, &Options::default()), Err(EvalCode::Conflict));
    // The conflict comes before the comparison that fails.
    let policy = format!("{clash}{}p := 9 if {{ clash; input.t == \"y\" }}\n", FILL);
    assert_eq!(code(&policy, &Options::default()), Err(EvalCode::Conflict));
    // In strict mode a built-in's error before it does the same.
    let policy = format!(
        "{}p := 9 if {{ to_number(input.a); input.t == \"y\" }}\n",
        FILL
    );
    assert_eq!(code(&policy, &Options::default()), Ok(vec![]));
    assert_eq!(code(&policy, &strict), Err(EvalCode::Builtin));
    // Of equal members the first one's text stays.
    let mut policy = String::from("p contains 1.0 if input.a\np contains 1 if input.t == \"x\"\n");
    policy += &FILL.replace(":=", "contains");
    assert_eq!(code(&policy, &strict), Ok(vec!["{1.0}".into()]));
}

#[test]
fn a_replaced_function_decides_nothing() {
    let policy = "f(_, _) := true\nq if startswith(input.t, \"a\")\nq if startswith(input.t, \"b\")\nq if startswith(input.t, \"c\")\nq if startswith(input.t, \"d\")\np if q with startswith as f\n";
    let answer = answers(policy, r#"{"t": "x"}"#, &Options::default());
    assert_eq!(answer.expect("it evaluates"), ["true"]);
}

#[test]
fn equal_numbers_are_found_however_they_are_written() {
    let mut policy = String::from("package t\n");
    for number in [
        "1", "1.0", "1e0", "10e399", "1e400", "0.10", "1e-1", "-0", "0",
    ] {
        let _ = writeln!(policy, "p contains \"{number}\" if input.t == {number}");
    }
    for (number, many) in [
        ("1.00", "3"),
        ("1e400", "2"),
        ("0.1", "2"),
        ("0.0", "2"),
        ("2", "0"),
    ] {
        let input = format!("{{\"t\": {number}}}");
        let found = counted(&policy, &input, 1000).expect("it evaluates");
        assert_eq!(found, many, "{number}");
    }
}

/// Texts that hold or start one another many times over, a long text, a long
/// list and a deep value: a lookup takes about as many steps as there is to
/// read, never that times the rules.
#[test]
fn a_lookup_stays_cheap_on_what_is_made_to_be_slow() {
    let long = "a".repeat(200_000);
    let text = format!("{{\"t\": \"{long}\"}}");
    let list = format!("{{\"t\": [{}]}}", vec!["\"aaaaaaaa\""; 20_000].join(","));
    let nested = |body: &str| {
        let mut policy = String::from("package t\n");
        for at in 1..500 {
            let body = body.replace('N', &"a".repeat(at));
            let _ = writeln!(policy, "p contains {at} if {{ {body} }}");
        }
        policy
    };
    for (policy, input, steps, many) in [
        (nested("contains(input.t, \"Nb\")"), &text, 13_000, "0"),
        (nested("startswith(input.t, \"Nb\")"), &text, 200, "0"),
        (nested("endswith(input.t, \"Nb\")"), &text, 200, "0"),
        (rules(500, "input.t == \"N\""), &text, 100, "0"),
        (
            nested("some x in input.t; startswith(x, \"Nb\")"),
            &list,
            25_000,
            "0",
        ),
        (rules(500, "\"N\" in input.t"), &list, 25_000, "0"),
    ] {
        let found = counted(&policy, input, steps).expect("the steps are enough");
        assert_eq!(found, many);
    }
    // Every search is met thousands of times: the rules are then all tried.
    let found = counted(&nested("contains(input.t, \"N\")"), &text, 100_000_000);
    assert_eq!(found.expect("the steps are enough"), "499");
    // A text as long as this one still counts against the budget.
    let error = counted(&nested("contains(input.t, \"Nb\")"), &text, 10_000);
    assert_eq!(error.map_err(|e| e.code), Err(EvalCode::Budget));
}

#[test]
fn an_index_has_a_largest_size() {
    // 3,000 searches of 1,000 bytes: past the first million they are tried.
    let mut policy = rules(
        3000,
        &format!("contains(input.t, \"{}-N-\")", "a".repeat(1000)),
    );
    let by = looked_up_by(&policy);
    assert!(by.starts_with("10") && by.ends_with(" always"), "{by}");
    let input = format!("{{\"t\": \"{}-2999-\"}}", "a".repeat(1000));
    assert_eq!(
        counted(&policy, &input, 1_000_000).expect("it evaluates"),
        "1"
    );
    // Rules that read rules that read rules, deeper than the index follows.
    policy = rules(5, "r0; input.t == N");
    for at in 0..3000 {
        let _ = writeln!(policy, "r{at} := r{}", at + 1);
    }
    policy += "r3000 := 1\n";
    assert_eq!(looked_up_by(&policy), "none");
    // Names for parts of parts of the input.
    policy = rules(5, "x0 := input.t; x1 := x0.a; x1.b == N");
    assert_eq!(
        looked_up_by(&policy),
        "5 by input[\"t\"][\"a\"][\"b\"]; 0 always"
    );
    let deep = format!("input{} == N", ".a".repeat(40));
    assert_eq!(looked_up_by(&rules(5, &deep)), "none");
}
