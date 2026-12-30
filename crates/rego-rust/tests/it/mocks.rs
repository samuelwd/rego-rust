//! Tests of a `with` that replaces a function with a value: when that value is
//! evaluated, and with which input and data.
//!
//! OPA keeps the name of a rule or a package, and evaluates it at each call
//! (`validateWithFunctionValue` in `v1/ast/compile.go`, `evalCallValue` in
//! `v1/topdown/eval.go`). It evaluates any other value once, before the
//! statement. The expected results are those of OPA 1.22.2.

use super::{agree, empty, refusal};
use rego_rust::{Engine, EvalCode, Options};

const SHARED: &str = r#"default mock := false
mock := true if input.user == "root"
is_bad(u) if u == "eve"
f(x) := x
g(x) := f(x)
m := input.id
default no := false
none := 1 if input.none
two := 1 if input.id == 9
two := 2 if input.id == 9
s contains input.id
obj := {"a": input.id}
lib.m := input.id
lib.n[k] := input.id if some k in ["z"]
nu[1] := input.id
one := f(1)
both := [f(1), g(1)]
pair(x) := [x, f(x)]
back := strings.reverse("ab")"#;

#[track_caller]
fn answers(cases: &[(&str, &str)]) {
    agree(SHARED, r#"{"d": 1}"#, r#"{"id": 7}"#, cases);
}

/// Evaluating the replacement with the wrong input would reverse this decision.
#[test]
fn a_replaced_call_reads_the_input_in_force_there() {
    answers(&[(
        r#"blocked if { x := is_bad(input.user); x == true }
p if { not blocked with input.user as "root" with is_bad as mock }"#,
        r#"undefined"#,
    )]);
}

/// The replacement is a rule, a package, or a rule with a key.
#[test]
fn a_document_is_evaluated_at_each_call() {
    answers(&[
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as m"#,
            r#"9"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as no"#,
            r#"false"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as s"#,
            r#"{9}"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as lib"#,
            r#"{"m": 9, "n": {"z": 9}}"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as lib.m"#,
            r#"9"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as lib.n"#,
            r#"{"z": 9}"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as nu[1]"#,
            r#"9"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as data.t["m"]"#,
            r#"9"#,
        ),
        (
            r#"p := x if x := json.unmarshal("1") with input as {"id": 9} with json.unmarshal as m"#,
            r#"9"#,
        ),
        (
            r#"p := x if x := f(1) with f as m with input as {"id": 9}"#,
            r#"9"#,
        ),
        (
            r#"p := x if { y := 3; x := f(1) with f as m with input.id as y }"#,
            r#"3"#,
        ),
        (
            r#"p := x if x := f(1) with data.t.m as 77 with f as m"#,
            r#"77"#,
        ),
        (
            r#"p := x if x := [y | y := f(1)] with input as {"id": 9} with f as m"#,
            r#"[9]"#,
        ),
        (
            r#"p := {i | some i in [1, 2]; x := f(i) with input as {"id": i} with f as m; x == 2}"#,
            r#"{2}"#,
        ),
    ]);
}

/// A replacement that isn't a whole document is evaluated once, before the
/// statement.
#[test]
fn anything_else_is_evaluated_before() {
    answers(&[
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as obj.a"#,
            r#"7"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as lib.n.z"#,
            r#"7"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as input.id"#,
            r#"7"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as [m][0]"#,
            r#"7"#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as data.d"#,
            r#"1"#,
        ),
        (
            r#"p := x if { y := m; x := f(1) with input as {"id": 9} with f as y }"#,
            r#"7"#,
        ),
        (
            r#"p := x if x := f(1) with data.d as 3 with f as data.d"#,
            r#"1"#,
        ),
    ]);
}

/// If the replacement has no value, the call has none, but the rest of the
/// evaluation continues.
#[test]
fn a_document_without_a_value_stops_the_call_alone() {
    answers(&[
        (r#"p := x if x := back with f as none"#, r#""ba""#),
        (r#"p := x if x := f(1) with f as none"#, r#"undefined"#),
        (
            r#"has := "yes" if { x := f(1); x }
p := x if x := has with f as none"#,
            r#"undefined"#,
        ),
        (
            r#"has := x if x := f(1)
p if not has with f as none"#,
            r#"true"#,
        ),
        (
            r#"all := [y | some i in [1, 2]; y := numbers.range(1, i)]
p := x if x := all with numbers.range as none"#,
            r#"[]"#,
        ),
        (
            r#"p := x if x := back with input as {"id": 9} with f as two"#,
            r#""ba""#,
        ),
        (
            r#"p := x if x := f(1) with input as {"id": 9} with f as two"#,
            r#"error"#,
        ),
    ]);
}

/// Tests a `with` inside another one, and a function that replaces a function.
#[test]
fn one_with_stands_within_another() {
    answers(&[
        (
            r#"inner := x if x := f(1) with input.id as 10
p := x if x := inner with input as {"id": 9} with f as m"#,
            r#"10"#,
        ),
        (
            r#"inner := x if x := f(1) with input.id as 11 with f as lib.m
p := x if x := inner with f as m"#,
            r#"11"#,
        ),
        (
            r#"inner := x if x := f(1) with data.t.m as 5
p := x if x := inner with f as m"#,
            r#"5"#,
        ),
        (
            r#"outer := [a, b, c] if { a := f(1); b := f(1) with input as {"id": 9}; c := g(1) with f as pair }
p := x if x := outer with f as m"#,
            r#"[7, 9, [1, 1]]"#,
        ),
        (
            r#"p := x if x := both with f as m with g as f"#,
            r#"[7, 1]"#,
        ),
        (
            r#"p := x if x := both with g as f with f as m"#,
            r#"[7, 1]"#,
        ),
    ]);
}

/// While a replacement document is evaluated, the other functions stay
/// replaced. While a replacement function is evaluated, they don't.
#[test]
fn functions_stay_replaced_for_a_document() {
    answers(&[
        (
            r#"size := count([1, 2, 3])
by := [f(1), 5]
p := x if x := size with count as by with f as m"#,
            r#"[7, 5]"#,
        ),
        (
            r#"size := count([1, 2, 3])
by := g([1, 2])
p := x if x := size with count as by with g as count"#,
            r#"2"#,
        ),
        (
            r#"q := g(1)
p := x if x := q with g as one with f as m"#,
            r#"7"#,
        ),
        (
            r#"q := g(1)
p := x if x := q with g as pair with f as m"#,
            r#"[1, 1]"#,
        ),
        (r#"p := x if x := back with strings.reverse as m"#, r#"7"#),
    ]);
}

/// A built-in function that never fails can have no value if a rule replaces
/// it. The statement then ends there. OPA calls the function before it reads
/// `two`, which has an error.
#[test]
fn a_replaced_call_comes_before_the_rules_beside_it() {
    let rules = r#"q if [two, is_number(1)]
        p := x if x := [y | q; y := 1] with input as {"id": 9}"#;
    let replaced = format!("{rules} with is_number as none");
    answers(&[(rules, "error"), (&replaced, "[]")]);
}

#[test]
fn a_rule_in_a_functions_place_counts_as_read() {
    let error = refusal("f(x) := x\np := x if x := f(1) with f as p");
    assert!(error.contains("rego_recursion_error"), "{error}");
    // A `with` that replaces `f` also counts as reading `f`, so `g` and `f`
    // read each other.
    let error = refusal("f(x) := g(x)\ng(x) := 1 if { input.x with f as lower }");
    assert!(error.contains("rego_recursion_error"), "{error}");
}

/// The references in the policy don't form a cycle. Only the `with` creates
/// one.
#[test]
fn a_circle_through_a_replaced_call_is_an_error() {
    for rules in [
        "size := count([1])\np := x if x := size with count as size",
        "q := f(1)\nr := q\np := x if x := q with f as r",
        "size := x if x := count([1]) with input.a as 1\np := x if x := size with count as size",
    ] {
        let policy = format!("package t\nf(x) := x\n{rules}\n");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let query = engine.query("data.t.p = x").expect("the query loads");
        let result = engine.eval(&query, &empty(), Some(&empty()), &Options::default());
        let error = result.expect_err(rules);
        let codes = [EvalCode::Internal, EvalCode::Depth];
        assert!(codes.contains(&error.code), "{rules}\n{error}");
    }
}

#[test]
fn a_document_may_stand_for_itself() {
    let engine = Engine::load(&[("t.rego", "package t\np := 1")]).expect("loads");
    let query = engine.query("every _ in [1] { data.t.p == 1 with data.t.p as data.t.p }");
    let query = query.expect("a query");
    let results = engine.eval(&query, &empty(), None, &Options::default());
    assert_eq!(results.expect("an answer").len(), 1);
}

/// A function without parameters can't be replaced by one with parameters,
/// which would get no arguments.
#[test]
fn a_replacement_takes_as_many_arguments() {
    for policy in [
        "p := x if x := time.now_ns() with time.now_ns as count",
        "p := x if x := time.now_ns() with time.now_ns as f",
        "p := x if x := count([1]) with count as time.now_ns",
        "p := x if x := count([1]) with count as object.get",
    ] {
        let why = refusal(&format!("f(x) := x\n{policy}"));
        assert!(why.contains("arity mismatch"), "{why}");
    }
}

/// The replacement can be a function that only exists if its Cargo feature is
/// on.
#[test]
fn a_function_of_a_feature_replaces_another() {
    let sign = r#"p := y.headers["x-amz-date"] if y := object.get(
    {"method": "get", "url": "https://a.example.com/"},
    {"aws_access_key": "a", "aws_secret_access_key": "made-up-secret", "aws_region": "c", "aws_service": "s3"},
    0,
) with object.get as providers.aws.sign_req"#;
    let token =
        "p := y if y := upper(\"eyJhbGciOiJub25lIn0.eyJhIjoxfQ.\") with upper as io.jwt.decode";
    let schema =
        "p := y if y := upper(\"type Query { a: Int }\") with upper as graphql.schema_is_valid";
    for (on, policy, want) in [
        (
            cfg!(any(
                feature = "crypto",
                feature = "fips",
                feature = "fips-aws-lc"
            )),
            token,
            "[{\"alg\": \"none\"}, {\"a\": 1}, \"\"]",
        ),
        (
            cfg!(any(
                feature = "crypto",
                feature = "fips",
                feature = "fips-aws-lc"
            )),
            sign,
            "\"19700101T000000Z\"",
        ),
        (
            cfg!(any(
                feature = "crypto",
                feature = "fips",
                feature = "fips-aws-lc"
            )),
            "p := y if y := upper(\"\") with upper as crypto.parse_private_keys",
            "null",
        ),
        (
            cfg!(any(
                feature = "crypto",
                feature = "fips",
                feature = "fips-aws-lc"
            )),
            "p := y if y := count([1 | upper(\"x\")]) with upper as crypto.x509.parse_certificates",
            "0",
        ),
        (cfg!(feature = "graphql"), schema, "true"),
        (
            cfg!(feature = "json-schema"),
            "p := y if y := upper(\"{}\") with upper as json.verify_schema",
            "[true, null]",
        ),
        (
            cfg!(feature = "json-schema"),
            "p := y if y := startswith(\"{}\", \"{}\") with startswith as json.match_schema",
            "[true, []]",
        ),
    ] {
        match on {
            true => agree("", "{}", "{}", &[(policy, want)]),
            false => {
                let why = refusal(policy);
                assert!(why.contains("this was built without"), "{why}");
            }
        }
    }
    for off in ["http.send", "net.lookup_ip_addr", "opa.runtime"] {
        let why = refusal(&format!("p := y if y := upper(\"\") with upper as {off}"));
        assert!(why.contains(off), "{why}");
    }
}
