//! Tests of the location of an evaluation's error. `recorded/locations.jsonl`
//! has the locations that OPA 1.22.2 returned in strict mode.

use super::empty;
use rego_rust::{
    Engine, EvalCode, EvalError, Function, FunctionError, Host, Limits, Options, Type, Value, json,
};

const INPUT: &str = r#"{"id": 7}"#;

/// Returns the error that ends the evaluation, or `None` if there is none.
fn error(engine: &Engine, query: &str, options: &Options) -> Option<EvalError> {
    let query = engine.query(query).expect("the query loads");
    let input = json::parse(INPUT).expect("the input is JSON");
    engine.eval(&query, &empty(), Some(&input), options).err()
}

fn place(error: &EvalError) -> Option<String> {
    error.location.as_ref().map(|at| at.to_string())
}

/// Returns the location as OPA writes it: the query has no name, and a column
/// counts characters.
fn place_in_opa(error: &EvalError, modules: &[(&str, &str)], query: &str) -> Option<String> {
    let at = error.location.as_ref()?;
    let module = modules.iter().find(|(name, _)| **name == *at.file);
    let (name, text) = module.copied().unwrap_or(("", query));
    let line = text.lines().nth(at.row as usize - 1).expect("the line");
    let col = line[..at.col as usize - 1].chars().count() + 1;
    Some(format!("{name}:{}:{col}", at.row))
}

#[test]
fn an_error_is_where_opa_says() {
    let mut wrong = Vec::new();
    for line in include_str!("recorded/locations.jsonl").lines() {
        let known = json::parse(line).expect("a line is JSON");
        let text = |key: &str| known.get_str(key).and_then(Value::as_str);
        let policy = text("policy").expect("a policy");
        let needs_crypto = ["crypto.x509.", "io.jwt."]
            .iter()
            .any(|name| line.contains(name));
        if !cfg!(any(
            feature = "crypto",
            feature = "fips",
            feature = "fips-aws-lc"
        )) && needs_crypto
        {
            continue;
        }
        let policy = format!("package t\n{policy}");
        let mut modules = vec![("t.rego", &*policy)];
        modules.extend(text("other").map(|other| ("other.rego", other)));
        for indexed in [true, false] {
            let engine = match indexed {
                true => Engine::load(&modules),
                false => Engine::load_unindexed(&modules),
            };
            let engine = engine.expect("the policy loads");
            let query = text("query").unwrap_or("data.t.p = x");
            let error = error(&engine, query, &Options::default().with_strict(true));
            let ours = error.as_ref().map(|error| error.code.as_str());
            let at = (error.as_ref()).and_then(|error| place_in_opa(error, &modules, query));
            // OPA gives no location for a call within a template string. This
            // engine does.
            let same = match text("at") {
                Some(theirs) => at.as_deref() == Some(theirs),
                None => at.is_some(),
            };
            if ours != text("error") || !same {
                wrong.push(format!("{line}\n  ours {ours:?} at {at:?}, {indexed}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Tests conflicts that OPA doesn't have, and errors that don't come from a
/// line of the policy.
#[test]
fn other_errors_have_the_rule_or_no_place() {
    let at = |policy: &str, options: Options| {
        let policy = format!("package t\n{policy}");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let error = error(&engine, "data.t.p = x", &options).expect("an error");
        (error.code, place(&error))
    };
    let plain = Options::default;
    let twice = "q := 1\n\np := {\"a\": 1, k: 2} if k := concat(\"\", [\"a\"])";
    let conflict = (EvalCode::Conflict, Some("t.rego:4:1".into()));
    assert_eq!(at(twice, plain()), conflict);
    let loops = "p := [x | some x in numbers.range(1, 100000)]";
    let few = plain().with_limits(Limits::default().with_steps(100));
    assert_eq!(at(loops, few), (EvalCode::Budget, None));
}

#[test]
fn a_function_of_the_host_has_the_place_of_each_call() {
    let fails = Function::new("own.fails", [Type::Any], Type::Any, |_| {
        Err(FunctionError::new("no"))
    });
    let host = Host::default().with_function(fails);
    let policy = "package t\np := own.fails(1)\nq := [1 |\n  own.fails(1)]";
    let engine = Engine::load_with_host(&[("t.rego", policy)], host).expect("it loads");
    let strict = Options::default().with_strict(true);
    for (query, row) in [
        ("data.t.p = x", "t.rego:2:6"),
        ("data.t.q = x", "t.rego:4:3"),
    ] {
        let error = error(&engine, query, &strict).expect("it fails");
        assert_eq!(place(&error).as_deref(), Some(row));
    }
}
