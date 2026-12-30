//! Signatures, MACs and chains of certificates by keys of every kind, right and
//! wrong, with the answers OPA 1.22.2 gave. The keys were made for this with
//! OpenSSL, and the files hold no private one.
//!
//! Every build runs them. A build may end the evaluation where OPA has an answer,
//! and never gives another: `ends` names the builds that do.

use super::empty;
use rego_rust::{Engine, EvalCode, Options, Value, json};

#[test]
fn a_signature_is_judged_as_opa_does_or_ends_the_evaluation() {
    let mut wrong = Vec::new();
    for line in include_str!("recorded/signatures.jsonl").lines() {
        let line = json::parse(line).expect("a line is JSON");
        let text = |name: &str| line.get_str(name).and_then(Value::as_str);
        let (what, call) = (text("what").expect("a name"), text("call").expect("a call"));
        // An error must not become a yes behind a `not` either.
        let policy = format!("package t\np := {call}\nq if not {call}\n");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let ends = text("ends").is_some_and(|by| by == "every build" || cfg!(feature = "fips"));
        let answer = line.get_str("answer");
        for strict in [false, true] {
            let ask = |rule: &str| {
                let query = engine.query(&format!("data.t.{rule} = x"));
                let query = query.expect("the query loads");
                let options = Options::default().with_strict(strict);
                match engine.eval(&query, &empty(), None, &options) {
                    Ok(results) => Ok(results.first().map(|row| row["x"].clone())),
                    Err(error) => Err(error.code),
                }
            };
            let (p, q) = (ask("p"), ask("q"));
            let expected = match (ends, answer) {
                (true, _) => (Err(EvalCode::Internal), Err(EvalCode::Internal)),
                // With no value there is an error in strict mode.
                (_, None) if strict => (Err(EvalCode::Builtin), Err(EvalCode::Builtin)),
                // A call with a reference behind it is made before the `not`.
                (_, None) if call.ends_with("[0]") => (Ok(None), Ok(None)),
                (_, answer) => {
                    let is_true = answer.and_then(Value::as_bool) == Some(true);
                    let not = (!is_true).then(|| Value::from(true));
                    (Ok(answer.cloned()), Ok(not))
                }
            };
            if (&p, &q) != (&expected.0, &expected.1) {
                wrong.push(format!("{what}, strict {strict}: {p:?}, not: {q:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
