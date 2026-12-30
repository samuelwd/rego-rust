//! Valid and invalid signatures, MACs, and certificate chains with every kind
//! of key, compared with the results of OPA 1.22.2. The keys were made for this
//! test with OpenSSL. The files contain no private key.
//!
//! Every build with `crypto`, `fips`, or `fips-aws-lc` runs these tests. A build
//! can end the evaluation where OPA has a result, but never returns another
//! result. `ends` names the builds that end it.

use super::empty;
use rego_rust::{Engine, EvalCode, Options, Value, json};

#[test]
fn a_signature_is_judged_as_opa_does_or_ends_the_evaluation() {
    let mut wrong = Vec::new();
    for line in include_str!("recorded/signatures.jsonl").lines() {
        let line = json::parse(line).expect("a line is JSON");
        let text = |name: &str| line.get_str(name).and_then(Value::as_str);
        let (what, call) = (text("what").expect("a name"), text("call").expect("a call"));
        // The error must also end a `not`, which could otherwise be true.
        let policy = format!("package t\np := {call}\nq if not {call}\n");
        let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
        let ends = text("ends").is_some_and(|by| {
            by == "every build" || cfg!(any(feature = "fips", feature = "fips-aws-lc"))
        });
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
                // In strict mode, a call without a result is an error.
                (_, None) if strict => (Err(EvalCode::Builtin), Err(EvalCode::Builtin)),
                // OPA evaluates a call that is followed by a reference before
                // the `not`.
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
