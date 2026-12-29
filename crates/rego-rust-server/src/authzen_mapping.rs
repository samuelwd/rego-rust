//! What an AuthZEN request is to a rule, and what the rule's value is as an AuthZEN
//! decision. Nothing here knows of HTTP.

use authzen_rust::serde_json::{self, Map};
use authzen_rust::{Decision, EvaluationRequest};
use rego_rust::{Value, json};

/// The `input` of the rule: `subject`, `action`, and `resource`, and `context` if the
/// request has one. `None` can't happen, since both read and write JSON.
pub(crate) fn input(request: &EvaluationRequest) -> Option<Value> {
    json::parse(&serde_json::to_string(request).ok()?).ok()
}

/// Whether a value lets the access go on: `true`, or an object whose `decision` is
/// `true`. Nothing else does, and no value at all least of all.
fn is_permit(value: Option<&Value>) -> bool {
    let is_true = |value: &Value| value.as_bool() == Some(true);
    value.is_some_and(|value| is_true(value) || value.get_str("decision").is_some_and(is_true))
}

/// Why a value can't be sent as a decision.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// The `context` is no object. It can hold a condition, so a permit without it could
    /// be more than the rule gives.
    Context,
    TooLarge,
}

/// The decision of a rule's value, whose `context` has at most so many bytes as JSON.
/// Gives how many it has too.
pub(crate) fn decision(value: Option<&Value>, most: usize) -> Result<(Decision, usize), Unfit> {
    let decision = Decision::from(is_permit(value));
    let context = value.and_then(|value| value.get_str("context"));
    let Some(context) = context.filter(|context| !context.is_null()) else {
        return Ok((decision, 0));
    };
    if context.entries().is_none() {
        return Err(Unfit::Context);
    }
    let text = json::to_json_within(context, most as u64).map_err(|_| Unfit::TooLarge)?;
    let context: Map<_, _> = serde_json::from_str(&text).map_err(|_| Unfit::Context)?;
    Ok((decision.with_context(context), text.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decided(text: &str) -> Result<String, Unfit> {
        let value = json::parse(text).expect("a value");
        let (decision, _) = decision(Some(&value), 100)?;
        Ok(serde_json::to_string(&decision).expect("a text"))
    }

    #[test]
    fn only_true_permits() {
        let (permit, deny) = (r#"{"decision":true}"#, r#"{"decision":false}"#);
        for text in ["true", permit, r#"{"decision":true,"context":null,"x":1}"#] {
            assert_eq!(decided(text).as_deref(), Ok(permit), "{text}");
        }
        for text in [
            "false",
            "null",
            "1",
            "\"true\"",
            "[true]",
            "{}",
            r#"{"decision":false}"#,
            r#"{"decision":"true"}"#,
            r#"{"decision":1}"#,
            r#"{"decision":[true]}"#,
            r#"{"decision":{"decision":true}}"#,
            r#"{"Decision":true}"#,
            r#"{"allow":true}"#,
            r#"["decision",true]"#,
        ] {
            assert_eq!(decided(text).as_deref(), Ok(deny), "{text}");
        }
        assert!(decision(None, 100).is_ok_and(|(decision, _)| !decision.decision));
    }

    #[test]
    fn a_context_goes_along_or_nothing_is_decided() {
        for text in [
            r#"{"decision":true,"context":{"obligations":["mfa"]}}"#,
            r#"{"decision":false,"context":{"reason":"late"}}"#,
        ] {
            assert_eq!(decided(text).as_deref(), Ok(text));
        }
        for text in [
            r#"{"decision":true,"context":"mfa"}"#,
            r#"{"decision":true,"context":["mfa"]}"#,
            r#"{"decision":true,"context":false}"#,
        ] {
            assert_eq!(decided(text), Err(Unfit::Context), "{text}");
        }
        let long = format!(
            r#"{{"decision":true,"context":{{"a":"{}"}}}}"#,
            "x".repeat(100)
        );
        assert_eq!(decided(&long), Err(Unfit::TooLarge));
        // Deeper than what is read back.
        let deep = format!(
            r#"{{"decision":true,"context":{{"a":{}{}}}}}"#,
            "[".repeat(300),
            "]".repeat(300)
        );
        let value = json::parse(&deep).expect("a value");
        assert_eq!(decision(Some(&value), 1000), Err(Unfit::Context));
    }

    #[test]
    fn a_request_is_the_input_as_it_came() {
        let text = r#"{"subject":{"type":"user","id":"alice","properties":{"n":0.1,"big":18446744073709551615}},"action":{"name":"read"},"resource":{"type":"record","id":"1"},"context":{"at":["é",null]}}"#;
        let request = EvaluationRequest::from_slice(text.as_bytes()).expect("a request");
        let input = input(&request).expect("an input");
        assert_eq!(Ok(input), json::parse(text).map_err(|_| ()));
    }
}
