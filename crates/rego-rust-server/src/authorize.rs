//! `system.authz`: a policy decides who may send which requests
//! (<https://www.openpolicyagent.org/docs/security#authentication-and-authorization>). If
//! the policy fails or its result is undefined, the request is refused.

use hyper::StatusCode;
use hyper::header::HOST;
use rego_rust::{EvalCode, Options, Value};

use crate::answer::{INTERNAL, Refused};
use crate::api::Ask;
use crate::auth::bearer;
use crate::events::{Event, Events, Refusal};
use crate::target::{lists, text_of};
use crate::world::World;

/// Returns the name of a header as Go writes it, which policies for OPA expect.
fn canonical(name: &str) -> String {
    let mut is_first = true;
    let letters = name.chars().map(|letter| {
        let letter = if is_first {
            letter.to_ascii_uppercase()
        } else {
            letter
        };
        is_first = letter == '-';
        letter
    });
    letters.collect()
}

/// Returns the `input` of the policy for a request.
fn input(ask: &Ask, body: Option<&Value>, passes_token: bool) -> Value {
    let headers = ask.headers.iter().filter(|(name, _)| *name != HOST);
    let headers =
        headers.map(|(name, value)| (canonical(name.as_str()), text_of(value.as_bytes().to_vec())));
    let path = ask.names.iter().map(|name| Value::from(name.as_str()));
    let mut members: Vec<(Value, Value)> = vec![
        ("headers".into(), lists(headers)),
        ("method".into(), ask.method.as_str().into()),
        ("params".into(), ask.parameters.value()),
        ("path".into(), Value::array(path.collect())),
    ];
    // `identity` is either the unchecked token or the name of an authenticated client,
    // never both.
    let identity = if passes_token {
        bearer(&ask.headers)
    } else {
        ask.client.as_ref().map(|client| client.name())
    };
    members.extend(identity.map(|identity| ("identity".into(), identity.into())));
    members.extend(body.map(|body| ("body".into(), body.clone())));
    Value::object(members)
}

/// Asks the policy whether the server may answer a request.
pub(crate) fn authorize(
    world: &World,
    ask: &Ask,
    body: Option<&Value>,
    passes_token: bool,
    options: &Options,
    events: &Events,
) -> Result<(), Refused> {
    let failed = |reason: &str| {
        events.report(&Event::Refused(Refusal::AuthorizationFailed(
            ask.caller(),
            &reason,
        )))
    };
    let input = input(ask, body, passes_token);
    let allowed = world
        .value(&world.policies.authorize, Some(&input), options)
        .map_err(|error| {
            // The log gets only the error's code and place, because its message can have
            // values of the request.
            let place = error.location.as_ref();
            let place = place.map(|at| format!(" at {}", world.policies.texts.place(at, "")));
            // If the client has disconnected, it needs no answer, and the policy isn't at
            // fault.
            if !ask.cancel.is_cancelled() {
                failed(&format!(
                    "{}{}",
                    error.code.as_str(),
                    place.unwrap_or_default()
                ));
            }
            // The client may be a stranger, so only the log gets the place in the policy.
            let message = format!("authorization policy failed: {}", error.code.as_str());
            match error.code {
                EvalCode::Busy => Refused::busy(message),
                _ => Refused::internal(message),
            }
        })?;
    let Some(allowed) = allowed else {
        failed("undefined");
        let message = "authorization policy missing or undefined";
        return Err(Refused::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            INTERNAL,
            message,
        ));
    };
    if allowed
        .as_bool()
        .or_else(|| allowed.get_str("allowed")?.as_bool())
        == Some(true)
    {
        return Ok(());
    }
    events.report(&Event::Refused(Refusal::Unauthorized(ask.caller())));
    let reason = allowed.get_str("reason").and_then(Value::as_str);
    Err(Refused::unauthorized(
        reason.unwrap_or("request rejected by administrative policy"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_named_as_in_go() {
        for (name, want) in [
            ("x-a-b", "X-A-B"),
            ("content-type", "Content-Type"),
            ("etag", "Etag"),
            ("-a--b", "-A--B"),
        ] {
            assert_eq!(canonical(name), want);
        }
    }
}
