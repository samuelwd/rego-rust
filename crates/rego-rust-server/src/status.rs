//! Reports the bundles in use to the bundle service, in the format of OPA's status API
//! (<https://www.openpolicyagent.org/docs/management-status>).

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request};
use rego_rust::{Value, json};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::client::{Access, refused};
use crate::decisions::timestamp;
use crate::download::{SHORTEST_WAIT, State};
use crate::events::{Event, new_id, shown};
use crate::server::Server;
use crate::service::Service;

/// The longest wait for a change after the previous status event. When the wait ends, an
/// event is sent even without a change, so that the service can tell that the server is
/// running.
const LONGEST_SILENCE: Duration = Duration::from_secs(600);
/// The delay after a change, so that bundles that are loaded together are reported in one
/// event.
const REST: Duration = Duration::from_millis(500);
/// The largest response that is read, in bytes.
const LARGEST_ANSWER: usize = 64 << 10;

/// Sends the status after each change, until the process ends.
pub(crate) async fn watch(server: Arc<Server>) {
    let Some((service, path)) = (server.config.service.as_ref())
        .and_then(|service| Some((service, service.status.as_deref()?)))
    else {
        return;
    };
    // The audit log uses the same labels, so that its records can be matched with the
    // status events.
    let labels = match &server.events.audit {
        Some(audit) => audit.labels.clone(),
        None => labels(),
    };
    let mut pause = LONGEST_SILENCE;
    let mut wait = SHORTEST_WAIT;
    let mut failure = None;
    loop {
        if timeout(pause, server.downloads.change.notified())
            .await
            .is_ok()
        {
            tokio::time::sleep(REST).await;
        }
        let bundles = server.downloads.now();
        let bundles = bundles
            .iter()
            .map(|(name, state)| (name.as_str().into(), of(name, state)));
        let status = Value::object(vec![
            ("labels".into(), labels.clone()),
            ("bundles".into(), Value::object(bundles.collect())),
        ]);
        let result = timeout(
            service.time,
            send(&server, service, path, json::to_json(&status)),
        );
        let result = result.await.unwrap_or_else(|_| {
            Err(format!(
                "no answer within {} seconds",
                service.time.as_secs()
            ))
        });
        server.downloads.told(result.is_ok());
        pause = LONGEST_SILENCE;
        if result.is_ok() {
            wait = SHORTEST_WAIT;
        } else {
            pause = wait.min(LONGEST_SILENCE);
            wait = pause * 2;
        }
        let new = result.err();
        match (&failure, &new) {
            (_, Some(reason)) if failure != new => {
                server.events.report(&Event::StatusFailed(reason));
            }
            (Some(_), None) => server.events.report(&Event::StatusAgain),
            _ => {}
        }
        failure = new;
    }
}

fn labels() -> Value {
    let id = new_id().map(|id| ("id".into(), id.to_string().into()));
    let version = ("version".into(), env!("CARGO_PKG_VERSION").into());
    Value::object(id.into_iter().chain([version]).collect())
}

/// Returns the status of a bundle, with OPA's member names. Members for events that
/// haven't happened yet are left out.
fn of(name: &str, state: &State) -> Value {
    let time = |seconds: Option<u64>| {
        seconds.map(|seconds| timestamp(UNIX_EPOCH + Duration::from_secs(seconds)).into())
    };
    let failure = state.failure.as_deref();
    let members: [(&str, Option<Value>); 9] = [
        ("name", Some(name.into())),
        (
            "active_revision",
            state
                .revision
                .as_deref()
                .map(|revision| shown(revision).into()),
        ),
        ("last_request", time(state.requested_at)),
        ("last_successful_request", time(state.answered_at)),
        ("last_successful_download", time(state.downloaded_at)),
        ("last_successful_activation", time(state.activated_at)),
        // This member is an addition to OPA's format.
        ("saved_copy_at", time(state.copy_at)),
        ("code", failure.map(|_| "bundle_error".into())),
        ("message", failure.map(Value::from)),
    ];
    let members = members.into_iter();
    Value::object(
        members
            .filter_map(|(name, value)| Some((name.into(), value?)))
            .collect(),
    )
}

async fn send(
    server: &Arc<Server>,
    service: &Service,
    path: &str,
    status: String,
) -> Result<(), String> {
    let own = Arc::clone(server);
    let access = spawn_blocking(move || own.config.service.as_ref().map(Access::read));
    let access = access.await.map_err(|_| "internal error")?;
    let access = access.ok_or("there's no service")?;
    let access = access.map_err(|failure| failure.to_string())?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::from(status))
        .map_err(|_| "the request can't be made")?;
    let reply = access.send(service, request, LARGEST_ANSWER).await?;
    if reply.status.is_success() {
        Ok(())
    } else {
        Err(refused(reply.status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_has_opas_members() {
        let mut state = State::default();
        assert_eq!(json::to_json(&of("b", &state)), r#"{"name":"b"}"#);
        state.requested_at = Some(1_798_156_800);
        state.revision = Some("r".into());
        state.failure = Some("status 500".into());
        assert_eq!(
            json::to_json(&of("b", &state)),
            r#"{"active_revision":"r","code":"bundle_error","last_request":"2026-12-25T00:00:00.000000000Z","message":"status 500","name":"b"}"#
        );
    }
}
