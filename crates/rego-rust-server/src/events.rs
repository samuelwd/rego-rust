//! What happens in the server, reported in one place: [`Events::report`] gets
//! each event once, with all that is known of it. Behind it are the counters and
//! the operational log, and the audit log for what it has beside decisions and changes: these
//! are recorded before they take effect.

use std::fmt::Display;

use audit_log::RecordId;
use tracing::{debug, error, info, warn};

use crate::answer::Refused;
use crate::audit::{Audit, Caller};
use crate::auth::Client;
use crate::decisions::NotLogged;
use crate::load::{Failure, Loaded, Part};
use crate::log::Repeated;
use crate::metrics::Metrics;
use crate::texts::cut;

pub(crate) enum Event<'t> {
    /// The server listens for `what`.
    Listens {
        what: &'static str,
        at: &'t str,
    },
    /// The files of a part are in use, at the start or after a reload.
    Loaded(&'t Loaded),
    LoadFailed(Part, &'t Failure),
    /// A bundle from the service is in use.
    BundleActive {
        bundle: &'t str,
        revision: Option<&'t str>,
        /// Uploaded policies whose package is now the bundle's.
        dropped_uploads: usize,
    },
    /// A download failed, for another reason than the last one.
    DownloadFailed {
        bundle: &'t str,
        reason: &'t str,
    },
    /// After a failure.
    DownloadsAgain(&'t str),
    /// The service gives no bundle, and the copy of an earlier one is in use.
    CopyActive {
        bundle: &'t str,
        revision: Option<&'t str>,
        /// When it was written, in seconds since 1970.
        saved_at: u64,
        dropped_uploads: usize,
    },
    CopyRefused {
        bundle: &'t str,
        reason: &'t str,
    },
    /// The group of the folder for the copies can write to it.
    SharedFolder(&'t str),
    /// A copy can't be written, for another reason than the last time.
    SaveFailed {
        bundle: &'t str,
        reason: &'t str,
    },
    /// After a failure.
    SavedAgain(&'t str),
    /// The bundle service doesn't take the status.
    StatusFailed(&'t str),
    StatusAgain,
    /// The files are loaded though they still change.
    Restless,
    /// `system.authz` is asked and has no rule, so every request is refused.
    NoAuthorization,
    NoAuthzenRule(&'t [String]),
    Refused(Refusal<'t>),
    Decided(Outcome),
    /// A decision wasn't sent, as it couldn't be recorded.
    NotLogged(NotLogged),
    /// A client has changed the data.
    DataChanged {
        client: Option<&'t Client>,
        address: &'t str,
        method: &'t str,
        path: &'t str,
    },
    /// A client has uploaded or deleted a policy.
    PolicyChanged {
        client: Option<&'t Client>,
        address: &'t str,
        method: &'t str,
        id: &'t str,
    },
    /// How much memory all long calls may take while some run that nobody waits for.
    LongCalls(u64),
    Stops,
    /// The time to stop is over for connections that are still open.
    CutOff {
        connections: usize,
    },
}

fn warn_of_dropped(uploads: usize) {
    if uploads > 0 {
        warn!(
            policies = uploads,
            "uploaded policies are gone: a file has their ID, or a bundle their package"
        );
    }
}

/// A text from outside, and not too much of it. As a field of the log it must be a text and
/// not `%`: then the log quotes it, and a line feed in it makes no line of its own.
pub(crate) fn shown(text: &str) -> String {
    cut(text, 500).into_owned()
}

/// The same for a place where nothing quotes it.
pub(crate) fn one_line(text: &str) -> String {
    let mut line = String::new();
    for letter in shown(text).chars() {
        match letter.is_control() {
            true => line.extend(letter.escape_default()),
            false => line.push(letter),
        }
    }
    line
}

/// What came of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Defined,
    Undefined,
    Failed,
}

/// Why somebody wasn't answered with a decision. A client can cause each at will.
pub(crate) enum Refusal<'t> {
    /// Neither a token that is valid nor a certificate.
    Unauthenticated(Caller<'t>),
    /// `system.authz` refused the request.
    Unauthorized(Caller<'t>),
    /// `system.authz` failed or is undefined.
    AuthorizationFailed(Caller<'t>, &'t dyn Display),
    /// Its certificate has ended since the handshake, or the client CA has changed.
    CertificateEnded(Caller<'t>, &'t Client),
    Handshake(Caller<'t>, &'t dyn Display),
    TooManyConnections,
    QueueIsFull,
    /// No thread was free within the time for a decision.
    WaitedTooLong,
    /// This client has as many requests in the queue as one may have.
    TooManyOfClient(&'t Client),
    /// The bodies of requests and responses have all their memory in use.
    NoMemory,
}

pub(crate) struct Events {
    pub metrics: Metrics,
    /// `None` without a destination.
    pub audit: Option<Audit>,
    unauthenticated: Repeated,
    unauthorized: Repeated,
    authorization: Repeated,
    certificates: Repeated,
    handshakes: Repeated,
    connections: Repeated,
    queue: Repeated,
    clients: Repeated,
    memory: Repeated,
    log: Repeated,
}

/// Records what the audit log has of an event.
fn audited(audit: &Audit, event: &Event<'_>) {
    match event {
        Event::Loaded(loaded) => audit.loaded(loaded),
        Event::LoadFailed(part, failure) => audit.load_failed(*part, failure),
        Event::BundleActive {
            bundle, revision, ..
        } => audit.bundle_loaded("bundle", bundle, *revision),
        Event::CopyActive {
            bundle, revision, ..
        } => audit.bundle_loaded("saved", bundle, *revision),
        Event::DownloadFailed { bundle, reason } => audit.bundle_failed("bundle", bundle, reason),
        Event::CopyRefused { bundle, reason } => audit.bundle_failed("saved", bundle, reason),
        Event::Refused(refusal) => match refusal {
            Refusal::Unauthenticated(caller) => audit.refused(*caller, "unauthenticated"),
            Refusal::Unauthorized(caller) => audit.refused(*caller, "unauthorized"),
            Refusal::AuthorizationFailed(caller, _) => {
                audit.refused(*caller, "authorization_failed");
            }
            Refusal::CertificateEnded(caller, _) => audit.refused(*caller, "certificate_ended"),
            Refusal::Handshake(caller, _) => audit.refused(*caller, "handshake"),
            // Too much at once is in the metrics alone.
            _ => {}
        },
        _ => {}
    }
}

impl Events {
    pub fn new(audit: Option<Audit>) -> Self {
        Events {
            metrics: Metrics::default(),
            audit,
            unauthenticated: Repeated::new(),
            unauthorized: Repeated::new(),
            authorization: Repeated::new(),
            certificates: Repeated::new(),
            handshakes: Repeated::new(),
            connections: Repeated::new(),
            queue: Repeated::new(),
            clients: Repeated::new(),
            memory: Repeated::new(),
            log: Repeated::new(),
        }
    }

    pub fn report(&self, event: &Event<'_>) {
        self.metrics.count(event);
        if let Some(audit) = &self.audit {
            audited(audit, event);
        }
        match event {
            Event::Listens { what, at } => info!(address = %at, "listening for {what}"),
            Event::Loaded(loaded) => {
                info!("{}: {loaded}", loaded.part().name());
                if let Loaded::Policies {
                    has_lost_changes,
                    dropped_uploads,
                    ..
                } = loaded
                {
                    if *has_lost_changes {
                        warn!("the files changed, so what clients had changed in the data is gone");
                    }
                    warn_of_dropped(*dropped_uploads);
                }
            }
            Event::LoadFailed(part, failure) => {
                let reason = shown(&failure.0);
                error!(
                    part = part.name(),
                    reason, "reload failed, and what was in use stays"
                );
            }
            Event::BundleActive {
                bundle,
                revision,
                dropped_uploads,
            } => {
                info!(
                    bundle,
                    revision = revision.map(shown),
                    "a new bundle is in use"
                );
                warn_of_dropped(*dropped_uploads);
            }
            Event::DownloadFailed { bundle, reason } => {
                let reason = shown(reason);
                error!(
                    bundle,
                    reason, "the bundle can't be downloaded or used, and what was in use stays"
                );
            }
            Event::DownloadsAgain(bundle) => info!(bundle, "the bundle can be downloaded again"),
            Event::CopyActive {
                bundle,
                revision,
                saved_at,
                dropped_uploads,
            } => {
                let revision = revision.map(shown);
                warn!(
                    bundle,
                    revision, saved_at, "the saved copy of the bundle is in use"
                );
                warn_of_dropped(*dropped_uploads);
            }
            Event::CopyRefused { bundle, reason } => {
                let reason = shown(reason);
                error!(bundle, reason, "the saved copy of the bundle can't be used");
            }
            Event::SharedFolder(folder) => {
                let folder = shown(folder);
                warn!(
                    folder,
                    "the group of the folder with saved bundles can bring back an old one"
                );
            }
            Event::SaveFailed { bundle, reason } => {
                let reason = shown(reason);
                error!(bundle, reason, "the bundle can't be saved");
            }
            Event::SavedAgain(bundle) => info!(bundle, "the bundle can be saved again"),
            Event::StatusFailed(reason) => {
                let reason = shown(reason);
                error!(reason, "the status can't be sent to the bundle service");
            }
            Event::StatusAgain => info!("the status can be sent again"),
            Event::Restless => warn!("the files keep changing, and are loaded as they are now"),
            Event::NoAuthorization => {
                warn!("there's no rule data.system.authz.allow, so every request is refused");
            }
            Event::NoAuthzenRule(names) => {
                let rule = shown(&names.join("."));
                warn!(
                    rule,
                    "there's no rule data.{rule}, so every AuthZEN decision is false"
                );
            }
            Event::Refused(refusal) => self.refused(refusal),
            Event::Decided(outcome) => debug!(?outcome, "decision"),
            Event::NotLogged(NotLogged::Full) => {
                self.log.log(|left_out| {
                    warn!(
                        left_out,
                        "too many audit records wait, so a request got status 503"
                    );
                });
            }
            Event::NotLogged(NotLogged::Unwritable) => {
                self.log.log(|left_out| {
                    error!(
                        left_out,
                        "the audit log can't be written, so a request got status 503"
                    )
                });
            }
            // The path is from a client that may change data. It's shown quoted.
            Event::DataChanged {
                client,
                address,
                method,
                path,
            } => {
                let client = client.map(tracing::field::display);
                info!(client, address, method, ?path, "data changed");
            }
            Event::PolicyChanged {
                client,
                address,
                method,
                id,
            } => {
                let client = client.map(tracing::field::display);
                info!(client, address, method, ?id, "policy changed");
            }
            Event::LongCalls(bytes) => {
                info!(bytes, "memory for long calls (long-call-bytes)");
            }
            Event::Stops => info!("stopping"),
            Event::CutOff { connections } => warn!(connections, "open connections are closed"),
        }
    }

    /// The answer when the audit log doesn't take the record of something that must have one.
    pub fn not_recorded(&self, refused: audit_log::Refused, what: &str) -> Refused {
        self.report(&Event::NotLogged(refused.into()));
        Refused::busy(format!("The {what} can't be logged, so it isn't made"))
    }

    fn refused(&self, refusal: &Refusal<'_>) {
        match refusal {
            Refusal::Unauthenticated(_) => {
                self.unauthenticated
                    .log(|left_out| warn!(left_out, "a client without a valid token was refused"));
            }
            Refusal::Unauthorized(_) => {
                self.unauthorized
                    .log(|left_out| warn!(left_out, "system.authz refused a request"));
            }
            Refusal::AuthorizationFailed(_, reason) => {
                self.authorization.log(|left_out| {
                    let reason = shown(&reason.to_string());
                    error!(
                        left_out,
                        reason, "system.authz made no decision, so a request was refused"
                    );
                });
            }
            Refusal::CertificateEnded(_, client) => {
                self.certificates.log(|left_out| {
                    warn!(left_out, %client, "a client was refused: its certificate expired, or client-ca changed");
                });
            }
            Refusal::Handshake(_, reason) => {
                self.handshakes.log(|left_out| {
                    let reason = shown(&reason.to_string());
                    warn!(left_out, reason, "a TLS handshake failed");
                });
            }
            Refusal::TooManyConnections => {
                self.connections.log(|left_out| {
                    warn!(left_out, "too many connections are open, so one was closed")
                });
            }
            Refusal::TooManyOfClient(client) => {
                self.clients.log(|left_out| {
                    warn!(left_out, %client, "a client has half of the queue, so a request got status 503");
                });
            }
            Refusal::QueueIsFull => {
                self.queue.log(|left_out| {
                    warn!(left_out, "the queue is full, so a request got status 503")
                });
            }
            Refusal::WaitedTooLong => {
                self.queue.log(|left_out| {
                    warn!(
                        left_out,
                        "no thread was free in time, so a request got status 503"
                    )
                });
            }
            Refusal::NoMemory => {
                self.memory.log(|left_out| {
                    warn!(
                        left_out,
                        "buffer-bytes are in use, so a request got status 503"
                    )
                });
            }
        }
    }
}

/// 128 random bits.
pub(crate) fn random() -> Option<u128> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(u128::from_be_bytes(bytes))
}

/// A random UUID (RFC 9562, section 5.4).
pub(crate) fn new_id() -> Option<RecordId> {
    let bits = random()? & !(0xf << 76) & !(0x3 << 62) | 0x4 << 76 | 0x2 << 62;
    Some(RecordId::from_bytes(bits.to_be_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_from_outside_is_one_short_line() {
        assert_eq!(one_line("a\n\u{1b}[1m\u{85}é"), "a\\n\\u{1b}[1m\\u{85}é");
        assert_eq!(one_line(&"é".repeat(1000)), "é".repeat(500) + "...");
    }

    #[test]
    fn an_id_is_a_random_uuid() {
        let (one, two) = (new_id().unwrap(), new_id().unwrap());
        assert_ne!(one, two);
        for id in [one, two].map(|id| id.to_string()) {
            let parts: Vec<usize> = id.split('-').map(str::len).collect();
            assert_eq!(parts, [8, 4, 4, 4, 12]);
            assert_eq!(id.as_bytes()[14], b'4');
            assert!(b"89ab".contains(&id.as_bytes()[19]), "{id}");
        }
    }
}
