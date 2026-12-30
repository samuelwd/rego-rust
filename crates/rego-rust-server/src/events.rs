//! Everything that happens in the server is reported in one place: [`Events::report`]
//! gets each event once, with all that is known of it. It updates the counters and writes
//! to the operational log and the audit log. Decisions and changes aren't written to the
//! audit log here, because they are recorded before they take effect.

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
    /// The files of a part are in use, after the start or a reload.
    Loaded(&'t Loaded),
    LoadFailed(Part, &'t Failure),
    /// A bundle from the service is in use.
    BundleActive {
        bundle: &'t str,
        revision: Option<&'t str>,
        /// The number of uploaded policies that were removed because their package now
        /// belongs to a bundle, or because another policy has the same ID.
        dropped_uploads: usize,
    },
    /// A download failed, or its bundle can't be used. The same reason isn't reported
    /// twice in a row.
    DownloadFailed {
        bundle: &'t str,
        reason: &'t str,
    },
    /// Downloads work again after a failure.
    DownloadsAgain(&'t str),
    /// The first download failed or its bundle can't be used, so the copy of an earlier
    /// one is in use.
    CopyActive {
        bundle: &'t str,
        revision: Option<&'t str>,
        /// When the copy was written, in seconds since 1970.
        saved_at: u64,
        dropped_uploads: usize,
    },
    CopyRefused {
        bundle: &'t str,
        reason: &'t str,
    },
    /// The group of the folder with the copies can write to the folder.
    SharedFolder(&'t str),
    /// A copy can't be written. The same reason isn't reported twice in a row.
    SaveFailed {
        bundle: &'t str,
        reason: &'t str,
    },
    /// Copies can be written again after a failure.
    SavedAgain(&'t str),
    /// The status couldn't be sent, or the bundle service didn't accept it.
    StatusFailed(&'t str),
    StatusAgain,
    /// The files are loaded although they are still changing.
    Restless,
    /// There is no rule `data.system.authz.allow` although the settings require it, so
    /// every request is refused.
    NoAuthorization,
    NoAuthzenRule(&'t [String]),
    Refused(Refusal<'t>),
    Decided(Outcome),
    /// A decision wasn't sent, or a change wasn't made, because it couldn't be recorded.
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
    /// The maximum memory of all long calls while abandoned ones are running.
    LongCalls(u64),
    /// The program is a FIPS build, and contains the FIPS module.
    Fips,
    Stops,
    /// The time for stopping is over, and connections are still open. They are closed.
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

/// Shortens a text that comes from outside. In the log it must be a text field, not one
/// with `%`. Then the log quotes it, so a line feed in it can't start a new line.
pub(crate) fn shown(text: &str) -> String {
    cut(text, 500).into_owned()
}

/// Shortens a text and escapes its control characters, for a place where nothing quotes
/// it.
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

/// The outcome of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Defined,
    Undefined,
    Failed,
}

/// Why a client got no decision. A client can cause any of these as often as it likes.
pub(crate) enum Refusal<'t> {
    /// The client's token isn't valid, or the client has neither a token nor a
    /// certificate.
    Unauthenticated(Caller<'t>),
    /// `system.authz` refused the request.
    Unauthorized(Caller<'t>),
    /// `system.authz` failed or is undefined.
    AuthorizationFailed(Caller<'t>, &'t dyn Display),
    /// The client's certificate has expired since the handshake, or the client CA has
    /// changed.
    CertificateEnded(Caller<'t>, &'t Client),
    Handshake(Caller<'t>, &'t dyn Display),
    TooManyConnections,
    QueueIsFull,
    /// No thread was free within the time limit for a decision.
    WaitedTooLong,
    /// The client already has the maximum number of requests that wait or are evaluated.
    TooManyOfClient(&'t Client),
    /// The memory for the bodies of requests and responses is in use.
    NoMemory,
}

pub(crate) struct Events {
    pub metrics: Metrics,
    /// `None` if there is no destination.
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

/// Records an event in the audit log, if the log has events of this kind.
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
            // Refusals because of a high load are only in the metrics and in the server's
            // own log.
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
            // The path comes from a client that may change data. It is logged in quotes.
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
            Event::Fips => info!("all cryptography uses AWS-LC's FIPS module"),
            Event::LongCalls(bytes) => {
                info!(bytes, "memory for long calls (long-call-bytes)");
            }
            Event::Stops => info!("stopping"),
            Event::CutOff { connections } => warn!(connections, "open connections are closed"),
        }
    }

    /// Reports that the audit log didn't take a required record, and returns the error
    /// for the client.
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

/// Returns 128 random bits.
pub(crate) fn random() -> Option<u128> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(u128::from_be_bytes(bytes))
}

/// Returns a random UUID (RFC 9562, section 5.4).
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
