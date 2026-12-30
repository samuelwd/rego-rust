//! The audit log. This module passes the server's events to the crate `audit-log`, and
//! reports the state of the log. If no destination is set, there is no log, and no
//! records are made.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use audit_log::{
    AuditLog, CALLER_REFUSED, Catalog, Category, DATA_CHANGED, DECIDED, Event, EventType, Field,
    LOADED, Logger, Outcome, POLICY_CHANGED, POLICY_DELETED, Party, STARTED, STOPPED, Service,
    Severity, StartError, Status, Text, Trace, decision_server_events,
};
use hyper::HeaderMap;
use rego_rust::Value;

use crate::answer::quoted;
use crate::audit_config::{Line, Settings};
use crate::auth::Client;
use crate::events::new_id;
use crate::files;
use crate::load::{Failure, Loaded, Part};
use crate::server::Peer;

/// Event types that the crate doesn't have. `docs/audit-log.md` describes them.
const FILES_LOADED: &str = "server.files.load";
const OMITTED: &str = "access.records.omit";

/// The maximum size of the settings file in bytes.
const LARGEST_FILE: usize = 1 << 20;
/// The maximum length of an `X-Request-ID` that is recorded.
const LONGEST_REQUEST_ID: usize = 256;
/// The minimum time that the log gets to write its records when the server stops.
const SHORTEST_END: Duration = Duration::from_secs(5);
/// The time between two checks of the destinations.
pub(crate) const LOOK_EVERY: Duration = Duration::from_secs(5);

/// Where the settings of the log come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// Only standard output, with a format and the paths of the values to include.
    Stdout(String, Vec<String>),
    File(PathBuf),
}

impl Source {
    fn settings(&self) -> Result<Settings, String> {
        let path = match self {
            Source::Stdout(format, include) => return Settings::stdout(format, include.clone()),
            Source::File(path) => path,
        };
        let text = files::read(path, LARGEST_FILE).map_err(|failure| failure.to_string())?;
        let settings = Settings::read(&text).map_err(|error| format!("{path:?}: {error}"))?;
        if !settings.attributes.is_empty() {
            return Err(format!(
                "{path:?}: attributes is for XACML: use include, such as /decision/input/user"
            ));
        }
        Ok(settings)
    }

    /// Returns an error if the settings can't be read.
    pub fn check(&self) -> Result<(), String> {
        self.settings().map(drop)
    }
}

/// The values that records may have, according to the settings. A path with a `*` counts
/// for every value. Other values aren't passed to the log.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wants {
    pub subject: bool,
    pub action: bool,
    pub resource: bool,
    pub input: bool,
    pub result: bool,
    pub query: bool,
    pub error: bool,
}

impl Wants {
    fn of(settings: &Settings) -> Self {
        Wants {
            subject: settings.wants("/decision/subject"),
            action: settings.wants("/decision/action"),
            resource: settings.wants("/decision/resource"),
            input: settings.wants("/decision/input"),
            result: settings.wants("/decision/result"),
            query: settings.wants("/details/query"),
            error: settings.wants("/details/error"),
        }
    }

    /// Whether records have any value that a policy might need to mask.
    pub fn is_any(self) -> bool {
        let of_request = self.subject || self.action || self.resource || self.input;
        of_request || self.result || self.query || self.error
    }
}

/// Who sent a request, as far as that is known.
#[derive(Clone, Copy)]
pub(crate) struct Caller<'t> {
    pub peer: &'t Peer,
    pub client: Option<&'t Client>,
    /// `None` before the request was read.
    pub headers: Option<&'t HeaderMap>,
}

/// Whether there is room for the records of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Room {
    Enough,
    /// The remaining room is for the records of other requests. The batch continues
    /// without its own records.
    None,
    /// The remaining room is for others, and a destination is set to stop when it is
    /// full. The batch must stop, so that no decision goes unrecorded.
    Stop,
}

pub(crate) struct Audit {
    logger: Logger,
    /// `None` after the log was closed.
    log: Mutex<Option<AuditLog>>,
    lines: Vec<Line>,
    queue: usize,
    /// The number of bytes of inputs and results that a batch can add to the log.
    batch_bytes: u64,
    pub wants: Wants,
    /// The maximum number of bytes of a text in a record.
    longest: usize,
    /// The labels as OPA's events have them, for the policy that masks values.
    pub labels: Value,
    omitted: AtomicU64,
}

/// Returns the crate's event types, with the fields and types that this server adds.
fn catalog() -> Result<Catalog, String> {
    let types = decision_server_events().into_iter().map(|one| {
        let revision = || Field::text("revision", 256);
        match one.name() {
            DECIDED => one
                .field(revision())
                .field(Field::text("query", 4096).private())
                .field(Field::text("error", 4096).private()),
            DATA_CHANGED => one.field(Field::text("method", 16)),
            POLICY_DELETED => one.field(revision()),
            _ => one,
        }
    });
    let own = [
        EventType::new(FILES_LOADED, "Credentials loaded")
            .category(Category::Update)
            .field(Field::text("part", 64)),
        EventType::new(OMITTED, "Records of a batch left out")
            .category(Category::Other)
            .severity(Severity::Medium)
            .field(Field::text("decision_id", 256))
            .field(Field::integer("records")),
    ];
    Catalog::new(types.chain(own)).map_err(|error| error.to_string())
}

fn labels(settings: &Settings, instance: &str) -> Value {
    let label = |name: &str, value: &str| (Value::from(name), Value::from(value));
    let own = [
        label("id", instance),
        label("version", env!("CARGO_PKG_VERSION")),
    ];
    let given = settings
        .labels
        .iter()
        .map(|(name, value)| label(name, value));
    Value::object(own.into_iter().chain(given).collect())
}

/// Returns the start of a text. If the text is longer than `most`, the result is slightly
/// longer than `most` too, so that the record shows that the text was cut.
pub(crate) fn beginning(text: &str, most: usize) -> &str {
    let end = most.saturating_add(8);
    if text.len() <= end {
        return text;
    }
    let end = (0..=end).rev().find(|end| text.is_char_boundary(*end));
    &text[..end.unwrap_or(0)]
}

fn party(client: &Client) -> Party {
    match client {
        Client::Certificate(subject) => {
            Party::new("certificate", Text::from(std::sync::Arc::clone(subject)))
        }
        Client::Token(name) => Party::new("token", Text::from(std::sync::Arc::clone(name))),
    }
}

/// Returns the `X-Request-ID` header if it is short and has only printable ASCII
/// characters and tabs.
fn request_id(headers: &HeaderMap) -> Option<String> {
    let id = headers.get("x-request-id")?.to_str().ok()?;
    (1..=LONGEST_REQUEST_ID)
        .contains(&id.len())
        .then(|| id.to_owned())
}

/// Returns the `traceparent` header (W3C Trace Context). An invalid one is left out,
/// because it comes from the client.
pub(crate) fn trace(headers: &HeaderMap) -> Option<Trace> {
    headers.get("traceparent")?.to_str().ok()?.parse().ok()
}

/// Returns the code for a kind of error, such as `spool_full` for `SpoolFull`.
fn code(name: &str) -> String {
    let mut code = String::with_capacity(name.len() + 4);
    for letter in name.chars() {
        if letter.is_ascii_uppercase() && !code.is_empty() {
            code.push('_');
        }
        code.push(letter.to_ascii_lowercase());
    }
    code
}

/// Why the server stops before it listens.
#[derive(Debug)]
pub(crate) struct Ended {
    /// The exit code: 2 for an invalid setting, 1 for anything else.
    pub code: u8,
    pub reason: String,
}

impl Ended {
    fn invalid(reason: String) -> Self {
        Ended { code: 2, reason }
    }
}

impl<T: Into<String>> From<T> for Ended {
    fn from(reason: T) -> Self {
        Ended {
            code: 1,
            reason: reason.into(),
        }
    }
}

impl Audit {
    /// Reads the settings and opens the destinations.
    pub fn start(source: &Source) -> Result<Self, Ended> {
        let invalid = |error: String| Ended::invalid(format!("audit-config: {error}"));
        let settings = source.settings().map_err(invalid)?;
        let instance = match &settings.instance {
            Some(instance) => instance.clone(),
            None => {
                let id = new_id().ok_or_else(|| Ended::from("there are no random numbers"));
                id?.to_string()
            }
        };
        let wants = Wants::of(&settings);
        let (labels, longest) = (labels(&settings, &instance), settings.text_bytes);
        let (lines, queue) = (settings.lines.clone(), settings.queue);
        let bytes = lines.iter().filter_map(|line| line.bytes);
        let batch_bytes = bytes.fold(settings.queue_bytes, usize::min) as u64 / 4;
        let service = Service::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        let log = settings
            .start(service, catalog()?, instance)
            .map_err(|error| {
                let text = match source {
                    Source::Stdout(..) => format!("audit-include: {error}"),
                    Source::File(path) => format!("audit-config: {path:?}: {error}"),
                };
                match error {
                    StartError::Open(..) | StartError::Thread(_) => Ended::from(text),
                    _ => Ended::invalid(text),
                }
            })?;
        Ok(Audit {
            logger: log.logger(),
            log: Mutex::new(Some(log)),
            lines,
            queue,
            batch_bytes,
            wants,
            longest,
            labels,
            omitted: AtomicU64::new(0),
        })
    }

    /// Records an event that is about to happen. If the log can't take the event, for
    /// example because a destination has stopped, the event must not happen.
    pub fn record(&self, event: Event) -> Result<(), audit_log::Refused> {
        self.logger.record(event).map(drop)
    }

    /// Records an event that has already happened. If the log can't take the event, it
    /// counts and reports that itself.
    fn note(&self, event: Event) {
        let _ = self.record(event);
    }

    /// Returns a text of a request, cut to about the length that a record can have.
    pub fn text(&self, text: &str) -> Text {
        beginning(text, self.longest).to_owned().into()
    }

    /// Returns an event of this type, with what is known of its request.
    pub fn of(&self, kind: &'static str, caller: Caller<'_>) -> Event {
        self.about(Event::new(kind), caller)
    }

    pub fn about(&self, event: Event, caller: Caller<'_>) -> Event {
        let mut event = event.address(caller.peer.address.clone());
        if let Some(client) = caller.client {
            event = event.actor(party(client));
        }
        let Some(headers) = caller.headers else {
            return event;
        };
        if let Some(id) = request_id(headers) {
            event = event.request_id(id);
        }
        event.trace(trace(headers))
    }

    pub fn started(&self, settings: &str) {
        let event = Event::new(STARTED).detail("version", env!("CARGO_PKG_VERSION"));
        self.note(event.detail("settings", settings));
    }

    /// Records that a client was refused. A client can cause this as often as it likes,
    /// so equal events are counted instead of repeated.
    pub fn refused(&self, caller: Caller<'_>, reason: &'static str) {
        let address = caller.peer.ip.as_ref().map(IpAddr::to_string);
        let event = self.of(CALLER_REFUSED, caller);
        self.note(
            event
                // The port is left out because it differs for each connection.
                .address(address.unwrap_or_else(|| "unix".into()))
                .outcome(Outcome::Failure)
                .reason(reason)
                .repeats(),
        );
    }

    pub fn loaded(&self, loaded: &Loaded) {
        let event = match loaded {
            Loaded::Policies {
                counts, revision, ..
            } => Event::new(LOADED)
                .detail("source", "files")
                .detail("policies", counts.policies)
                .detail("revision", &**revision),
            _ => Event::new(FILES_LOADED).detail("part", loaded.part().name()),
        };
        self.note(event);
    }

    pub fn load_failed(&self, part: Part, failure: &Failure) {
        let event = match part {
            Part::Policies => Event::new(LOADED).detail("source", "files"),
            _ => Event::new(FILES_LOADED).detail("part", part.name()),
        };
        self.failed(event, &failure.0);
    }

    /// `source` says where the bundle comes from: `bundle` for the service, `saved` for
    /// the saved copy.
    pub fn bundle_failed(&self, source: &str, bundle: &str, reason: &str) {
        let event = Event::new(LOADED).detail("source", format!("{source}:{bundle}"));
        self.failed(event, reason);
    }

    fn failed(&self, event: Event, reason: &str) {
        // The same failure can repeat each time the files are checked for changes.
        self.note(
            event
                .outcome(Outcome::Failure)
                .reason(self.text(reason))
                .repeats(),
        );
    }

    pub fn bundle_loaded(&self, source: &str, bundle: &str, revision: Option<&str>) {
        let event = Event::new(LOADED).detail("source", format!("{source}:{bundle}"));
        self.note(match revision {
            Some(revision) => event.detail("revision", beginning(revision, 256)),
            None => event,
        });
    }

    /// Records that a client is about to change the data at a path.
    pub fn data_changes(
        &self,
        caller: Caller<'_>,
        method: &str,
        path: &str,
    ) -> Result<(), audit_log::Refused> {
        let event = self.of(DATA_CHANGED, caller);
        self.record(
            event
                .detail("path", beginning(path, 512))
                .detail("method", method),
        )
    }

    /// Records that a client is about to upload or delete a policy. `revision` is the
    /// revision of the policies after the change.
    pub fn policy_changes(
        &self,
        caller: Caller<'_>,
        is_deleted: bool,
        id: &str,
        revision: &str,
    ) -> Result<(), audit_log::Refused> {
        let kind = if is_deleted {
            POLICY_DELETED
        } else {
            POLICY_CHANGED
        };
        self.record(
            self.of(kind, caller)
                .target(Party::new("policy", self.text(id)))
                .detail("revision", revision),
        )
    }

    /// Returns whether there is room for the records of a batch. A client can ask for 100
    /// decisions at once, so batches can only use the first half of each queue. `copied`
    /// is about how many bytes the batch has added to the log. If that is more than a
    /// quarter of the smallest limit for a queue's bytes, the batch gets no more room.
    pub fn room(&self, copied: u64) -> Room {
        let status = self.logger.status();
        // Events that wait to become records will go to every destination, so they count
        // for each queue.
        let is_over = |waiting: u64, most: usize| {
            status.waiting.saturating_add(waiting) > most as u64 / 2 || self.is_large(copied)
        };
        let is_full = |(line, state): (&Line, &audit_log::DestinationStatus)| {
            line.queue.is_some_and(|most| is_over(state.waiting, most))
        };
        let is_full_itself = is_over(0, self.queue);
        let lines = || self.lines.iter().zip(&status.destinations);
        if self.lines.iter().any(|line| line.stops) {
            // Destinations that don't stop drop the records that they have no room for,
            // so they don't end the batch.
            let is_full = is_full_itself || lines().any(|one| one.0.stops && is_full(one));
            return if is_full { Room::Stop } else { Room::Enough };
        }
        // Records are only left out if the log's own queue has no room for them, or if no
        // destination has. A single destination that is down doesn't keep the others from
        // getting records.
        if is_full_itself || lines().all(is_full) {
            Room::None
        } else {
            Room::Enough
        }
    }

    /// Returns whether a batch has added so many bytes that it gets no more room.
    pub fn is_large(&self, copied: u64) -> bool {
        copied > self.batch_bytes
    }

    /// Records that records of a batch were left out.
    pub fn omitted(&self, caller: Caller<'_>, decision_id: &str, records: u64) {
        self.omitted.fetch_add(records, Relaxed);
        let event = self.of(OMITTED, caller).outcome(Outcome::Failure);
        self.note(
            event
                .detail("decision_id", decision_id)
                .detail("records", records),
        );
    }

    /// Returns whether the log can take records, so that decisions can be made.
    pub fn is_ready(&self) -> bool {
        self.logger.ready().is_ok()
    }

    pub fn status(&self) -> Status {
        self.logger.status()
    }

    /// Returns the state of each destination, as JSON members for the health answer of
    /// the admin listener.
    pub fn health(&self) -> String {
        let is_ready = if self.is_ready() { "ok" } else { "failed" };
        let destinations = self.status().destinations.into_iter().map(|one| {
            let last = one.trouble.map(|last| {
                let since = last.time.duration_since(UNIX_EPOCH).unwrap_or_default();
                format!(
                    ",\"last_error\":{},\"last_error_at\":{}",
                    quoted(&code(&format!("{:?}", last.kind))),
                    since.as_secs()
                )
            });
            format!(
                "{}:{{\"failing\":{}{}}}",
                quoted(&one.name),
                one.failing,
                last.unwrap_or_default()
            )
        });
        let destinations: Vec<String> = destinations.collect();
        format!(
            "\"audit_log\":\"{is_ready}\",\"audit_destinations\":{{{}}}",
            destinations.join(",")
        )
    }

    /// Adds the counters in the text format of Prometheus.
    pub fn metrics(&self, text: &mut String) {
        let status = self.status();
        text.push_str("# TYPE rego_audit_events_total counter\n");
        for (result, count) in [
            ("accepted", status.accepted),
            ("dropped", status.dropped),
            ("refused", status.refused),
        ] {
            let _ = writeln!(
                text,
                "rego_audit_events_total{{result=\"{result}\"}} {count}"
            );
        }
        let _ = writeln!(
            text,
            "# TYPE rego_audit_omitted_records_total counter\n\
             rego_audit_omitted_records_total {}",
            self.omitted.load(Relaxed)
        );
        let all = &status.destinations;
        // The name has no control characters. For all others, JSON and Prometheus use the
        // same escapes.
        let name = |one: &audit_log::DestinationStatus| quoted(&one.name);
        text.push_str("# TYPE rego_audit_records_total counter\n");
        for one in all {
            for (result, count) in [
                ("sent", one.sent),
                ("dropped", one.dropped),
                ("refused", one.refused),
                ("skipped", one.skipped),
            ] {
                let _ = writeln!(
                    text,
                    "rego_audit_records_total{{destination={},result=\"{result}\"}} {count}",
                    name(one)
                );
            }
        }
        type Value = fn(&audit_log::DestinationStatus) -> u64;
        let gauges: [(&str, Value); 3] = [
            ("rego_audit_waiting_records", |one| one.waiting),
            ("rego_audit_oldest_record_seconds", |one| {
                one.oldest.map_or(0, |age| age.as_secs())
            }),
            ("rego_audit_failing", |one| one.failing.into()),
        ];
        for (gauge, value) in gauges {
            let _ = writeln!(text, "# TYPE {gauge} gauge");
            for one in all {
                let _ = writeln!(text, "{gauge}{{destination={}}} {}", name(one), value(one));
            }
        }
    }

    /// Records that the server stops, and gives the log time to write the remaining
    /// records.
    pub fn close(&self, most: Duration) {
        self.note(Event::new(STOPPED));
        let log = self
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(log) = log else { return };
        let left = log.shutdown(most.max(SHORTEST_END));
        for end in left.checkpoints {
            tracing::info!(destination = end.destination, checkpoint = %end.checkpoint, "the audit log ends");
        }
        if left.spooled > 0 {
            tracing::info!(
                records = left.spooled,
                "audit records wait in the spool for the next start"
            );
        }
        if left.records > 0 {
            tracing::warn!(
                records = left.records,
                "audit records are lost: their destination didn't take them in time"
            );
        }
        if left.untold > 0 {
            tracing::warn!(
                count = left.untold,
                "the audit log has no record of audit records that were dropped, or of a file that was changed"
            );
        }
    }
}

/// The state of the destinations at the last check.
#[derive(Default)]
pub(crate) struct Watched {
    states: Vec<(bool, u64)>,
    dropped: u64,
}

impl Watched {
    /// Logs what has changed since the last check: destinations that fail or work again,
    /// and records that were lost.
    pub fn look(&mut self, audit: &Audit) {
        let status = audit.status();
        let lost = status.dropped - self.dropped.min(status.dropped);
        if lost > 0 {
            tracing::warn!(
                records = lost,
                "the queue of the audit log is full, and records were dropped"
            );
        }
        self.dropped = status.dropped;
        self.states.resize(status.destinations.len(), (false, 0));
        for (one, (was_failing, before)) in status.destinations.iter().zip(&mut self.states) {
            let destination = &*one.name;
            match (one.failing, *was_failing) {
                (true, false) => {
                    let reason = one.trouble.map(|trouble| trouble.kind.to_string());
                    tracing::error!(destination, reason, "audit records can't be written");
                }
                (false, true) => {
                    tracing::info!(destination, "audit records can be written again");
                }
                _ => {}
            }
            let gone = one.dropped + one.refused;
            if gone > *before {
                tracing::warn!(
                    destination,
                    records = gone - *before,
                    "audit records were dropped or refused"
                );
            }
            (*was_failing, *before) = (one.failing, gone);
        }
    }
}

#[cfg(test)]
mod tests;
