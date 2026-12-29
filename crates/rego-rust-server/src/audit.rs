//! The audit log: what the crate `audit-log` is given of the server, and what the server
//! says of the log. Without a destination there's no log, and nothing is made for one.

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

/// What `docs/audit-log.md` calls the types that the crate doesn't have.
const FILES_LOADED: &str = "server.files.load";
const OMITTED: &str = "access.records.omit";

/// The largest file of settings.
const LARGEST_FILE: usize = 1 << 20;
/// The longest `X-Request-ID` that is recorded.
const LONGEST_REQUEST_ID: usize = 256;
/// How long the log has at the end, at least.
const SHORTEST_END: Duration = Duration::from_secs(5);
/// The time between two looks at the destinations.
pub(crate) const LOOK_EVERY: Duration = Duration::from_secs(5);

/// Where the settings of the log are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// Standard output alone, in a format, with the values at these paths.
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

    /// Whether the settings can be read.
    pub fn check(&self) -> Result<(), String> {
        self.settings().map(drop)
    }
}

/// Which values the settings have in a record. What isn't wanted isn't handed over.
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

    /// Whether a record has something that a policy could have to mask.
    pub fn is_any(self) -> bool {
        let of_request = self.subject || self.action || self.resource || self.input;
        of_request || self.result || self.query || self.error
    }
}

/// Who asks for something, as far as it's known.
#[derive(Clone, Copy)]
pub(crate) struct Caller<'t> {
    pub peer: &'t Peer,
    pub client: Option<&'t Client>,
    /// `None` before a request was read.
    pub headers: Option<&'t HeaderMap>,
}

/// Whether the records of a batch have room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Room {
    Enough,
    /// The records of others need what is left. The batch goes on without its own.
    None,
    /// The same, and a destination stops: no decision goes unrecorded.
    Stop,
}

pub(crate) struct Audit {
    logger: Logger,
    /// `None` once it's closed.
    log: Mutex<Option<AuditLog>>,
    lines: Vec<Line>,
    queue: usize,
    /// How many bytes of inputs and results a batch can hand over.
    batch_bytes: u64,
    pub wants: Wants,
    /// How many bytes of a text a record has.
    longest: usize,
    /// As OPA's events have them, for the policy that masks.
    pub labels: Value,
    omitted: AtomicU64,
}

/// The types of the crate, with what this server adds to them.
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

/// The first bytes of a text, and a few more than `most` if it's longer, so that the record
/// says that it was cut.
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

/// `X-Request-ID`, if it's a short and visible text.
fn request_id(headers: &HeaderMap) -> Option<String> {
    let id = headers.get("x-request-id")?.to_str().ok()?;
    (1..=LONGEST_REQUEST_ID)
        .contains(&id.len())
        .then(|| id.to_owned())
}

/// `traceparent` (W3C Trace Context). One that isn't well-formed is left out, as it comes
/// from the client.
pub(crate) fn trace(headers: &HeaderMap) -> Option<Trace> {
    headers.get("traceparent")?.to_str().ok()?.parse().ok()
}

/// The name of a kind of error, such as `spool_full`.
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

/// Why the server ends before it listens.
#[derive(Debug)]
pub(crate) struct Ended {
    /// The exit code: 2 for a setting, or else 1.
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
    /// Opens the destinations.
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

    /// Hands an event over. The error is that a destination stops, and then it must not
    /// happen.
    pub fn record(&self, event: Event) -> Result<(), audit_log::Refused> {
        self.logger.record(event).map(drop)
    }

    /// The same for what has happened already. The log counts and tells what it can't take.
    fn note(&self, event: Event) {
        let _ = self.record(event);
    }

    /// A text of a request, and not much more of it than a record has.
    pub fn text(&self, text: &str) -> Text {
        beginning(text, self.longest).to_owned().into()
    }

    /// An event of a type, with what is known of its request.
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

    /// Somebody wasn't let in. A client can cause this at will, so equal ones are counted.
    pub fn refused(&self, caller: Caller<'_>, reason: &'static str) {
        let address = caller.peer.ip.as_ref().map(IpAddr::to_string);
        let event = self.of(CALLER_REFUSED, caller);
        self.note(
            event
                // Each connection has a port of its own.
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

    /// `source` says where the bundle is from: `bundle` for the service, `saved` for its copy.
    pub fn bundle_failed(&self, source: &str, bundle: &str, reason: &str) {
        let event = Event::new(LOADED).detail("source", format!("{source}:{bundle}"));
        self.failed(event, reason);
    }

    fn failed(&self, event: Event, reason: &str) {
        // The same can fail at each look for changes.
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

    /// A client is about to change the data at a path.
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

    /// A client is about to upload or delete a policy. `revision` is that of the policies
    /// after it.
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

    /// Whether the records of a batch have room. A client can ask for 100 decisions at
    /// once, so these have the first half of each queue alone. `copied` is how many bytes the
    /// batch has handed over: past a quarter of a queue's, it's as if that were half full.
    pub fn room(&self, copied: u64) -> Room {
        let status = self.logger.status();
        // What waits to become records is on its way to each destination.
        let is_over = |waiting: u64, most: usize| {
            status.waiting.saturating_add(waiting) > most as u64 / 2 || self.is_large(copied)
        };
        let is_full = |(line, state): (&Line, &audit_log::DestinationStatus)| {
            line.queue.is_some_and(|most| is_over(state.waiting, most))
        };
        let is_full_itself = is_over(0, self.queue);
        let lines = || self.lines.iter().zip(&status.destinations);
        if self.lines.iter().any(|line| line.stops) {
            // The others drop what they have no room for, and don't end the batch.
            let is_full = is_full_itself || lines().any(|one| one.0.stops && is_full(one));
            return if is_full { Room::Stop } else { Room::Enough };
        }
        // One that is down doesn't cost the others their records.
        if is_full_itself || lines().all(is_full) {
            Room::None
        } else {
            Room::Enough
        }
    }

    /// Whether a batch has handed over so many bytes that it gets no more room.
    pub fn is_large(&self, copied: u64) -> bool {
        copied > self.batch_bytes
    }

    /// Records of a batch were left out.
    pub fn omitted(&self, caller: Caller<'_>, decision_id: &str, records: u64) {
        self.omitted.fetch_add(records, Relaxed);
        let event = self.of(OMITTED, caller).outcome(Outcome::Failure);
        self.note(
            event
                .detail("decision_id", decision_id)
                .detail("records", records),
        );
    }

    /// Whether decisions can be given, as far as it depends on their records.
    pub fn is_ready(&self) -> bool {
        self.logger.ready().is_ok()
    }

    pub fn status(&self) -> Status {
        self.logger.status()
    }

    /// The state of each destination, as the members of the health that the admin listener
    /// gives.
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

    /// The counters, in the text format of Prometheus.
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
        // A name has no control characters, and JSON escapes the others as Prometheus does.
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

    /// Records the end, and gives the log time to write what waits.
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

/// What was known of the destinations at the last look.
#[derive(Default)]
pub(crate) struct Watched {
    states: Vec<(bool, u64)>,
    dropped: u64,
}

impl Watched {
    /// Logs what has changed since the last look: a destination that fails or takes records
    /// again, and records that were lost.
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
