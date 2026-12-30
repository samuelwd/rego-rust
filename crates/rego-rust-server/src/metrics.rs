//! Counters in the text format of Prometheus.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use hyper::StatusCode;

use crate::events::{Event, Outcome, Refusal};
use crate::load::Part;

/// Every status that the code of this server responds with.
const STATUSES: [u16; 16] = [
    200, 204, 304, 400, 401, 403, 404, 405, 408, 409, 413, 415, 421, 500, 501, 503,
];
const OUTCOMES: [(Outcome, &str); 3] = [
    (Outcome::Defined, "defined"),
    (Outcome::Undefined, "undefined"),
    (Outcome::Failed, "error"),
];

#[derive(Default)]
pub(crate) struct Metrics {
    statuses: [AtomicU64; STATUSES.len()],
    decisions: [AtomicU64; OUTCOMES.len()],
    refused_connections: AtomicU64,
    failed_handshakes: AtomicU64,
    unlogged: AtomicU64,
    failed_loads: [AtomicU64; Part::ALL.len()],
    /// 1 if the last load of the part failed, so what is in use may be older
    /// than the files; otherwise 0.
    last_load_failed: [AtomicU64; Part::ALL.len()],
}

impl Metrics {
    pub fn count_status(&self, status: StatusCode) {
        if let Some(at) = STATUSES.iter().position(|one| *one == status.as_u16()) {
            self.statuses[at].fetch_add(1, Relaxed);
        }
    }

    pub fn count(&self, event: &Event<'_>) {
        let add = |counter: &AtomicU64| {
            counter.fetch_add(1, Relaxed);
        };
        match event {
            Event::Refused(Refusal::TooManyConnections) => add(&self.refused_connections),
            Event::Refused(Refusal::Handshake(..)) => add(&self.failed_handshakes),
            Event::NotLogged(_) => add(&self.unlogged),
            // The discriminant of a part is its index in `Part::ALL`.
            Event::LoadFailed(part, _) => {
                add(&self.failed_loads[*part as usize]);
                self.last_load_failed[*part as usize].store(1, Relaxed);
            }
            Event::Loaded(loaded) => {
                self.last_load_failed[loaded.part() as usize].store(0, Relaxed)
            }
            // The discriminant of an outcome is its index in `OUTCOMES`.
            Event::Decided(outcome) => add(&self.decisions[*outcome as usize]),
            // The other refusals are counted by their status, and the other
            // events aren't counted.
            _ => {}
        }
    }

    pub fn text(&self) -> String {
        let mut text = String::from("# TYPE rego_decisions_total counter\n");
        for ((_, name), counter) in OUTCOMES.iter().zip(&self.decisions) {
            let _ = writeln!(
                text,
                "rego_decisions_total{{result=\"{name}\"}} {}",
                counter.load(Relaxed)
            );
        }
        text.push_str("# TYPE rego_http_responses_total counter\n");
        for (status, counter) in STATUSES.iter().zip(&self.statuses) {
            let _ = writeln!(
                text,
                "rego_http_responses_total{{code=\"{status}\"}} {}",
                counter.load(Relaxed)
            );
        }
        for (name, counter) in [
            ("rego_refused_connections_total", &self.refused_connections),
            ("rego_failed_tls_handshakes_total", &self.failed_handshakes),
            ("rego_unlogged_decisions_total", &self.unlogged),
        ] {
            let _ = writeln!(
                text,
                "# TYPE {name} counter\n{name} {}",
                counter.load(Relaxed)
            );
        }
        for (name, kind, counters) in [
            ("rego_failed_loads_total", "counter", &self.failed_loads),
            ("rego_last_load_failed", "gauge", &self.last_load_failed),
        ] {
            let _ = writeln!(text, "# TYPE {name} {kind}");
            for (part, counter) in Part::ALL.iter().zip(counters) {
                let _ = writeln!(
                    text,
                    "{name}{{part=\"{}\"}} {}",
                    part.name(),
                    counter.load(Relaxed)
                );
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_outcome_has_its_counter() {
        for (at, (outcome, _)) in OUTCOMES.iter().enumerate() {
            assert_eq!(*outcome as usize, at);
        }
        for (at, part) in Part::ALL.iter().enumerate() {
            assert_eq!(*part as usize, at);
        }
        let metrics = Metrics::default();
        metrics.count(&Event::Decided(Outcome::Failed));
        metrics.count_status(StatusCode::NO_CONTENT);
        let text = metrics.text();
        assert!(text.contains("rego_decisions_total{result=\"error\"} 1\n"));
        assert!(text.contains("rego_http_responses_total{code=\"204\"} 1\n"));
    }
}
