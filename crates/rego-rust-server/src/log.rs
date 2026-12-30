//! The operational log, on standard error. Its lines include text from a policy only
//! if `--log-policy-errors` is set, and values from a request only if a policy
//! prints them and `--log-print` is set. The line about a change of the data or of a
//! policy includes the path or ID from the request.

use std::fmt;
use std::io::{self, Write as _};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::Level;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
}

/// Starts the log. Events before this call aren't written.
pub(crate) fn start(format: Format, level: Level) {
    let log = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_max_level(level)
        .with_ansi(false)
        .with_target(false)
        // Otherwise, if standard error can't be written to, the library reports that
        // on standard error too, which panics.
        .log_internal_errors(false);
    match format {
        Format::Text => log.init(),
        Format::Json => log
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(false)
            .init(),
    }
}

/// Writes an error in the command line, before the log format is known.
pub(crate) fn plain(error: impl fmt::Display) {
    let _ = writeln!(io::stderr().lock(), "error: {error}");
}

/// Limits the logging of an event that clients can cause as often as they like to
/// once in ten seconds, and counts the occurrences that were left out.
pub(crate) struct Repeated {
    state: Mutex<(Option<Instant>, u64)>,
}

impl Repeated {
    const EVERY: Duration = Duration::from_secs(10);

    pub const fn new() -> Self {
        Repeated {
            state: Mutex::new((None, 0)),
        }
    }

    /// Calls `log` with the number of occurrences left out since the last call,
    /// unless that call was less than ten seconds ago.
    pub fn log(&self, log: impl FnOnce(u64)) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.0.is_some_and(|last| last.elapsed() < Self::EVERY) {
            state.1 += 1;
            return;
        }
        let left_out = std::mem::take(&mut state.1);
        state.0 = Some(Instant::now());
        drop(state);
        log(left_out);
    }
}

/// Makes a panic log its location without its message, because the message can quote
/// a value.
pub(crate) fn quiet_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        tracing::error!(place, "internal error");
    }));
}
