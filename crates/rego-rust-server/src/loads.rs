//! Loads the parts again. Each part has its own lock and time limit, so a part whose
//! files can't be read, such as on a disconnected network folder, doesn't delay the
//! others.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use crate::auth::seconds;
use crate::load::{Failure, Loaded, Part};

/// The time after which a load counts as failed.
pub(crate) const LONGEST_LOAD: Duration = Duration::from_secs(60);

fn now() -> u64 {
    seconds().unwrap_or(0)
}

/// When a part was loaded, and when its last load failed, in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct History {
    pub loaded_at: u64,
    /// When the last load failed, or `None` if it succeeded.
    pub failed_at: Option<u64>,
}

struct OfPart {
    /// Held by each load until it ends. Loads of the same part therefore run one after
    /// the other, and a slow load can't replace newer files with older ones.
    turn: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State>,
}

struct State {
    history: History,
    /// Whether a load gave up waiting for the one that is running. The running load may
    /// have read its files before they were changed, so its success doesn't end the
    /// failure. Only a load that starts later does.
    is_behind: bool,
}

impl OfPart {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct Loads {
    /// The parts that the settings use.
    parts: BTreeMap<Part, Arc<OfPart>>,
    most: Duration,
}

impl Loads {
    /// Creates the state for parts that have just been loaded.
    pub fn new(parts: impl Iterator<Item = Part>, most: Duration) -> Self {
        let of_part = || {
            Arc::new(OfPart {
                turn: Arc::default(),
                state: Mutex::new(State {
                    history: History {
                        loaded_at: now(),
                        failed_at: None,
                    },
                    is_behind: false,
                }),
            })
        };
        Loads {
            parts: parts.map(|part| (part, of_part())).collect(),
            most,
        }
    }

    pub fn histories(&self) -> impl Iterator<Item = (Part, History)> {
        self.parts
            .iter()
            .map(|(part, own)| (*part, own.state().history))
    }

    /// Loads a part, once the previous load of the part has ended, and calls `report`
    /// with the result. If this takes longer than the time limit, `report` is called
    /// with a failure. A load that has already started then continues: `report` is
    /// called again when it ends, and if it succeeds, the new part is still put in
    /// use. A load that is still waiting for the previous one never starts.
    pub async fn load(
        &self,
        part: Part,
        load: impl FnOnce() -> Result<Loaded, Failure> + Send + 'static,
        report: impl Fn(&Result<Loaded, Failure>) + Send + Sync + 'static,
    ) -> Result<Loaded, Failure> {
        let Some(own) = self.parts.get(&part) else {
            return Err(Failure("the settings don't have it".into()));
        };
        let end = Instant::now() + self.most;
        let report = Arc::new(report);
        let is_done = Arc::new(AtomicBool::new(false));
        let mut has_started = false;
        if let Ok(turn) = timeout_at(end, Arc::clone(&own.turn).lock_owned()).await {
            has_started = true;
            let (own, report, is_done) =
                (Arc::clone(own), Arc::clone(&report), Arc::clone(&is_done));
            let work = tokio::task::spawn_blocking(move || {
                let _turn = turn;
                own.state().is_behind = false;
                let result = catch_unwind(AssertUnwindSafe(load));
                let result = result.unwrap_or_else(|_| Err(Failure::internal()));
                {
                    let mut state = own.state();
                    match &result {
                        Ok(_) => {
                            state.history.loaded_at = now();
                            if !state.is_behind {
                                state.history.failed_at = None;
                            }
                        }
                        Err(_) => state.history.failed_at = Some(now()),
                    }
                    is_done.store(true, Relaxed);
                }
                report(&result);
                result
            });
            if let Ok(result) = timeout_at(end, work).await {
                return result.unwrap_or_else(|_| Err(Failure::internal()));
            }
        }
        {
            let mut state = own.state();
            // The load may have ended just after the time limit.
            if !is_done.load(Relaxed) {
                state.history.failed_at = Some(now());
            }
            state.is_behind |= !has_started;
        }
        let seconds = self.most.as_secs();
        let result = Err(Failure(if has_started {
            format!(
                "not loaded after {seconds} seconds. If the load still succeeds later, the \
                 new files are used"
            )
        } else {
            format!(
                "an earlier load is still running after {seconds} seconds. If it succeeds, \
                 its files are used, which can be older. Reload again after that"
            )
        }));
        report(&result);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use super::*;

    fn has_failed(loads: &Loads, part: Part) -> bool {
        let mut histories = loads.histories();
        let (_, history) = histories.find(|(one, _)| *one == part).unwrap();
        history.failed_at.is_some()
    }

    #[tokio::test]
    async fn a_load_that_hangs_fails_and_holds_off_no_other_part() {
        // The short time limit is used only for the loads that must fail.
        let (short, long) = (Duration::from_millis(50), Duration::from_secs(600));
        let mut loads = Loads::new(Part::ALL.into_iter(), short);
        let (reported, reports) = channel();
        let report = move |result: &Result<Loaded, Failure>| reported.send(result.is_ok()).unwrap();
        let (go_on, wait) = channel::<()>();
        let hangs = move || {
            let _ = wait.recv();
            Ok(Loaded::Tokens(1))
        };
        let first = loads.load(Part::Tokens, hangs, report.clone()).await;
        loads.most = long;
        let other = loads.load(
            Part::ClientCa,
            || Ok(Loaded::ClientCa(1)),
            |result| assert!(result.is_ok()),
        );
        assert!(first.is_err() && other.await.is_ok());
        assert!(has_failed(&loads, Part::Tokens) && !has_failed(&loads, Part::ClientCa));
        // The next load of the part waits for the first one, and also exceeds the time
        // limit.
        loads.most = short;
        let next = loads.load(Part::Tokens, || Ok(Loaded::Tokens(2)), report.clone());
        assert!(next.await.is_err());
        assert_eq!(reports.try_iter().collect::<Vec<_>>(), [false, false]);
        // The first load still succeeds. It may have read the files before the change
        // that the second one was for, so the part still counts as failed.
        go_on.send(()).unwrap();
        assert!(reports.recv().unwrap());
        assert!(has_failed(&loads, Part::Tokens));
        loads.most = long;
        let next = loads.load(Part::Tokens, || Ok(Loaded::Tokens(3)), report);
        assert!(matches!(next.await, Ok(Loaded::Tokens(3))));
        assert!(!has_failed(&loads, Part::Tokens));
    }

    #[tokio::test]
    async fn a_load_that_succeeds_late_ends_its_own_failure() {
        let loads = Loads::new([Part::Tokens].into_iter(), Duration::from_millis(50));
        let (reported, reports) = channel();
        let (go_on, wait) = channel::<()>();
        let load = move || {
            let _ = wait.recv();
            Ok(Loaded::Tokens(1))
        };
        let report = move |result: &Result<Loaded, Failure>| reported.send(result.is_ok()).unwrap();
        let Err(failure) = loads.load(Part::Tokens, load, report).await else {
            panic!("the load is still running");
        };
        assert!(failure.0.contains("still succeeds later"), "{failure}");
        assert!(has_failed(&loads, Part::Tokens));
        go_on.send(()).unwrap();
        assert_eq!([reports.recv(), reports.recv()], [Ok(false), Ok(true)]);
        assert!(!has_failed(&loads, Part::Tokens));
    }

    #[tokio::test]
    async fn a_load_that_panics_fails() {
        let loads = Loads::new([Part::Policies].into_iter(), Duration::from_secs(60));
        let result = loads.load(Part::Policies, || panic!("on purpose"), |_| ());
        assert!(result.await.is_err() && has_failed(&loads, Part::Policies));
        let missing = loads.load(Part::Tokens, || Ok(Loaded::Tokens(1)), |_| ());
        assert!(missing.await.is_err());
    }
}
