//! What ends an evaluation from outside: a caller's word, or a time.

use crate::Options;
use crate::error::{EvalCode, Fault, LoadCode, LoadError, Location};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Cancels evaluations from another thread.
///
/// Clones share one state: after [`Cancel::cancel`], every evaluation whose
/// [`Options`](crate::Options) have a clone returns
/// [`EvalCode::Cancelled`](crate::EvalCode::Cancelled), those that start later
/// included. Create a new `Cancel` for each request.
///
/// See [Cancellation](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation)
/// for how long an evaluation can take to end.
///
/// # Examples
///
/// ```
/// use rego_rust::{Cancel, Engine, EvalCode, Options, Value};
/// use std::{thread, time::Duration};
///
/// let policy = "package example\nslow if { some i, j in numbers.range(1, 50000); i + j == 0 }";
/// let engine = Engine::load(&[("example.rego", policy)])?;
/// let query = engine.query("data.example.slow")?;
///
/// let cancel = Cancel::new();
/// let options = Options::default().with_cancel(cancel.clone());
/// thread::scope(|scope| {
///     let evaluation = scope.spawn(|| engine.eval(&query, &Value::null(), None, &options));
///     thread::sleep(Duration::from_millis(1));
///     cancel.cancel();
///     let error = evaluation.join().unwrap().unwrap_err();
///     assert_eq!(error.code, EvalCode::Cancelled);
/// });
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    /// Creates a `Cancel` that isn't cancelled.
    pub fn new() -> Cancel {
        Cancel::default()
    }

    /// Cancels the evaluations that have a clone of this `Cancel`. It can't be
    /// undone.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Returns whether [`Cancel::cancel`] was called on this `Cancel` or a clone.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Limits the long calls of one caller, so that the evaluations of others still
/// find a place among those of the [`Engine`](crate::Engine).
///
/// Clones share one count. Set a clone in the [`Options`](crate::Options) of every
/// evaluation for the same caller, also with different engines. It counts requests,
/// lookups, and [calls that can't be
/// interrupted](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation)
/// until they end, abandoned ones included. One more ends the evaluation with
/// [`EvalCode::Busy`](crate::EvalCode::Busy). An evaluation runs
/// one call at a time, so allow at least as many as the caller has evaluations.
///
/// With [`LongCalls::with_bytes`], abandoned calls also have a limit on memory, and
/// with [`LongCalls::with_total`], one limit applies to several callers together.
///
/// # Examples
///
/// ```
/// use rego_rust::{LongCalls, Options};
/// use std::{collections::HashMap, time::{Duration, Instant}};
///
/// let mut callers: HashMap<&str, LongCalls> = HashMap::new();
/// // Callers without a call that still runs don't have to be kept.
/// callers.retain(|_, calls| calls.running() > 0);
/// let calls = callers.entry("alice").or_insert_with(|| LongCalls::new(8));
/// let options = Options::default()
///     .with_deadline(Instant::now() + Duration::from_millis(50))
///     .with_long_calls(calls.clone());
/// ```
#[derive(Clone, Debug)]
pub struct LongCalls {
    most: usize,
    bytes: u64,
    places: Arc<Places>,
    total: Option<Arc<LongCalls>>,
}

impl LongCalls {
    /// Allows `most` calls at a time.
    pub fn new(most: usize) -> LongCalls {
        LongCalls {
            most,
            bytes: u64::MAX,
            places: Arc::default(),
            total: None,
        }
    }

    /// Limits the memory that the calls may take together, as an estimate in bytes.
    /// Defaults to no limit.
    ///
    /// The limit applies only while an abandoned call is running. Then a call that needs
    /// more than what is left ends its evaluation with
    /// [`EvalCode::Busy`](crate::EvalCode::Busy) before it starts. Without abandoned
    /// calls, the number of evaluations limits the memory: a call needs up to about three
    /// times [`Limits::size`](crate::Limits::size). To leave room for others, set at
    /// least that much for each evaluation at the same time.
    #[must_use]
    pub fn with_bytes(mut self, bytes: u64) -> LongCalls {
        self.bytes = bytes;
        self
    }

    /// Counts the calls in `total` too, whose limits apply in addition. Give the callers
    /// clones of the same `total` to limit them together, also with different engines.
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::LongCalls;
    ///
    /// let total = LongCalls::new(16).with_bytes(1 << 30);
    /// let alice = LongCalls::new(4).with_bytes(1 << 29).with_total(&total);
    /// let bob = LongCalls::new(4).with_bytes(1 << 29).with_total(&total);
    /// ```
    #[must_use]
    pub fn with_total(mut self, total: &LongCalls) -> LongCalls {
        self.total = Some(Arc::new(total.clone()));
        self
    }

    /// Returns how many calls are running, abandoned ones included.
    pub fn running(&self) -> usize {
        // Nothing panics while it has the lock.
        self.places.taken.lock().map_or(0, |taken| taken.running)
    }

    /// Takes a place for a call of so many bytes here and in all totals.
    fn place(&self, bytes: u64, places: &mut Vec<Place>) -> Result<(), Fault> {
        let taken = self.places.free(self.most, bytes, self.bytes);
        places.push(taken.map_err(|full| match full {
            Full::Places => busy(format!("the caller runs {} long calls already", self.most)),
            Full::Bytes => busy("abandoned long calls hold the memory that this one needs".into()),
        })?);
        self.total
            .as_ref()
            .map_or(Ok(()), |total| total.place(bytes, places))
    }
}

pub(crate) fn busy(message: String) -> Fault {
    Fault::new(EvalCode::Busy, message)
}

/// What may stop an evaluation, and how much it may leave behind.
#[derive(Clone, Debug, Default)]
pub(crate) struct Stop {
    pub cancel: Option<Cancel>,
    pub deadline: Option<Instant>,
    pub calls: Option<LongCalls>,
}

impl Stop {
    pub fn of(options: &Options) -> Stop {
        Stop {
            cancel: options.cancel.clone(),
            deadline: options.deadline,
            calls: options.long_calls.clone(),
        }
    }

    /// The places of a call of so many bytes among the caller's own, if those have a
    /// limit. The error has [`EvalCode::Busy`].
    pub fn own_places(&self, bytes: u64) -> Result<Vec<Place>, Fault> {
        let mut places = Vec::new();
        if let Some(calls) = &self.calls {
            calls.place(bytes, &mut places)?;
        }
        Ok(places)
    }

    pub fn is_set(&self) -> bool {
        self.cancel.is_some() || self.deadline.is_some()
    }

    /// Whether another thread may stop the evaluation.
    #[cfg(feature = "network")]
    pub fn has_cancel(&self) -> bool {
        self.cancel.is_some()
    }

    /// Whether the evaluation has to end now.
    pub fn is_due(&self) -> bool {
        self.cancel.as_ref().is_some_and(Cancel::is_cancelled)
            || self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    pub fn check(&self) -> Result<(), Fault> {
        if self.is_due() {
            return Err(Stop::error());
        }
        Ok(())
    }

    #[cold]
    pub fn error() -> Fault {
        Fault::new(EvalCode::Cancelled, "the evaluation was cancelled")
    }

    /// So much time, or what is left of it before the deadline.
    pub fn within(&self, time: Duration) -> Duration {
        let left = |end: Instant| end.saturating_duration_since(Instant::now());
        self.deadline.map_or(time, |end| time.min(left(end)))
    }

    /// Waits so long for something, in short turns when another thread can say
    /// to stop. `turn` waits for no longer than it is told, and gives what came.
    pub fn wait<T>(
        &self,
        time: Duration,
        mut turn: impl FnMut(Duration) -> Option<T>,
    ) -> Option<T> {
        const TURN: Duration = Duration::from_millis(10);
        let time = self.within(time);
        if self.cancel.is_none() {
            return turn(time);
        }
        let started = Instant::now();
        loop {
            let left = time.saturating_sub(started.elapsed());
            if self.is_due() {
                return None;
            }
            let came = turn(left.min(TURN));
            if came.is_some() || left <= TURN {
                return came;
            }
        }
    }
}

/// Looks at a stop while a query is prepared, once for so many terms or tokens.
#[derive(Clone, Debug, Default)]
pub(crate) struct Watch {
    stop: Stop,
    looks: Cell<u32>,
    due: Cell<bool>,
}

impl Watch {
    pub fn new(stop: &Stop) -> Watch {
        Watch {
            stop: stop.clone(),
            ..Watch::default()
        }
    }

    /// Whether to end now. Once it is, it stays so.
    #[inline]
    pub fn is_due(&self) -> bool {
        const TURN: u32 = 1000;
        let looks = self.looks.get();
        self.looks.set(looks.wrapping_add(1));
        if looks.is_multiple_of(TURN) && self.stop.is_due() {
            self.due.set(true);
        }
        self.due.get()
    }

    pub fn check(&self) -> Result<(), LoadError> {
        if self.is_due() {
            return Err(Watch::error());
        }
        Ok(())
    }

    /// The same at once, between two passes over everything.
    pub fn check_now(&self) -> Result<(), LoadError> {
        if self.due.get() || self.stop.is_due() {
            return Err(Watch::error());
        }
        Ok(())
    }

    #[cold]
    fn error() -> LoadError {
        let nowhere = Location::default();
        LoadError::new(LoadCode::Cancelled, &nowhere, "the query was cancelled")
    }
}

/// How much of an engine's work goes on that nothing interrupts: look-ups of names,
/// requests or long calls. An evaluation that ends meanwhile leaves it behind.
#[derive(Debug, Default)]
pub(crate) struct Places {
    taken: Mutex<Taken>,
    ended: Condvar,
}

#[derive(Debug, Default)]
struct Taken {
    running: usize,
    /// How many of them nobody waits for.
    abandoned: usize,
    /// About what all of them may take.
    bytes: u64,
}

/// Why there is no place.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Full {
    Places,
    Bytes,
}

/// One such work's place, given back when it is dropped.
pub(crate) struct Place {
    places: Arc<Places>,
    bytes: u64,
    /// Changed under the lock of the places alone.
    state: Arc<State>,
}

#[derive(Default)]
struct State {
    has_ended: AtomicBool,
    is_abandoned: AtomicBool,
}

/// Tells a place that nobody waits for its work any more.
pub(crate) struct Waiting(Arc<Places>, Arc<State>);

impl Place {
    pub fn waiting(&self) -> Waiting {
        Waiting(self.places.clone(), self.state.clone())
    }
}

impl Waiting {
    pub fn abandon(&self) {
        let Ok(mut taken) = self.0.taken.lock() else {
            return;
        };
        if !self.1.has_ended.load(Ordering::Relaxed) {
            self.1.is_abandoned.store(true, Ordering::Relaxed);
            taken.abandoned += 1;
        }
    }
}

impl Places {
    /// Waits until fewer than `most` are taken, for so long at most, and takes one.
    #[cfg(feature = "network")]
    pub fn place(self: &Arc<Self>, most: usize, stop: &Stop, time: Duration) -> Option<Place> {
        stop.wait(time, |time| {
            let taken = self.taken.lock().ok()?;
            let is_full = |taken: &mut Taken| taken.running >= most;
            let waited = self.ended.wait_timeout_while(taken, time, is_full);
            let (mut taken, waited) = waited.ok()?;
            if waited.timed_out() {
                return None;
            }
            Some(self.take(&mut taken, 0))
        })
    }

    fn take(self: &Arc<Self>, taken: &mut Taken, bytes: u64) -> Place {
        taken.running += 1;
        taken.bytes = taken.bytes.saturating_add(bytes);
        Place {
            places: self.clone(),
            bytes,
            state: Arc::default(),
        }
    }

    /// A place for work that is not to wait for others: an error at once when `most`
    /// are taken, or when it would hold more than `most_bytes` together with them.
    ///
    /// The bytes count only while there is abandoned work. Without it, there is no more
    /// work than evaluations, and an evaluation within its own limits always goes on.
    pub fn free(self: &Arc<Self>, most: usize, bytes: u64, most_bytes: u64) -> Result<Place, Full> {
        let mut taken = self.taken.lock().map_err(|_| Full::Places)?;
        if taken.running >= most {
            return Err(Full::Places);
        }
        if taken.abandoned > 0 && taken.bytes.saturating_add(bytes) > most_bytes {
            return Err(Full::Bytes);
        }
        Ok(self.take(&mut taken, bytes))
    }

    /// Runs what nothing interrupts on a thread of its own, which is left behind
    /// when the evaluation is stopped meanwhile. The thread has a place until it
    /// ends, so that no more than `most` go on, whether somebody waits for them or
    /// not. While all are taken this is an error at once: who waited would do so
    /// for as long as the calls of others take. `bytes` is about what it may take in
    /// memory, with the copies of its arguments that `run` owns.
    pub fn apart<T: Send + 'static>(
        self: &Arc<Self>,
        most: usize,
        bytes: u64,
        stop: &Stop,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Fault> {
        stop.check()?;
        let mut places = stop.own_places(bytes)?;
        let place = self.free(most, bytes, u64::MAX);
        places.push(place.map_err(|_| busy(format!("the engine runs {most} long calls already")))?);
        let waiting: Vec<Waiting> = places.iter().map(Place::waiting).collect();
        let (sender, receiver) = mpsc::channel();
        let thread = thread::Builder::new().name("rego call".into());
        let spawned = thread.spawn(move || {
            let made = catch_unwind(AssertUnwindSafe(run));
            // Before the evaluation goes on, which may need a place again.
            drop(places);
            let _ = sender.send(made);
        });
        spawned.map_err(|why| {
            let message = format!("no thread for a long call: {why}");
            Fault::new(EvalCode::Internal, message)
        })?;
        match stop.wait(Duration::MAX, |time| receiver.recv_timeout(time).ok()) {
            Some(Ok(made)) => Ok(made),
            Some(Err(panic)) => resume_unwind(panic),
            None => {
                waiting.iter().for_each(Waiting::abandon);
                Err(Stop::error())
            }
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Ok(mut taken) = self.places.taken.lock() {
            self.state.has_ended.store(true, Ordering::Relaxed);
            taken.running -= 1;
            taken.bytes = taken.bytes.saturating_sub(self.bytes);
            taken.abandoned -= usize::from(self.state.is_abandoned.load(Ordering::Relaxed));
            self.places.ended.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    fn stopping(after: Duration) -> Stop {
        Stop {
            cancel: Some(Cancel::new()),
            deadline: Some(Instant::now() + after),
            calls: None,
        }
    }

    #[test]
    fn what_runs_apart_gives_its_value_or_is_left_behind() {
        let places = Arc::new(Places::default());
        let long = Duration::from_secs(600);
        // One place is enough for one call after the other.
        for turn in 0..100 {
            let made = places.apart(1, 0, &stopping(long), move || turn);
            assert_eq!(made.expect("a value"), turn);
        }
        let (sender, receiver) = mpsc::channel::<()>();
        let short = Duration::from_millis(20);
        let wait = move || receiver.recv().is_err();
        let ended = places.apart(1, 0, &stopping(short), wait);
        assert_eq!(ended.unwrap_err().code, EvalCode::Cancelled);
        // Its place is taken, and another does not wait for it.
        let begun = Instant::now();
        let ended = places.apart(1, 0, &stopping(long), || 7);
        assert_eq!(ended.unwrap_err().code, EvalCode::Busy);
        assert!(begun.elapsed() < Duration::from_secs(60));
        // Whoever is to stop is told that.
        let ended = places.apart(1, 0, &stopping(Duration::ZERO), || 7);
        assert_eq!(ended.unwrap_err().code, EvalCode::Cancelled);
        // Until it has ended.
        drop(sender);
        while places.taken.lock().expect("no panic").running > 0 {
            thread::sleep(Duration::from_millis(1));
        }
        let made = places.apart(1, 0, &stopping(long), || 7);
        assert_eq!(made.expect("a value"), 7);
        assert_eq!(places.taken.lock().expect("no panic").running, 0);
    }

    /// Many that begin at the same time are no more than the places, and so are
    /// those left behind when all are stopped.
    #[test]
    fn no_more_go_on_than_there_are_places() {
        const MOST: usize = 4;
        let places = Arc::new(Places::default());
        let running = Arc::new(AtomicUsize::new(0));
        let (go, wait) = (Arc::new(Barrier::new(20)), Arc::new(Mutex::new(())));
        let held = wait.lock().expect("no panic");
        let ended: Vec<_> = (0..20)
            .map(|_| {
                let (places, running) = (places.clone(), running.clone());
                let (go, wait) = (go.clone(), wait.clone());
                thread::spawn(move || {
                    go.wait();
                    let stop = stopping(Duration::from_millis(200));
                    let run = move || {
                        running.fetch_add(1, Ordering::SeqCst);
                        drop(wait.lock());
                    };
                    places.apart(MOST, 0, &stop, run).unwrap_err().code
                })
            })
            .collect();
        let ended: Vec<_> = ended.into_iter().map(|one| one.join().unwrap()).collect();
        let left = ended.iter().filter(|code| **code == EvalCode::Cancelled);
        assert_eq!(left.count(), MOST, "{ended:?}");
        assert!(
            ended
                .iter()
                .all(|code| [EvalCode::Cancelled, EvalCode::Busy].contains(code))
        );
        assert_eq!(running.load(Ordering::SeqCst), MOST);
        drop(held);
    }

    /// What a caller has left behind counts for it alone.
    #[test]
    fn a_caller_leaves_places_to_others() {
        let places = Arc::new(Places::default());
        let long = Duration::from_secs(600);
        let of = |calls: &LongCalls, after| Stop {
            calls: Some(calls.clone()),
            ..stopping(after)
        };
        let (one, other) = (LongCalls::new(2), LongCalls::new(2));
        let (sender, receiver) = mpsc::channel::<()>();
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..2 {
            let receiver = receiver.clone();
            let wait = move || drop(receiver.lock().map(|receiver| receiver.recv()));
            let ended = places.apart(4, 0, &of(&one, Duration::from_millis(20)), wait);
            assert_eq!(ended.unwrap_err().code, EvalCode::Cancelled);
        }
        assert_eq!(one.running(), 2);
        let ended = places.apart(4, 0, &of(&one, long), || 7);
        assert_eq!(ended.unwrap_err().code, EvalCode::Busy);
        assert_eq!(places.taken.lock().expect("no panic").running, 2);
        let made = places.apart(4, 0, &of(&other, long), || 7);
        assert_eq!(made.expect("a value"), 7);
        // Another engine counts the caller's too, and no place is kept by an error.
        let full = Arc::new(Places::default());
        assert!(full.apart(0, 0, &of(&other, long), || 7).is_err());
        assert_eq!(other.running(), 0);
        drop(sender);
        while one.running() > 0 {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(places.apart(4, 0, &of(&one, long), || 7).is_ok());
    }

    /// The memory has a limit for one caller and for all while abandoned calls run, and
    /// none before: evaluations that go on are as many as somebody lets in.
    /// An evaluation can be stopped just as its call ends.
    #[test]
    fn a_call_that_has_ended_is_not_abandoned() {
        let places = Arc::new(Places::default());
        let take = |bytes| places.free(1, bytes, 100);
        let place = take(10).expect("nothing runs");
        let waiting = place.waiting();
        drop(place);
        waiting.abandon();
        assert!(take(1000).is_ok(), "the limit on memory applies");
        assert_eq!(places.taken.lock().expect("no panic").abandoned, 0);
    }

    #[test]
    fn abandoned_calls_have_a_limit_on_memory() {
        let places = Arc::new(Places::default());
        let long = Duration::from_secs(600);
        let total = LongCalls::new(100).with_bytes(100);
        let caller = || LongCalls::new(100).with_bytes(50).with_total(&total);
        let (one, two, three) = (caller(), caller(), caller());
        let call = |calls: &LongCalls, bytes| {
            let stop = Stop {
                calls: Some(calls.clone()),
                ..stopping(long)
            };
            places.apart(100, bytes, &stop, || ()).map_err(|e| e.code)
        };
        let abandon = |calls: &LongCalls, bytes| {
            let (sender, receiver) = mpsc::channel::<()>();
            let stop = Stop {
                calls: Some(calls.clone()),
                ..stopping(Duration::from_millis(20))
            };
            let ended = places.apart(100, bytes, &stop, move || receiver.recv().is_err());
            assert_eq!(ended.unwrap_err().code, EvalCode::Cancelled);
            sender
        };
        // Those that go on are never refused, however much they may take.
        let (sender, receiver) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let stop = Stop {
                calls: Some(one.clone()),
                ..stopping(long)
            };
            let places = &places;
            let first = scope
                .spawn(move || places.apart(100, 1000, &stop, move || receiver.recv().is_err()));
            while one.running() == 0 {
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(call(&one, 1000), Ok(()));
            assert_eq!(call(&two, 1000), Ok(()));
            drop(sender);
            first.join().expect("no panic").expect("a value");
        });
        let held = abandon(&one, 40);
        assert_eq!(call(&one, 10), Ok(()));
        assert_eq!(call(&one, 11), Err(EvalCode::Busy));
        // The others have what is left.
        assert_eq!(call(&two, 60), Ok(()));
        assert_eq!(call(&two, 61), Err(EvalCode::Busy));
        let also = abandon(&two, 40);
        assert_eq!(call(&three, 20), Ok(()));
        assert_eq!(call(&three, 21), Err(EvalCode::Busy));
        // Another engine counts the same callers.
        assert_eq!(total.running(), 2);
        drop((held, also));
        while total.running() > 0 {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(call(&three, 1000), Ok(()));
        let taken = total.places.taken.lock().expect("no panic");
        assert_eq!((taken.bytes, taken.abandoned), (0, 0));
    }

    /// The limit that an engine sets itself, whatever the processors are.
    #[test]
    fn an_engine_has_no_place_for_ever_more() {
        use crate::builtins::Context;
        use crate::{Cancel, Options};
        let cache = Arc::default();
        let context = |cancel: &Cancel| {
            let options = Options::default().with_cancel(cancel.clone());
            Context::new(&options, Arc::clone(&cache))
        };
        let wait = Arc::new(Mutex::new(()));
        let held = wait.lock().expect("no panic");
        let processors = thread::available_parallelism().map_or(1, |n| n.get());
        let most = 16.max(4 * processors);
        for _ in 0..most {
            let cancel = Cancel::new();
            let (own, wait) = (cancel.clone(), wait.clone());
            let ended = context(&cancel).apart(0, move || {
                own.cancel();
                drop(wait.lock());
            });
            assert_eq!(ended.unwrap_err().code, EvalCode::Cancelled);
        }
        let ended = context(&Cancel::new()).apart(0, || ());
        assert_eq!(ended.unwrap_err().code, EvalCode::Busy);
        drop(held);
    }

    #[test]
    #[should_panic(expected = "as it does here")]
    fn what_panics_apart_panics_here() {
        let places = Arc::new(Places::default());
        let stop = stopping(Duration::from_secs(600));
        let _ = places.apart(1, 0, &stop, || panic!("as it does here"));
    }
}
