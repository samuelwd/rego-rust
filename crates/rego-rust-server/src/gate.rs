//! Limits how many requests are evaluated at the same time: the threads for evaluations,
//! and the queue for them.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rego_rust::LongCalls;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::events::Refusal;
use crate::shares::{Share, Shares, Who};

/// The threads of one listener, and the queue for them.
pub(crate) struct Gate {
    /// One permit for each request that is evaluated or waits for a thread.
    places: Arc<Semaphore>,
    /// The number of these places that each authenticated client has.
    shares: Arc<Shares>,
    threads: Arc<Threads>,
}

/// What a request holds while it is evaluated. This value moves along with the work,
/// which continues for a moment after the client disconnects.
pub(crate) struct Turn {
    _place: OwnedSemaphorePermit,
    _share: Option<Share>,
    thread: Thread,
}

impl Turn {
    /// Returns the limit for the client's long calls. Such a call can continue after its
    /// request has given back its thread.
    pub fn long_calls(&self) -> LongCalls {
        self.thread.long_calls.clone()
    }
}

/// The number of long calls that one client may have in addition to one for each thread.
/// With these, two abandoned calls don't use up the calls that the client's evaluations
/// need. The engine has room for 16 calls, or for 4 for each core if that is more, so
/// with 4 threads it takes at least 3 clients to fill it.
const LONG_CALLS: usize = 2;

/// The long calls of all clients together, across all gates and all versions of the
/// policies.
#[derive(Clone)]
pub(crate) struct AllCalls {
    calls: LongCalls,
    bytes: u64,
}

impl AllCalls {
    /// `bytes` is the maximum memory of all long calls together while abandoned ones are
    /// running.
    pub fn new(bytes: u64) -> Self {
        AllCalls {
            // The number of calls isn't limited here, because the engine and each client
            // have their own limits.
            calls: LongCalls::new(usize::MAX).with_bytes(bytes),
            bytes,
        }
    }

    /// Returns the limits for one client: at most `most` calls, and half of the memory
    /// while one of its abandoned calls is running. So one client can't use up the memory
    /// for abandoned calls.
    fn of_client(&self, most: usize) -> LongCalls {
        LongCalls::new(most)
            .with_bytes(self.bytes / 2)
            .with_total(&self.calls)
    }
}

impl Gate {
    pub fn new(threads: usize, queue: usize, part: usize, calls: &AllCalls) -> Self {
        let places = threads + queue;
        Gate {
            places: Arc::new(Semaphore::new(places)),
            shares: Shares::new(places, part),
            threads: Arc::new(Threads::new(threads, places, calls)),
        }
    }

    /// Waits for a thread if the queue has a place. `in_queue` is called when the request
    /// has a place.
    pub async fn enter<'w>(
        &self,
        who: &'w Who,
        most: Duration,
        in_queue: impl FnOnce(),
    ) -> Result<Turn, Refusal<'w>> {
        let share = match who {
            Who::Address(_) | Who::Socket => None,
            Who::Client(client) => Some(
                self.shares
                    .take(client)
                    .ok_or(Refusal::TooManyOfClient(client))?,
            ),
        };
        let place = Arc::clone(&self.places)
            .try_acquire_owned()
            .map_err(|_| Refusal::QueueIsFull)?;
        in_queue();
        let thread = tokio::time::timeout(most, self.threads.next(who)).await;
        // Only the time limit can end the wait without a thread.
        let Ok(Some(thread)) = thread else {
            return Err(Refusal::WaitedTooLong);
        };
        Ok(Turn {
            _place: place,
            _share: share,
            thread,
        })
    }
}

/// The threads for evaluations. Waiting clients get them in turn, one thread each, and
/// not in the order of their requests. Otherwise, a client with many slow requests would
/// make all others wait.
struct Threads(Mutex<Turns>);

struct Turns {
    threads: usize,
    /// As long as a thread is free, no request waits.
    free: usize,
    /// Counts the requests that arrived and the threads that were given back. The order
    /// of the clients is based on this count.
    count: u64,
    /// At least the number of requests that can wait at the same time.
    places: usize,
    /// The number of long calls that a client may have at the same time.
    most: usize,
    calls: AllCalls,
    /// Clients that have a thread, a waiting request, or an abandoned call that is still
    /// running.
    clients: HashMap<Who, OfClient>,
}

struct OfClient {
    threads: usize,
    /// When the client last got a thread, or when it began to wait if that was later.
    /// This is a value of [`Turns::count`].
    last: u64,
    waiting: VecDeque<oneshot::Sender<Thread>>,
    long_calls: LongCalls,
}

/// A thread that a client has. It is given back when this value is dropped.
struct Thread {
    threads: Arc<Threads>,
    who: Who,
    long_calls: LongCalls,
}

impl Threads {
    fn new(threads: usize, places: usize, calls: &AllCalls) -> Self {
        Threads(Mutex::new(Turns {
            threads,
            free: threads,
            count: 0,
            places,
            most: threads + LONG_CALLS,
            calls: calls.clone(),
            clients: HashMap::new(),
        }))
    }

    fn turns(&self) -> MutexGuard<'_, Turns> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn next(self: &Arc<Self>, who: &Who) -> Option<Thread> {
        let (long_calls, waits) = {
            let mut turns = self.turns();
            let is_free = turns.free > 0;
            turns.free -= usize::from(is_free);
            turns.count += 1;
            let (count, places, most) = (turns.count, turns.places, turns.most);
            let calls = turns.calls.clone();
            let own = turns
                .clients
                .entry(who.clone())
                .or_insert_with(|| OfClient::new(calls.of_client(most)));
            let long_calls = own.long_calls.clone();
            let waits = if is_free {
                own.threads += 1;
                own.last = count;
                None
            } else {
                own.drop_gone();
                // Removes requests that no longer wait but are behind one that does. At
                // most `places` requests wait, so this happens at most once in that many
                // requests.
                if own.waiting.len() >= 2 * places {
                    own.waiting.retain(|waits| !waits.is_closed());
                }
                // A client that returns starts behind all waiting clients, as a new
                // client does. Otherwise, a client could overtake the others again and
                // again by finishing each request before it sends the next.
                if own.waiting.is_empty() {
                    own.last = count;
                }
                let (give, waits) = oneshot::channel();
                own.waiting.push_back(give);
                Some(waits)
            };
            (long_calls, waits)
        };
        match waits {
            None => Some(self.of(who, long_calls)),
            Some(waits) => waits.await.ok(),
        }
    }

    fn of(self: &Arc<Self>, who: &Who, long_calls: LongCalls) -> Thread {
        Thread {
            threads: Arc::clone(self),
            who: who.clone(),
            long_calls,
        }
    }

    /// Takes a thread back, and gives it to the next waiting request.
    fn give_back(self: &Arc<Self>, who: &Who) {
        let next = {
            let mut turns = self.turns();
            if let Some(own) = turns.clients.get_mut(who) {
                own.threads -= 1;
                own.drop_gone();
                if own.is_done() {
                    turns.clients.remove(who);
                }
            }
            let next = turns.take_next();
            if next.is_none() {
                turns.free += 1;
            }
            next
        };
        if let Some((who, long_calls, give)) = next {
            // If that request has just stopped waiting, the thread is dropped, which
            // gives it back again.
            drop(give.send(self.of(&who, long_calls)));
        }
    }
}

impl Turns {
    /// Returns the next request to get a thread. It is the oldest request of the client
    /// that has waited longest since it last got a thread or began to wait. So a client
    /// waits for at most one turn of each other client, even while it has a slow request
    /// on another thread. The thread is already counted for the client when this returns.
    ///
    /// With three or more threads, a client that has all threads but one comes after all
    /// others. Otherwise, a client with slow requests could hold every thread while the
    /// others wait. With two threads, this rule would keep a client with one slow request
    /// from getting its turns.
    fn take_next(&mut self) -> Option<(Who, LongCalls, oneshot::Sender<Thread>)> {
        self.clients.retain(|_, own| {
            own.drop_gone();
            !own.is_done()
        });
        self.count += 1;
        let most = match self.threads {
            0..=2 => usize::MAX,
            threads => threads - 1,
        };
        let clients = self.clients.iter_mut();
        let waiting = clients.filter(|(_, own)| !own.waiting.is_empty());
        let (who, own) = waiting.min_by_key(|(_, own)| (own.threads >= most, own.last))?;
        let give = own.waiting.pop_front()?;
        own.threads += 1;
        own.last = self.count;
        Some((who.clone(), own.long_calls.clone(), give))
    }
}

impl OfClient {
    fn new(long_calls: LongCalls) -> Self {
        OfClient {
            threads: 0,
            last: 0,
            waiting: VecDeque::new(),
            long_calls,
        }
    }

    /// Removes requests from the front of the queue that no longer wait because their
    /// time is over or their client has disconnected.
    fn drop_gone(&mut self) {
        while self.waiting.front().is_some_and(oneshot::Sender::is_closed) {
            self.waiting.pop_front();
        }
    }

    fn is_done(&self) -> bool {
        self.threads == 0 && self.waiting.is_empty() && self.long_calls.running() == 0
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        self.threads.give_back(&self.who);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Client;
    use rego_rust::{Engine, EvalCode, Limits, Options, Value};
    use std::time::Instant;

    fn client(name: &str) -> Who {
        Who::Client(Client::Token(name.into()))
    }

    #[tokio::test]
    async fn the_queue_has_an_end() {
        let gate = Gate::new(1, 1, 2, &AllCalls::new(1));
        let short = Duration::from_millis(20);
        let enter = || gate.enter(&Who::Socket, short, || {});
        let held = enter().await.ok().unwrap();
        assert!(matches!(enter().await, Err(Refusal::WaitedTooLong)));
        let (one, two) = tokio::join!(enter(), enter());
        assert!(
            matches!(one, Err(Refusal::WaitedTooLong)) && matches!(two, Err(Refusal::QueueIsFull))
        );
        drop(held);
        let client = client("a");
        let _held = gate.enter(&client, short, || {}).await.ok().unwrap();
        assert!(matches!(
            gate.enter(&client, short, || {}).await,
            Err(Refusal::TooManyOfClient(_))
        ));
    }

    /// Each client gets a turn, however many requests another client has.
    #[tokio::test]
    async fn a_client_with_many_requests_waits_for_others() {
        let threads = Arc::new(Threads::new(2, 6, &AllCalls::new(1)));
        let (many, few) = (client("many"), client("few"));
        let long = Duration::from_secs(60);
        let first = threads.next(&many).await.unwrap();
        let second = threads.next(&many).await.unwrap();
        // The requests start to wait in this order.
        let mut waits: Vec<_> = [&many, &many, &many, &few]
            .map(|who| Box::pin(tokio::time::timeout(long, threads.next(who))))
            .into();
        for wait in &mut waits {
            assert!(futures_now(wait).is_none());
        }
        drop(first);
        let third = futures_now(&mut waits[0]).unwrap();
        drop(second);
        assert!(futures_now(&mut waits[1]).is_none());
        let few = futures_now(&mut waits[3]).unwrap();
        // The next request has stopped waiting, so the last one gets its turn.
        drop(waits.remove(1));
        drop(few);
        let last = futures_now(&mut waits[1]).unwrap();
        assert_eq!(threads.turns().free, 0);
        drop((third, last));
        assert!(threads.turns().free == 2 && threads.turns().clients.is_empty());
        // A request that stops waiting after it got a thread gives the thread back.
        let held = [
            threads.next(&many).await.unwrap(),
            threads.next(&many).await.unwrap(),
        ];
        let mut wait = Box::pin(tokio::time::timeout(long, threads.next(&many)));
        assert!(futures_now(&mut wait).is_none());
        drop(held);
        drop(wait);
        assert!(threads.turns().free == 2 && threads.turns().clients.is_empty());
    }

    /// The other clients finish each request before they send the next.
    #[tokio::test]
    async fn a_client_waits_for_one_turn_of_each_other() {
        let threads = Arc::new(Threads::new(1, 9, &AllCalls::new(1)));
        let long = Duration::from_secs(60);
        let names: Vec<Who> = (0..8).map(|n| client(&n.to_string())).collect();
        let mut running = threads.next(&client("first")).await;
        let start = |who| Box::pin(tokio::time::timeout(long, threads.next(who)));
        let mut waits: Vec<_> = names.iter().map(&start).collect();
        for wait in &mut waits {
            assert!(futures_now(wait).is_none());
        }
        for turn in 0..32 {
            drop(running.take());
            let next = turn % names.len();
            running = futures_now(&mut waits[next]);
            assert!(running.is_some(), "turn {turn} went to another client");
            // The previous client has sent its next request by now.
            let before = (turn + names.len() - 1) % names.len();
            if turn > 0 {
                waits[before] = start(&names[before]);
                assert!(futures_now(&mut waits[before]).is_none());
            }
        }
    }

    /// A client that always has a slow request on one thread still gets its turns.
    #[tokio::test]
    async fn a_client_with_a_slow_request_has_its_turn() {
        let threads = Arc::new(Threads::new(2, 6, &AllCalls::new(1)));
        let long = Duration::from_secs(60);
        let start = |who| Box::pin(tokio::time::timeout(long, threads.next(who)));
        let (slow, others) = (client("slow"), [client("a"), client("b")]);
        let _slow = threads.next(&slow).await.unwrap();
        let mut running = threads.next(&others[0]).await;
        let mut quick = start(&slow);
        assert!(futures_now(&mut quick).is_none());
        let mut waits = others.each_ref().map(&start);
        for wait in &mut waits {
            assert!(futures_now(wait).is_none());
        }
        for turn in 0..3 {
            drop(running.take());
            if futures_now(&mut quick).is_some() {
                return;
            }
            running = futures_now(&mut waits[turn % 2]);
            waits[turn % 2] = start(&others[turn % 2]);
            assert!(futures_now(&mut waits[turn % 2]).is_none());
        }
        panic!("the others had more than a turn each");
    }

    /// The slow requests of one client hold all threads but one while others wait.
    #[tokio::test]
    async fn a_thread_is_left_for_others() {
        let threads = Arc::new(Threads::new(4, 20, &AllCalls::new(1)));
        let long = Duration::from_secs(60);
        let start = |who| Box::pin(tokio::time::timeout(long, threads.next(who)));
        let (slow, others) = (client("slow"), [client("a"), client("b")]);
        let mut held = Vec::new();
        for _ in 0..3 {
            held.extend(threads.next(&slow).await);
        }
        let mut running = threads.next(&others[1]).await;
        let mut more = [start(&slow), start(&slow)];
        assert!(more.iter_mut().all(|wait| futures_now(wait).is_none()));
        let mut waits = others.each_ref().map(&start);
        assert!(waits.iter_mut().all(|wait| futures_now(wait).is_none()));
        for turn in 0..8 {
            drop(running.take());
            running = futures_now(&mut waits[turn % 2]);
            assert!(running.is_some(), "turn {turn} went to the slow client");
            waits[turn % 2] = start(&others[turn % 2]);
            assert!(futures_now(&mut waits[turn % 2]).is_none());
        }
        // The client may get another thread after one of its own requests has ended.
        held.pop();
        assert!(futures_now(&mut more[0]).is_some());
    }

    #[tokio::test]
    async fn requests_that_have_gone_leave_nothing() {
        let threads = Arc::new(Threads::new(1, 6, &AllCalls::new(1)));
        let long = Duration::from_secs(60);
        let who = client("a");
        let _running = threads.next(&who).await.unwrap();
        let start = || Box::pin(tokio::time::timeout(long, threads.next(&who)));
        let mut first = start();
        assert!(futures_now(&mut first).is_none());
        for _ in 0..40 {
            assert!(futures_now(&mut start()).is_none());
        }
        assert!(threads.turns().clients[&who].waiting.len() <= 12);
    }

    /// While an abandoned call of a client is running, all calls of the client together,
    /// including that one, can use half of the memory. The calls of all clients together
    /// can use all of it.
    #[test]
    fn a_client_has_half_of_the_memory() {
        let policy = r#"package t
search if regex.match("[01]*1[01]{900}(?:2|3|[a-z])", input.bits)
half := count(yaml.unmarshal(input.list))
whole := count(yaml.unmarshal(concat("", [input.list, input.list, input.list])))
"#;
        let engine = Engine::load(&[("t.rego", policy)]).unwrap();
        let mut last = 7_u32;
        let mut bit = || {
            last = last.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if last >> 31 == 0 { '0' } else { '1' }
        };
        let bits: String = (0..1 << 20).map(|_| bit()).collect();
        // The list counts as 124 MB, and the search as slightly more than 5 MB.
        let list = "- 1\n".repeat(255_000);
        let input = Value::object(vec![
            ("bits".into(), bits.into()),
            ("list".into(), list.into()),
        ]);
        let ask = |rule: &str, calls: &LongCalls, time: Duration| {
            let query = engine.query(&format!("data.t.{rule} = x")).unwrap();
            let limits = Limits::default().with_steps(u64::MAX).with_size(u64::MAX);
            let options = Options::default()
                .with_limits(limits)
                .with_deadline(Instant::now() + time)
                .with_long_calls(calls.clone());
            let data = Value::object(vec![]);
            let ended = engine.eval(&query, &data, Some(&input), &options);
            ended.err().map(|error| error.code)
        };
        let all = AllCalls::new(240 << 20);
        let (one, other) = (all.of_client(100), all.of_client(100));
        let long = Duration::from_secs(600);
        assert_eq!(ask("half", &one, long), None);
        // The first call compiles the pattern, which the engine keeps. The second call is
        // the search.
        for _ in 0..100 {
            if one.running() == 0 {
                let ended = ask("search", &one, Duration::from_millis(500));
                assert_eq!(ended, Some(EvalCode::Cancelled));
            }
        }
        assert_eq!(ask("half", &one, long), Some(EvalCode::Busy));
        assert_eq!(ask("half", &other, long), None);
        assert_eq!(ask("whole", &other, long), Some(EvalCode::Busy));
    }

    fn futures_now(
        wait: &mut std::pin::Pin<
            Box<impl Future<Output = Result<Option<Thread>, tokio::time::error::Elapsed>>>,
        >,
    ) -> Option<Thread> {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match wait.as_mut().poll(&mut context) {
            std::task::Poll::Ready(result) => result.unwrap(),
            std::task::Poll::Pending => None,
        }
    }
}
