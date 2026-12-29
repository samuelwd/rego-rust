//! `http.send` and `net.lookup_ip_addr`, for the hosts that the program which
//! runs the engine allows.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/http>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/net>
//!
//! A request goes through these steps, and through all of them again for each
//! redirect: `address.rs` finds the host in the allow-list, looks its
//! addresses up and drops those that may not be reached; `send.rs` connects to
//! what is left and to nothing else. The host is not looked up a second time,
//! so what was checked is what is connected to.

mod address;
mod cache;
mod request;
mod response;
mod send;

use super::{Builtin, Context, Failure, Out, failed, object, text};
use crate::error::{EvalCode, Fault};
use crate::host::Network;
use crate::stop::{Places, Stop};
use crate::value::{Repr, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use cache::Kept;
use request::Request;

pub static TABLE: &[Builtin] = table! {
    "http.send" 1 http_send;
    "net.lookup_ip_addr" 1 lookup_ip_addr;
};

/// Steps for each request and look-up.
const COST: u64 = 100_000;

/// Which kind of error OPA has for a request with no response.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// The object given has fields it must not have, or lacks some.
    Operand,
    Request,
    Network,
    /// A limit of the host's, or what this engine cannot do. It ends the
    /// evaluation: without a value, `not` would make it true.
    Limit(EvalCode),
}

/// Why a request has no response.
#[derive(Clone, Debug)]
pub struct Unsent {
    kind: Kind,
    message: String,
    /// Whether to try again would end the same.
    is_final: bool,
}

type Made<T> = Result<T, Unsent>;

impl Unsent {
    /// What is wrong with the request itself, or not allowed.
    fn refused(message: impl Into<String>) -> Unsent {
        Unsent {
            kind: Kind::Request,
            message: message.into(),
            is_final: true,
        }
    }

    fn limit(code: EvalCode, message: impl Into<String>) -> Unsent {
        Unsent {
            kind: Kind::Limit(code),
            ..Unsent::refused(message)
        }
    }

    fn late() -> Unsent {
        Unsent::limit(EvalCode::Budget, "the evaluation's requests took too long")
    }

    fn stopped() -> Unsent {
        let why = Stop::error();
        Unsent::limit(why.code, why.message)
    }

    /// The end of the evaluation, for a limit.
    fn end(self) -> Result<Unsent, Failure> {
        match self.kind {
            Kind::Limit(code) => Err(Fault::new(code, self.message).into()),
            _ => Ok(self),
        }
    }
}

/// What one evaluation has used of the network, and the answers it got: the
/// same request is sent once.
pub struct Used {
    look_ups: Arc<Places>,
    /// Those on a thread of their own.
    running: Arc<Places>,
    requests: u32,
    time: Duration,
    stop: Stop,
    answers: HashMap<Value, Made<Value>>,
    /// The addresses of the names looked up, as `net.lookup_ip_addr` gives them.
    names: HashMap<String, Value>,
}

impl Used {
    /// With the engine's places for look-ups and for requests.
    pub fn new((look_ups, running): (Arc<Places>, Arc<Places>), stop: Stop) -> Used {
        Used {
            look_ups,
            running,
            requests: 0,
            time: Duration::ZERO,
            stop,
            answers: HashMap::new(),
            names: HashMap::new(),
        }
    }

    /// How long one more request or look-up may take, if there may be one.
    fn left(&self, network: &Network) -> Made<Duration> {
        if self.requests >= network.max_requests {
            let why = "the evaluation made too many requests";
            return Err(Unsent::limit(EvalCode::Budget, why));
        }
        match network.time.checked_sub(self.time) {
            // What the deadline ends is no fault of the network's.
            Some(left) if !left.is_zero() => match self.stop.within(left) {
                left if left.is_zero() => Err(Unsent::stopped()),
                left => Ok(left),
            },
            _ => Err(Unsent::late()),
        }
    }

    /// Counts it too.
    fn next(&mut self, network: &Network) -> Made<Duration> {
        let left = self.left(network)?;
        self.requests += 1;
        Ok(left)
    }
}

fn network(context: &Context) -> Result<Network, Failure> {
    // A policy that calls these is refused at load without one.
    let network = context.cache.host.network.clone();
    network.ok_or_else(|| Failure::Failed("the network is off".into()))
}

fn lookup_ip_addr(context: &mut Context, args: &[Value]) -> Out {
    let name = text(args, 0)?;
    context.tick(COST)?;
    let network = network(context)?;
    // As in OPA, a name has the same addresses until the evaluation ends.
    if let Some(known) = context.used().names.get(name) {
        return Ok(known.clone());
    }
    match address::look_up(context.used(), &network, name) {
        Ok(found) => {
            let found = found.iter().map(|ip| ip.to_string().into());
            let found = Value::set(found.collect());
            context.grow(super::KEPT + name.len() as u64)?;
            context.used().names.insert(name.into(), found.clone());
            Ok(found)
        }
        Err(why) => failed(why.end()?.message),
    }
}

fn http_send(context: &mut Context, args: &[Value]) -> Out {
    object(args, 0)?;
    let raises = match args[0].get_str("raise_error") {
        None => true,
        Some(Value(Repr::Bool(raises))) => *raises,
        Some(_) => return failed("invalid value for raise_error field"),
    };
    context.tick(COST)?;
    let network = network(context)?;
    let why = match answer(context, &network, &args[0])? {
        Ok(value) => return Ok(value),
        Err(why) => why.end()?,
    };
    match why.kind {
        _ if !raises => Ok(refusal(&why)),
        Kind::Operand => Err(Failure::Type(why.message)),
        _ => failed(why.message),
    }
}

/// What a request that failed gives, when the policy asks for it.
fn refusal(why: &Unsent) -> Value {
    let code = match why.kind {
        Kind::Network => "eval_http_send_network_error",
        _ => "eval_http_send_internal_error",
    };
    let error = Value::object(vec![
        ("code".into(), code.into()),
        ("message".into(), (&*why.message).into()),
    ]);
    Value::object(vec![
        ("error".into(), error),
        ("status_code".into(), Value::int(0)),
    ])
}

/// The answer to a request: one this evaluation has, one the engine kept, or
/// a new one. The outer error ends the evaluation.
fn answer(context: &mut Context, network: &Network, given: &Value) -> Result<Made<Value>, Failure> {
    let request = match request::key(given) {
        Ok(key) => Request::read(context, given, network).map(|request| (key, request)),
        Err(why) => Err(why),
    };
    let (key, request) = match request {
        Ok(found) => found,
        Err(why) => return Ok(Err(why)),
    };
    if let Some(known) = context.used().answers.get(&key) {
        return Ok(known.clone());
    }
    let now = now(context);
    if request.keep.is_some()
        && let Some(value) = context.cache.responses.find(&key, now)
    {
        context.used().answers.insert(key, Ok(value.clone()));
        return Ok(Ok(value));
    }
    let response = match send::send(context.used(), network, &request) {
        Ok(response) => response,
        Err(why) => {
            context.used().answers.insert(key, Err(why.clone()));
            return Ok(Err(why));
        }
    };
    let size = response.body.len() as u64;
    context.tick(size / 16)?;
    context.grow(size)?;
    // To read the body takes of the network's time too.
    let started = Instant::now();
    let value = response.value(context, &request)?;
    context.used().time += started.elapsed();
    let value = match value {
        Ok(_) if context.used().time > network.time => Err(Unsent::late()),
        value => value,
    };
    let value = match value {
        Ok(value) => value,
        Err(why) => return Ok(Err(why)),
    };
    if response.may_be_kept() {
        let until = request.keep.and_then(|keep| response.expiry(keep, now));
        if let Some(until) = until {
            let kept = (key.clone(), value.clone());
            context.cache.responses.keep(kept, until, size);
        }
        context.used().answers.insert(key, Ok(value.clone()));
    }
    Ok(Ok(value))
}

fn now(context: &Context) -> i64 {
    let machine = || {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        now.map_or(0, |now| i64::try_from(now.as_nanos()).unwrap_or(i64::MAX))
    };
    context.now_ns.unwrap_or_else(machine)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request that ends just in time leaves none for the next one.
    #[test]
    fn no_request_begins_when_the_time_is_used_up() {
        let network = Network::to(["a.example"]).with_time(Duration::from_secs(5));
        let mut used = Used::new(Default::default(), Stop::default());
        used.time = Duration::from_millis(4_999);
        assert_eq!(used.next(&network).ok(), Some(Duration::from_millis(1)));
        for time in [5_000, 6_000] {
            used.time = Duration::from_millis(time);
            let refused = used.next(&network).expect_err("no time is left");
            assert!(matches!(refused.kind, Kind::Limit(EvalCode::Budget)));
        }
        assert_eq!(used.requests, 1);
    }
}
