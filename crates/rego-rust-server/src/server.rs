//! What the listeners share: the policies and data in use, the threads for
//! evaluations, and the way of each HTTP request to its answer.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use http_body_util::BodyExt as _;
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{
    CONNECTION, EXPECT, HeaderValue, ORIGIN, TRANSFER_ENCODING, VARY, WWW_AUTHENTICATE,
};
use hyper::{HeaderMap, Method, Request, StatusCode};
use rego_rust::Cancel;
use tokio::time::timeout;

use crate::answer::{
    Answer, INVALID, Refused, UNAUTHORIZED, UNSUPPORTED, answer, closing, json_answer, wrong_method,
};
use crate::api::{self, Ask, Done};
use crate::audit::{Audit, Caller};
use crate::auth::{Certified, Client};
use crate::authzen;
use crate::body::has_known_charset;
use crate::buffers::{Buffers, Held, Payer};
use crate::config::Config;
use crate::connections::Place;
use crate::download::Downloads;
use crate::events::{Event, Events, Refusal, one_line};
use crate::gate::{AllCalls, Gate};
use crate::hosts::Hosts;
use crate::load::{Failure, Files, Loaded, Part};
use crate::loads::{LONGEST_LOAD, Loads};
use crate::shares::Who;
use crate::target::{self, Parameters, Route};

/// Which listener a connection is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Main,
    Admin,
    /// For monitoring alone: nothing there reads a policy or data, or evaluates.
    Metrics,
}

/// The other end of a connection.
pub(crate) struct Peer {
    pub side: Side,
    /// The address and port, or `unix`.
    pub address: String,
    pub ip: Option<IpAddr>,
    /// What its certificate says, if it has shown one.
    pub certificate: Option<Certified>,
    pub place: Place,
}

pub(crate) struct Server {
    pub config: Config,
    pub events: Events,
    pub is_stopping: AtomicBool,
    pub files: Files,
    pub buffers: Arc<Buffers>,
    pub downloads: Downloads,
    loads: Loads,
    hosts: [Hosts; 3],
    /// Held by a reload that a client has asked for, so there's one of these at a time.
    reloading: Arc<tokio::sync::Mutex<()>>,
    /// The admin listener has a thread of its own, so clients can't keep it busy.
    gates: [Gate; 2],
    requests: AtomicU64,
}

/// What came of a reload.
pub(crate) struct Reloaded {
    pub is_complete: bool,
    /// A line for each part.
    pub text: String,
}

/// What is left of a body that is too large is read up to this size, and for this
/// long. After a longer rest the connection ends.
const SHORT_REST: usize = 256 << 10;
const REST_TIME: Duration = Duration::from_secs(1);

/// How many requests of the admin listener wait for its thread.
const ADMIN_QUEUE: usize = 16;

/// Whether a method is one that a route has on a side. The error is the answer.
fn check_method(config: &Config, side: Side, route: &Route, method: &Method) -> Result<(), Answer> {
    let is_get = method == Method::GET;
    let is_change = matches!(*method, Method::PUT | Method::PATCH | Method::DELETE);
    let forbidden =
        |text: &str| Err(Refused::new(StatusCode::FORBIDDEN, UNAUTHORIZED, text).answer());
    match (side, route) {
        (_, Route::LeftOut(path, allowed)) => {
            if !allowed.split(", ").any(|one| one == method.as_str()) {
                return Err(wrong_method(allowed));
            }
            let message = format!("{path} isn't supported by this server");
            Err(Refused::new(StatusCode::NOT_IMPLEMENTED, UNSUPPORTED, message).answer())
        }
        (_, Route::Health | Route::HealthRule(_)) => {
            if is_get {
                Ok(())
            } else {
                Err(wrong_method("GET"))
            }
        }
        (_, Route::Data(path)) if is_change => match side {
            // As in OPA, which has no such route.
            _ if path.is_empty() && method == Method::DELETE => {
                Err(wrong_method("GET, POST, PUT, PATCH"))
            }
            Side::Main if !config.data_writes => {
                forbidden("Data can't be changed here. It can on admin-listen, or with data-writes")
            }
            _ => Ok(()),
        },
        (_, Route::Policies | Route::Policy(_)) => {
            let (allowed, is_allowed) = match route {
                Route::Policies => ("GET", is_get),
                _ => {
                    let is_change = is_change && method != Method::PATCH;
                    ("GET, PUT, DELETE", is_get || is_change)
                }
            };
            match side {
                Side::Main if !config.policy_writes => forbidden(
                    "The Policy API is off here. It's on admin-listen, or here with policy-writes",
                ),
                _ if is_allowed => Ok(()),
                _ => Err(wrong_method(allowed)),
            }
        }
        // It has its own check, before a path is taken for a route.
        (Side::Metrics, _) => Err(target::not_found()),
        (Side::Admin, Route::Metrics) => {
            if is_get {
                Ok(())
            } else {
                Err(wrong_method("GET"))
            }
        }
        (Side::Admin, Route::Reload) => {
            if method == Method::POST {
                Ok(())
            } else {
                Err(wrong_method("POST"))
            }
        }
        (Side::Admin, Route::Data(_)) => Err(wrong_method("PUT, PATCH, DELETE")),
        // The crate checks the method.
        (Side::Main, Route::Authzen) => match config.authzen {
            Some(_) => Ok(()),
            None => {
                let message = "AuthZEN requests aren't answered here. With authzen-rule they are";
                Err(Refused::new(StatusCode::NOT_FOUND, INVALID, message).answer())
            }
        },
        (Side::Admin, _) | (Side::Main, Route::Metrics | Route::Reload) => Err(target::not_found()),
        (Side::Main, Route::Query) if !config.query_api => {
            forbidden("Queries aren't answered here. With query-api = on they are")
        }
        (Side::Main, Route::Data(_) | Route::Query) => {
            if is_get || method == Method::POST {
                Ok(())
            } else {
                Err(wrong_method("GET, POST"))
            }
        }
        (Side::Main, Route::OldData(_) | Route::Default) => {
            if method == Method::POST {
                Ok(())
            } else {
                Err(wrong_method("POST"))
            }
        }
    }
}

/// Ends evaluations that nobody waits for any more.
struct Gone(Cancel);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Reads the rest of a body that nobody needs, if it's short, and says whether that worked.
async fn dropped(mut body: Incoming) -> bool {
    if body.size_hint().lower() > SHORT_REST as u64 {
        return false;
    }
    let read = async {
        let mut left = SHORT_REST;
        while let Some(frame) = body.frame().await {
            let length = frame.ok()?.data_ref().map_or(0, Bytes::len);
            left = left.checked_sub(length)?;
        }
        Some(())
    };
    timeout(REST_TIME, read).await == Ok(Some(()))
}

impl Server {
    pub fn new(config: Config, events: Events, files: Files) -> Self {
        let buffers = Buffers::new(config.buffer_bytes, config.part());
        let calls = AllCalls::new(config.long_call_bytes);
        let server = Server {
            events,
            is_stopping: AtomicBool::new(false),
            files,
            buffers,
            downloads: Downloads::new(config.service.as_ref()),
            loads: Loads::new(Part::of(&config), LONGEST_LOAD),
            hosts: [Side::Main, Side::Admin, Side::Metrics].map(|side| Hosts::of(&config, side)),
            reloading: Arc::default(),
            gates: [
                Gate::new(config.threads, config.queue, config.part(), &calls),
                Gate::new(1, ADMIN_QUEUE, config.part(), &calls),
            ],
            requests: AtomicU64::new(0),
            config,
        };
        server.look_for_rules();
        server
    }

    /// Says if no request can be let in, or no AuthZEN request permitted.
    pub fn look_for_rules(&self) {
        let path = ["system", "authz", "allow"].map(str::to_owned);
        let world = self.files.current.world();
        let is_refused = world.policies.are_complete && !world.policies.has_rule(&path);
        if self.config.is_authorized && is_refused {
            self.events.report(&Event::NoAuthorization);
        }
        if let Some(authzen) = &self.config.authzen
            && world.policies.are_complete
            && !world.policies.has_rule(&authzen.rule)
        {
            self.events.report(&Event::NoAuthzenRule(&authzen.rule));
        }
    }

    /// Loads all parts again, side by side. What fails stays as it was.
    pub async fn reload(self: Arc<Self>) -> Reloaded {
        let parts: Vec<Part> = Part::of(&self.config).collect();
        let loads: Vec<_> = parts
            .iter()
            .map(|part| tokio::spawn(Arc::clone(&self).reload_part(*part)))
            .collect();
        let mut reloaded = Reloaded {
            is_complete: true,
            text: String::new(),
        };
        for (part, load) in parts.into_iter().zip(loads) {
            let result = load.await.unwrap_or_else(|_| Err(Failure::internal()));
            reloaded.is_complete &= result.is_ok();
            reloaded.text += &match &result {
                Ok(loaded) => format!("{}: {loaded}\n", part.name()),
                Err(failure) => format!(
                    "{}: reload failed, and what was in use stays: {}\n",
                    part.name(),
                    one_line(&failure.0)
                ),
            };
        }
        self.downloads.wake.notify_one();
        reloaded
    }

    async fn reload_part(self: Arc<Self>, part: Part) -> Result<Loaded, Failure> {
        let (own, reporter) = (Arc::clone(&self), Arc::clone(&self));
        let load = move || {
            let loaded = own.files.reload(part, &own.config);
            if part == Part::Policies && loaded.is_ok() {
                own.look_for_rules();
            }
            loaded
        };
        let report = move |result: &Result<Loaded, Failure>| {
            reporter.events.report(&match result {
                Ok(loaded) => Event::Loaded(loaded),
                Err(failure) => Event::LoadFailed(part, failure),
            });
        };
        self.loads.load(part, load, report).await
    }

    /// Whose memory a request takes.
    pub fn payer(&self, peer: &Peer, client: Option<&Client>) -> Payer {
        if peer.side != Side::Main {
            return Payer::Admin;
        }
        // With a policy for access, a client may be one that it refuses.
        let is_known = client.is_some() || !self.config.is_authorized || peer.place.is_known();
        let who = Who::of(client, peer.ip);
        if is_known {
            Payer::Client(who)
        } else {
            Payer::Stranger(who)
        }
    }

    /// Whether something in use is older than its files.
    pub fn has_failed_load(&self) -> bool {
        self.loads
            .histories()
            .any(|(_, history)| history.failed_at.is_some())
    }

    /// Answers a request of either listener.
    pub async fn answer(self: Arc<Self>, peer: Arc<Peer>, request: Request<Incoming>) -> Answer {
        let is_authzen = peer.side == Side::Main && self.config.authzen.is_some();
        let ids = is_authzen.then(|| authzen::ids(request.uri().path(), request.headers()));
        let (head, body) = request.into_parts();
        // One that waits for `100 Continue` sends no body to an answer that doesn't need it.
        let is_waiting = head.headers.contains_key(EXPECT);
        let (head, mut body) = (Request::from_parts(head, ()), Some(body));
        let length = body.as_ref().map_or(0, |body| body.size_hint().lower());
        let answer = match self.check(&peer, &head) {
            Ok(_) if length > self.config.request_bytes as u64 => match body.take() {
                Some(body) => self.too_large(body).await,
                None => Refused::internal("An internal error occurred").answer(),
            },
            Ok(client) => {
                Arc::clone(&self)
                    .route(Arc::clone(&peer), client, head, &mut body)
                    .await
            }
            Err(answer) => answer,
        };
        let answer = match ids.flatten() {
            Some(ids) => authzen::finished(answer, ids),
            None => answer,
        };
        // Nobody holds the few connections of the other listeners. And once the server stops,
        // a client that would go on here has time to connect to another one. After a body that
        // wasn't read to its end, it isn't sure where the next request begins.
        let ends = peer.side != Side::Main || self.is_stopping.load(Relaxed);
        let ends = ends || answer.headers().contains_key(CONNECTION);
        let is_read = match body {
            Some(body) if !body.is_end_stream() => !ends && !is_waiting && dropped(body).await,
            _ => true,
        };
        let answer = if ends || !is_read {
            closing(answer)
        } else {
            answer
        };
        self.events.metrics.count_status(answer.status());
        answer
    }

    /// What holds for every path. Gives the client, if there's a way to know it.
    /// The error is the answer.
    fn check(&self, peer: &Peer, request: &Request<()>) -> Result<Option<Client>, Answer> {
        let headers = request.headers();
        let refused =
            |status, message: &str| closing(Refused::new(status, INVALID, message).answer());
        let hosts = &self.hosts[peer.side as usize];
        hosts
            .check(request.version(), headers, request.uri())
            .map_err(|status| match status {
                StatusCode::MISDIRECTED_REQUEST => {
                    refused(status, "This server doesn't have the name in Host")
                }
                _ => refused(status, "The request must have one Host header"),
            })?;
        // Hyper takes the last coding alone, and would pass on what another one has made of
        // the body as the body (RFC 9112, section 6.1).
        let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
        if let Some(coding) = codings.next()
            && (!coding.as_bytes().eq_ignore_ascii_case(b"chunked") || codings.next().is_some())
        {
            let message = "The only Transfer-Encoding is chunked";
            return Err(refused(StatusCode::NOT_IMPLEMENTED, message));
        }
        // A browser sends these for a page: `Origin` with a `POST` or a script's request,
        // `Sec-Fetch-Site` with any, and no page can leave it out. Without the second, a
        // page could measure how long an answer takes that it can't read. No page is a client
        // of this server, but somebody can type an address.
        let sites = headers.get_all("sec-fetch-site");
        let is_own = |site: &HeaderValue| matches!(site.as_bytes(), b"none" | b"same-origin");
        if headers.contains_key(ORIGIN) || !sites.iter().all(is_own) {
            return Err(refused(
                StatusCode::FORBIDDEN,
                "A web page can't use this server",
            ));
        }
        let caller = Caller {
            peer,
            client: None,
            headers: Some(headers),
        };
        // The handshake may have been long ago.
        if let Some(certificate) = &peer.certificate
            && !certificate.holds(self.files.access().authority)
        {
            self.events
                .report(&Event::Refused(Refusal::CertificateEnded(
                    caller,
                    &certificate.client,
                )));
            let message = "The client certificate is no longer valid. Connect again with a new one";
            return Err(closing(Refused::unauthorized(message).answer()));
        }
        // Whoever asks for the health needs no token, as in OPA.
        let is_health = request.uri().path() == "/health";
        let client = self.authenticate(headers, peer);
        if client.is_none() && !is_health {
            self.events
                .report(&Event::Refused(Refusal::Unauthenticated(caller)));
            let mut answer = closing(Refused::unauthorized("A valid token is required").answer());
            answer
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return Err(answer);
        }
        if peer.side == Side::Main && is_health {
            peer.place.forget();
        }
        let client = client.flatten();
        Ok(client)
    }

    /// Refuses a body, or the rest of it. If that is short it's read and dropped, so
    /// that the client can go on.
    async fn too_large(&self, body: Incoming) -> Answer {
        let limit = self.config.request_bytes;
        let message = format!("request body too large: the limit is {limit} bytes");
        let mut answer = Refused::invalid(message).answer();
        answer.extensions_mut().insert(authzen::TooLarge);
        if dropped(body).await {
            answer
        } else {
            closing(answer)
        }
    }

    /// The client of a request, `Some(None)` if nobody asks who it is, or `None` if
    /// it must say so and doesn't. Only the listener for decisions asks.
    fn authenticate(&self, headers: &HeaderMap, peer: &Peer) -> Option<Option<Client>> {
        let certificate = peer
            .certificate
            .as_ref()
            .map(|certificate| &certificate.client);
        if peer.side != Side::Main {
            return Some(None);
        }
        let client = match self.files.access().tokens {
            None => certificate.cloned(),
            Some(tokens) => Some(tokens.authenticate(headers, certificate)?),
        };
        Some(client)
    }

    async fn route(
        self: Arc<Self>,
        peer: Arc<Peer>,
        client: Option<Client>,
        request: Request<()>,
        body: &mut Option<Incoming>,
    ) -> Answer {
        if peer.side == Side::Metrics {
            return self.monitored(request.method(), request.uri().path());
        }
        let names = match target::names(request.uri().path()) {
            Ok(names) => names,
            Err(answer) => return answer,
        };
        let method = request.method().clone();
        let (side, is_authorized) = (peer.side, self.config.is_authorized);
        let route = Route::of(&names);
        // A policy that lets a request in comes before what it's for.
        let route = match route {
            Ok(route) => match check_method(&self.config, side, &route, &method) {
                Ok(()) => Ok(route),
                Err(answer) => Err(answer),
            },
            Err(answer) => Err(answer),
        };
        let has_answer = match &route {
            Err(_) | Ok(Route::Health | Route::Metrics | Route::Reload) => true,
            Ok(_) => false,
        };
        let known = route.as_ref().ok().cloned();
        // An ID is the same with `%2F` in it, and so is what a policy for access sees.
        let names = match &route {
            Ok(Route::Policy(_)) => target::split(&names),
            _ => names,
        };
        if has_answer && !is_authorized {
            if side == Side::Main && !matches!(route, Ok(Route::Health)) {
                peer.place.recognize(client.as_ref());
            }
            return match route {
                Ok(route) => self.simple(&peer, &route).await,
                Err(answer) => answer,
            };
        }
        // As in OPA, on every answer that can be compressed for another client.
        let varies = matches!(known, Some(Route::Data(_) | Route::OldData(_)))
            && matches!(method, Method::GET | Method::POST);
        let mut answer = match self
            .evaluate(&peer, client, request, names, route, body)
            .await
        {
            Done::Answer(answer) => answer,
            Done::Allowed => match &known {
                Some(route) => self.simple(&peer, route).await,
                None => target::not_found(),
            },
        };
        if varies {
            answer
                .headers_mut()
                .insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        answer
    }

    /// Reads a request, waits for a thread, and answers there.
    async fn evaluate(
        self: &Arc<Self>,
        peer: &Arc<Peer>,
        client: Option<Client>,
        request: Request<()>,
        names: Vec<String>,
        route: Result<Route, Answer>,
        body: &mut Option<Incoming>,
    ) -> Done {
        let start = Instant::now();
        let (parts, ()) = request.into_parts();
        let refuse = |refused: Refused| Done::Answer(refused.answer());
        let is_checked = matches!(route, Ok(Route::Authzen) | Err(_));
        if !is_checked && !has_known_charset(&parts.headers) {
            return refuse(Refused::invalid("The charset of the body must be utf-8"));
        }
        let has_body = matches!(parts.method, Method::POST | Method::PUT | Method::PATCH)
            && !matches!(route, Err(_) | Ok(Route::Reload));
        let body = if has_body { body.take() } else { None };
        let (body, held) = match body {
            None => (Vec::new(), None),
            Some(body) => match self
                .read_body(body, self.payer(peer, client.as_ref()))
                .await
            {
                Ok((body, held)) => (body, Some(held)),
                Err(answer) => return Done::Answer(answer),
            },
        };
        let busy = |refusal: Refusal<'_>| {
            self.events.report(&Event::Refused(refusal));
            refuse(Refused::busy("Too many requests are waiting"))
        };
        // Taken after the body has come, so a slow client holds no place.
        let gate = &self.gates[usize::from(peer.side != Side::Main)];
        let who = Who::of(client.as_ref(), peer.ip);
        // With a policy for access, it's the one to say whether the client is known. Until
        // here it isn't, as it could send its body for as long as it likes. Only so many
        // wait for the thread of the admin listener, so health checks have connections left.
        let is_health = matches!(route, Ok(Route::Health | Route::HealthRule(_)));
        let recognize = || {
            if !self.config.is_authorized && !is_health {
                peer.place.recognize(client.as_ref());
            }
        };
        let turn = match gate
            .enter(&who, self.config.decision_timeout, recognize)
            .await
        {
            Ok(turn) => turn,
            Err(refusal) => return busy(refusal),
        };
        let ask = Ask {
            peer: Arc::clone(peer),
            client,
            number: self.requests.fetch_add(1, Relaxed) + 1,
            method: parts.method,
            headers: parts.headers,
            names,
            parameters: Parameters::read(parts.uri.query()),
            body,
            start,
            cancel: Cancel::new(),
            long_calls: turn.long_calls(),
        };
        // This future is dropped once the client has gone.
        let _gone = Gone(ask.cancel.clone());
        let server = Arc::clone(self);
        let work = tokio::task::spawn_blocking(move || {
            // They go with the work, which goes on for a moment if the client hangs up.
            let _held = (turn, held);
            api::run(&server, ask, route)
        });
        // An error is a panic.
        work.await
            .unwrap_or_else(|_| refuse(Refused::internal("An internal error occurred")))
    }

    /// Answers a request of the listener for monitoring. No policy for access is asked, as
    /// that would be an evaluation.
    fn monitored(&self, method: &Method, path: &str) -> Answer {
        match path {
            "/health" | "/metrics" if method != Method::GET => wrong_method("GET"),
            "/health" => self.health(Side::Metrics),
            "/metrics" => self.metrics(),
            _ => target::not_found(),
        }
    }

    fn metrics(&self) -> Answer {
        let mut text = self.events.metrics.text();
        self.downloads.metrics(&mut text);
        if let Some(audit) = &self.events.audit {
            audit.metrics(&mut text);
        }
        answer(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            text,
        )
    }

    /// Answers what needs no evaluation.
    async fn simple(self: &Arc<Self>, peer: &Peer, route: &Route) -> Answer {
        match route {
            Route::Metrics => self.metrics(),
            Route::Reload => self.reload_for(peer).await,
            _ => self.health(peer.side),
        }
    }

    /// The state of each part isn't for the listener for decisions: that a load failed
    /// says that a new policy may not hold yet.
    fn health(&self, side: Side) -> Answer {
        if self.is_stopping.load(Relaxed) {
            return json_answer(
                StatusCode::SERVICE_UNAVAILABLE,
                "{\n  \"error\": \"the server is stopping\"\n}\n",
            );
        }
        let is_complete = self.files.current.world().policies.are_complete;
        // Without it no decision is made.
        let audit = self.events.audit.as_ref();
        let is_logged = audit.is_none_or(Audit::is_ready);
        if side == Side::Main {
            return match (is_complete, is_logged) {
                (true, true) => json_answer(StatusCode::OK, "{}\n"),
                (false, _) => Refused::incomplete().answer(),
                (true, false) => Refused::busy("Decisions can't be logged").answer(),
            };
        }
        let members = self.loads.histories().map(|(part, history)| {
            let last = match history.failed_at {
                Some(at) => format!("\"last_reload\":\"failed\",\"last_reload_failed_at\":{at}"),
                None => "\"last_reload\":\"ok\"".into(),
            };
            format!(
                "\"{}\":{{\"loaded_at\":{},{last}}}",
                part.name(),
                history.loaded_at
            )
        });
        let bundles = self.downloads.json();
        let bundles = bundles.map(|states| format!("\"bundles\":{states}"));
        let log = audit.map(Audit::health);
        let members: Vec<String> = members.chain(bundles).chain(log).collect();
        let status = match is_complete && is_logged {
            true => StatusCode::OK,
            false => StatusCode::SERVICE_UNAVAILABLE,
        };
        json_answer(status, format!("{{{}}}\n", members.join(",")))
    }

    async fn reload_for(self: &Arc<Self>, peer: &Peer) -> Answer {
        let Ok(turn) = Arc::clone(&self.reloading).try_lock_owned() else {
            return Refused::new(
                StatusCode::CONFLICT,
                INVALID,
                "A reload is running. Try again when it's done",
            )
            .answer();
        };
        // Only one runs, so this takes one place at most.
        peer.place.recognize(None);
        // The turn goes with the work, which goes on if the client hangs up.
        let own = Arc::clone(self);
        let work = tokio::spawn(async move {
            let _turn = turn;
            own.reload().await
        });
        let Ok(reloaded) = work.await else {
            return Refused::internal("An internal error occurred").answer();
        };
        let status = if reloaded.is_complete {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        answer(status, "text/plain; charset=utf-8", reloaded.text)
    }

    /// Reads a body into one piece of memory. Hyper's pieces would each keep the
    /// 8 KB or more that they were read into, for one byte too.
    async fn read_body(&self, mut body: Incoming, payer: Payer) -> Result<(Vec<u8>, Held), Answer> {
        let most = self.config.request_bytes;
        let refused = |refused: Refused| closing(refused.answer());
        let full = || {
            self.events.report(&Event::Refused(Refusal::NoMemory));
            refused(Refused::busy("The memory for requests is in use"))
        };
        // `Content-Length`, or `most` without one. Memory is taken as the bytes come, or a
        // client could hold it by the length alone.
        let length = body.size_hint().exact().map(usize::try_from);
        let length = length.and_then(Result::ok).unwrap_or(most).min(most);
        let mut held = self.buffers.open(&payer);
        let mut whole = Vec::new();
        let read = async {
            while let Some(frame) = body.frame().await {
                let frame =
                    frame.map_err(|_| Some(refused(Refused::invalid("The body can't be read"))))?;
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                if data.len() > most - whole.len() {
                    return Err(None);
                }
                held.make_room(&mut whole, data.len(), length)
                    .map_err(|()| Some(full()))?;
                whole.extend_from_slice(&data);
            }
            Ok((whole, held))
        };
        match timeout(self.config.body_timeout, read).await {
            Ok(Ok(read)) => Ok(read),
            Ok(Err(Some(answer))) => Err(answer),
            Ok(Err(None)) => Err(self.too_large(body).await),
            Err(_) => Err(refused(Refused::new(
                StatusCode::REQUEST_TIMEOUT,
                INVALID,
                "The body took too long",
            ))),
        }
    }
}
