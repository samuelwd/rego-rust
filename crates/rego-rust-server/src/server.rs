//! The state that the listeners share: the policies and data in use, and the threads for
//! evaluations. Also handles each HTTP request, from its checks to the response.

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

/// The listener that accepted a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Main,
    Admin,
    /// For monitoring only: none of its paths read a policy or data, or start an evaluation.
    Metrics,
}

/// The client side of a connection.
pub(crate) struct Peer {
    pub side: Side,
    /// The address and port, or `unix`.
    pub address: String,
    pub ip: Option<IpAddr>,
    /// The identity from the client certificate, if the client presented one.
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
    /// Held by a reload that a client requested, so that only one of these runs at a time.
    reloading: Arc<tokio::sync::Mutex<()>>,
    /// The first is for decisions. The other is for the admin listener, which has its own
    /// thread so that clients that ask for decisions can't block it.
    gates: [Gate; 2],
    requests: AtomicU64,
}

/// The result of a reload.
pub(crate) struct Reloaded {
    pub is_complete: bool,
    /// One line for each part.
    pub text: String,
}

/// If a request's body isn't needed to its end, the server reads and discards the rest before
/// it responds, so that the connection can be used again. It does so only if the rest has at
/// most this many bytes and arrives within this time. Otherwise the server closes the
/// connection.
const SHORT_REST: usize = 256 << 10;
const REST_TIME: Duration = Duration::from_secs(1);

/// How many requests of the admin listener can wait for its thread.
const ADMIN_QUEUE: usize = 16;

/// Checks that the listener offers the route with this method. The error is the response.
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
            // As in OPA, the root document can't be deleted.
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
        // The metrics listener checks its paths before a path is matched to a route.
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
        // The crate `authzen-rust` checks the method.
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

/// Cancels an evaluation when dropped, so that it stops if the client disconnects.
struct Gone(Cancel);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Reads and discards the rest of an unneeded body. Returns `false` if the body is too long,
/// too slow, or broken.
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

    /// Reports if there's no rule to authorize requests, so that all of them are refused, or
    /// no rule for AuthZEN requests, so that none is permitted.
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

    /// Loads all parts again, concurrently. If a part fails, what was in use stays in use. A
    /// load that exceeds the time limit counts as failed, but can still succeed later and
    /// replace the part.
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

    /// Returns whose share of the memory a request uses.
    pub fn payer(&self, peer: &Peer, client: Option<&Client>) -> Payer {
        if peer.side != Side::Main {
            return Payer::Admin;
        }
        // If a policy authorizes requests, it may still refuse a client that has no
        // authenticated identity, so such a client counts as a stranger until its connection
        // is recognized.
        let is_known = client.is_some() || !self.config.is_authorized || peer.place.is_known();
        let who = Who::of(client, peer.ip);
        if is_known {
            Payer::Client(who)
        } else {
            Payer::Stranger(who)
        }
    }

    /// Returns the parts whose last load failed, so that what is in use may be older than the
    /// files.
    pub fn failed_loads(&self) -> Vec<Part> {
        let failed = self.loads.histories();
        let failed = failed.filter(|(_, history)| history.failed_at.is_some());
        failed.map(|(part, _)| part).collect()
    }

    /// Answers a request of any listener.
    pub async fn answer(self: Arc<Self>, peer: Arc<Peer>, request: Request<Incoming>) -> Answer {
        let is_authzen = peer.side == Side::Main && self.config.authzen.is_some();
        let ids = is_authzen.then(|| authzen::ids(request.uri().path(), request.headers()));
        let (head, body) = request.into_parts();
        // A client that waits for `100 Continue` doesn't send its body if the response doesn't
        // need it.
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
        // The other listeners have few connections, so each response there closes its
        // connection. During a shutdown, closing gives a client time to connect to another
        // server. If the body wasn't read to its end, the start of the next request is
        // unknown, so the connection can't be reused.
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

    /// Performs the checks that apply to every path. Returns the client if it is
    /// authenticated. The error is the response.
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
        // Hyper looks only at the last transfer coding. If there were others, it would pass
        // the encoded bytes on as the body (RFC 9112, section 6.1).
        let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
        if let Some(coding) = codings.next()
            && (!coding.as_bytes().eq_ignore_ascii_case(b"chunked") || codings.next().is_some())
        {
            let message = "The only Transfer-Encoding is chunked";
            return Err(refused(StatusCode::NOT_IMPLEMENTED, message));
        }
        // Browsers add these headers to the requests of web pages, and pages can't remove
        // them: `Origin` to every `POST` and to cross-origin requests of scripts, and
        // `Sec-Fetch-Site` to every request. Without the check of `Sec-Fetch-Site`, a page
        // could measure how long a response takes that it isn't allowed to read. No web page
        // is a legitimate client of this server, but a user may type its address into a
        // browser.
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
        // The handshake may have been long ago, so the certificate may have expired or its CA
        // may have been replaced.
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
        // As in OPA, the health check needs no token.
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

    /// Refuses a body that is too large. If the rest is short, it's read and discarded so that
    /// the client can keep using the connection.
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

    /// Returns the client of a request. `Some(None)` means that no authentication is required,
    /// and `None` means that it's required but missing or invalid. Only the listener for
    /// decisions authenticates clients.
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
        // If a policy authorizes requests, it's evaluated before this error or route is used.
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
        // A policy ID is the same whether its slashes are encoded as `%2F` or not. The policy
        // that authorizes requests must see the same path in both cases.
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
        // As in OPA, set on every response that could be compressed for another client.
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

    /// Reads the body of a request, waits for a thread, and answers the request on that
    /// thread.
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
        // The place is taken after the body has arrived, so that a slow client doesn't hold
        // one.
        let gate = &self.gates[usize::from(peer.side != Side::Main)];
        let who = Who::of(client.as_ref(), peer.ip);
        // If a policy authorizes requests, that policy decides whether the client is
        // recognized. Otherwise the client is recognized here, after its body has arrived,
        // because a client that sends its body slowly shouldn't keep its connection. A client
        // with a certificate was already recognized after the TLS handshake. On the admin
        // listener, the queue limits how many connections are recognized, so some are left for
        // health checks.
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
        // This future is dropped if the client disconnects, which cancels the evaluation.
        let _gone = Gone(ask.cancel.clone());
        let server = Arc::clone(self);
        let work = tokio::task::spawn_blocking(move || {
            // The work can continue for a moment after the client disconnects, so it owns its
            // place and its memory.
            let _held = (turn, held);
            api::run(&server, ask, route)
        });
        // An error means that the work panicked or was canceled.
        work.await
            .unwrap_or_else(|_| refuse(Refused::internal("An internal error occurred")))
    }

    /// Answers a request of the metrics listener. The policy that authorizes requests isn't
    /// used here, because this listener never evaluates anything.
    fn monitored(&self, method: &Method, path: &str) -> Answer {
        match path {
            "/health" | "/metrics" if method != Method::GET => wrong_method("GET"),
            "/health" => self.health(Side::Metrics),
            "/metrics" => self.metrics(),
            _ => target::not_found(),
        }
    }

    fn metrics(&self) -> Answer {
        let mut text = self.events.metrics.text(&self.failed_loads());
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

    /// Answers a request that needs no evaluation.
    async fn simple(self: &Arc<Self>, peer: &Peer, route: &Route) -> Answer {
        match route {
            Route::Metrics => self.metrics(),
            Route::Reload => self.reload_for(peer).await,
            _ => self.health(peer.side),
        }
    }

    /// Returns the health of the server. The listener for decisions doesn't show the state of
    /// each part, because a failed load reveals that a new policy may not be in effect yet.
    fn health(&self, side: Side) -> Answer {
        if self.is_stopping.load(Relaxed) {
            return json_answer(
                StatusCode::SERVICE_UNAVAILABLE,
                "{\n  \"error\": \"the server is stopping\"\n}\n",
            );
        }
        let is_complete = self.files.current.world().policies.are_complete;
        // If the audit log isn't ready, no decisions are returned.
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
        let fips = crate::fips::ON.then(|| "\"fips\":true".to_owned());
        let members: Vec<String> = members.chain(bundles).chain(log).chain(fips).collect();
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
        // Only one reload runs at a time, so this recognizes at most one connection.
        peer.place.recognize(None);
        // The reload continues if the client disconnects, so the task owns the lock.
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

    /// Reads a body into one buffer. Each of hyper's chunks would keep the 8 KB or more that
    /// it was read into, even for a single byte.
    async fn read_body(&self, mut body: Incoming, payer: Payer) -> Result<(Vec<u8>, Held), Answer> {
        let most = self.config.request_bytes;
        let refused = |refused: Refused| closing(refused.answer());
        let full = || {
            self.events.report(&Event::Refused(Refusal::NoMemory));
            refused(Refused::busy("The memory for requests is in use"))
        };
        // The expected length is `Content-Length`, or `most` without that header. Memory is
        // reserved only as bytes arrive. Otherwise a client could occupy memory just by
        // announcing a length.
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
