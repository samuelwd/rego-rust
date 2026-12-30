//! Answers requests of OPA's Data, Query, Policy, and Health APIs, and passes AuthZEN
//! requests on. All of this runs on a thread for evaluations. Each request uses the
//! policies and data as they were at one moment. Only a change asks the policy for access
//! again if they are different by then.

use std::io::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use audit_log::RecordId;
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::Full;
use hyper::body::{Body as _, Bytes};
use hyper::header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderValue};
use hyper::{HeaderMap, Method, Response, StatusCode};
use rego_rust::{Cancel, EvalError, Limits, LongCalls, Options, Value, json};

use crate::answer::{Answer, INTERNAL, Refused, indented, quoted};
use crate::audit::Caller;
use crate::auth::Client;
use crate::authorize::authorize;
use crate::authzen;
use crate::body::{self, Unpacked, Written};
use crate::buffers::body_of;
use crate::decisions::Asked;
use crate::events::{self, Event, Refusal};
use crate::policies;
use crate::query::{self, Prepared};
use crate::server::{Peer, Server, Side};
use crate::target::{Parameters, Route};
use crate::world::{World, below, misreads, without_system};
use crate::writes;

/// A request, with everything that its answer depends on except the policies and data.
pub(crate) struct Ask {
    pub peer: Arc<Peer>,
    /// `None` if the client isn't authenticated.
    pub client: Option<Client>,
    /// The number of the request, counted within this process.
    pub number: u64,
    pub method: Method,
    pub headers: HeaderMap,
    pub names: Vec<String>,
    pub parameters: Parameters,
    pub body: Vec<u8>,
    pub start: Instant,
    /// Cancels the evaluations when the client disconnects.
    pub cancel: Cancel,
    /// Limits the long calls of this client.
    pub long_calls: LongCalls,
}

impl Ask {
    /// Returns who sent the request, for the audit log.
    pub fn caller(&self) -> Caller<'_> {
        Caller {
            peer: &self.peer,
            client: self.client.as_ref(),
            headers: Some(&self.headers),
        }
    }
}

/// The result of handling a request here.
pub(crate) enum Done {
    Answer(Answer),
    /// `system.authz` allows the request, and the answer needs no evaluation.
    Allowed,
}

const OF_BODY: &str = "body contains malformed input document";

/// Metrics of a request, under OPA's names.
#[derive(Default)]
pub(crate) struct Timers(pub Vec<(&'static str, u64)>);

impl Timers {
    pub fn add(&mut self, name: &'static str, since: Instant) {
        self.0.push((
            name,
            u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX),
        ));
    }
}

/// The work for one request.
pub(crate) struct Work {
    pub server: Arc<Server>,
    pub world: Arc<World>,
    pub ask: Ask,
    pub options: Options,
    pub timers: Timers,
    /// The decision's ID. `None` if there is no audit log, or if the answer isn't a
    /// decision.
    pub id: Option<RecordId>,
    /// The number of records of a batch that were left out because others need the room.
    pub omitted: u64,
    /// The bytes of the inputs and results in the request's records.
    pub copied: u64,
    /// When the masking of all its records must be finished. `None` before the first
    /// record.
    pub masks_end: Option<Instant>,
}

/// Answers a request. If `route` is an error, the policy for access still checks the
/// request before that answer is returned, and a refusal comes first.
pub(crate) fn run(server: &Arc<Server>, mut ask: Ask, route: Result<Route, Answer>) -> Done {
    let config = &server.config;
    let limits = Limits::default()
        .with_steps(config.budget)
        .with_size(config.evaluation_bytes);
    let options = Options::default()
        .with_limits(limits)
        .with_deadline(Instant::now() + config.decision_timeout)
        .with_cancel(ask.cancel.clone())
        .with_long_calls(ask.long_calls.clone());
    let world = server.files.current.world();
    let refuse = |refused: Refused| Done::Answer(refused.answer());
    // While policies or data are missing, a rule that would refuse a request can be
    // undefined.
    let is_decision = ask.peer.side == Side::Main || config.is_authorized;
    if is_decision && !world.policies.are_complete {
        return refuse(Refused::incomplete());
    }

    let start = Instant::now();
    // The document is read first because the policy for access sees it too.
    let document = match read(server, &mut ask, route.as_ref().ok()) {
        Ok(document) => document,
        Err(refused) => return refuse(refused),
    };
    let mut timers = Timers::default();
    timers.add("timer_rego_input_parse_ns", start);
    if config.is_authorized {
        let done = authorize(
            &world,
            &ask,
            document.as_ref(),
            config.passes_token,
            &options,
            &server.events,
        );
        if let Err(refused) = done {
            ask.peer.place.forget();
            return refuse(refused);
        }
        // The policy may let anybody ask for the health, so such a request doesn't prove
        // anything about the client.
        if !matches!(route, Ok(Route::Health | Route::HealthRule(_))) {
            ask.peer.place.recognize(ask.client.as_ref());
        }
    }
    let route = match route {
        Ok(route) => route,
        Err(answer) => return Done::Answer(answer),
    };
    if matches!(route, Route::Health | Route::Metrics | Route::Reload) {
        return Done::Allowed;
    }
    let is_change = matches!(ask.method, Method::PUT | Method::PATCH | Method::DELETE);
    let is_audited = server.events.audit.is_some();
    let id = is_audited.then(events::new_id).flatten();
    if is_audited && id.is_none() {
        return refuse(Refused::internal("there are no random numbers"));
    }
    let mut work = Work {
        server: Arc::clone(server),
        world,
        ask,
        options,
        timers,
        id,
        omitted: 0,
        copied: 0,
        masks_end: None,
    };
    if matches!(route, Route::Authzen) {
        return Done::Answer(authzen::answer(work).unwrap_or_else(|refused| refused.answer()));
    }
    let result = match &route {
        Route::Data(path) if is_change => work.write(path),
        Route::Data(path) => work.data(path, document),
        Route::OldData(path) => work.old_data(path, document),
        Route::Default => work.old_data(&config.default_decision, document),
        Route::Query => work.query(document),
        Route::Policies => work.policies(None),
        Route::Policy(id) if is_change => work.write_policy(id),
        Route::Policy(id) => work.policies(Some(id)),
        Route::HealthRule(rule) => work.health(rule),
        Route::Health | Route::Metrics | Route::Reload | Route::Authzen | Route::LeftOut(..) => {
            return Done::Allowed;
        }
    };
    let answer = result.unwrap_or_else(|refused| refused.answer());
    let is_packed = matches!(route, Route::Data(_) | Route::OldData(_)) && !is_change;
    Done::Answer(if is_packed {
        packed(server, answer, &work.ask)
    } else {
        answer
    })
}

/// Reads the document of a `POST`. The bodies of other methods are read later or not at
/// all.
fn read(server: &Server, ask: &mut Ask, route: Option<&Route>) -> Result<Option<Value>, Refused> {
    let is_query = match route {
        Some(Route::Query) => true,
        Some(Route::Authzen) => return authzen::document(&server.config, ask),
        Some(Route::Data(_) | Route::OldData(_) | Route::Default) => false,
        _ => return Ok(None),
    };
    if ask.method != Method::POST {
        return Ok(None);
    }
    let config = &server.config;
    let Written { gzip, yaml } = Written::of(&ask.headers);
    let mut bytes = std::mem::take(&mut ask.body);
    // The memory for the decompressed body. It is released at the end of this function,
    // long before the response is sent.
    let mut _held = None;
    if gzip && !bytes.is_empty() {
        let payer = server.payer(&ask.peer, ask.client.as_ref());
        let mut held = server.buffers.open(&payer);
        bytes = match body::unpacked(&bytes, config.gzip_request_bytes, &mut held) {
            Unpacked::Whole(bytes) => bytes,
            Unpacked::Invalid(error) => return Err(Refused::invalid(error)),
            Unpacked::NoMemory => {
                server.events.report(&Event::Refused(Refusal::NoMemory));
                return Err(Refused::busy("The memory for requests is in use"));
            }
        };
        _held = Some(held);
    }
    let most = usize::try_from(config.evaluation_bytes).unwrap_or(usize::MAX);
    let read = if yaml && !is_query {
        body::yaml_of(bytes, most)
    } else {
        body::json_of(bytes, most)
    };
    let what = if is_query {
        "error(s) occurred while decoding request"
    } else {
        OF_BODY
    };
    let value = read.map_err(|error| Refused::invalid(format!("{what}: {error}")))?;
    if is_query && value.is_none() {
        return Err(Refused::invalid(format!("{what}: EOF")));
    }
    Ok(value)
}

/// Compresses the body of an answer if it is long enough and the client accepts gzip.
fn packed(server: &Server, answer: Answer, ask: &Ask) -> Answer {
    if !accepts_gzip(&ask.headers) {
        return answer;
    }
    let (mut parts, body) = answer.into_parts();
    let bytes = whole(&body);
    if bytes.len() < server.config.gzip_response_bytes || bytes.is_empty() {
        return Response::from_parts(parts, body);
    }
    let mut to = GzEncoder::new(Vec::with_capacity(bytes.len() / 4), Compression::fast());
    let done = to.write_all(&bytes).and_then(|()| to.finish());
    let payer = server.payer(&ask.peer, ask.client.as_ref());
    let held = done
        .ok()
        .and_then(|bytes| Some((server.buffers.take(&payer, bytes.len())?, bytes)));
    let Some((held, packed)) = held else {
        return Response::from_parts(parts, body);
    };
    parts
        .headers
        .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    Response::from_parts(parts, Full::new(body_of(packed, held)))
}

/// Returns the bytes of a body that is completely in memory.
pub(crate) fn whole(body: &Full<Bytes>) -> Bytes {
    let mut copy = body.clone();
    match Pin::new(&mut copy).poll_frame(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap_or_default(),
        _ => Bytes::new(),
    }
}

/// Returns whether the client accepts gzip by name (RFC 9110, section 12.5.3).
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let values = headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok());
    values.flat_map(|value| value.split(',')).any(|coding| {
        let mut parts = coding.split(';').map(str::trim);
        let is_gzip = parts
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("gzip"));
        let quality =
            parts.find_map(|part| part.strip_prefix("q=").or_else(|| part.strip_prefix("Q=")));
        is_gzip
            && quality.is_none_or(|quality| {
                quality
                    .trim()
                    .parse::<f32>()
                    .is_ok_and(|quality| quality > 0.0)
            })
    })
}

/// The response header with the decision's ID in the log.
pub(crate) const DECISION_ID: &str = "decision-id";

impl Work {
    /// Prepares for another decision of the same request.
    pub fn next_decision(&mut self) {
        // Only the time for reading the request is kept.
        self.timers.0.truncate(1);
    }

    /// Returns an error if the request's time is up or its client has disconnected.
    pub fn ended(&self) -> Option<Refused> {
        let options = &self.options;
        let is_late = options.deadline.is_some_and(|end| Instant::now() >= end);
        let is_gone = options.cancel.as_ref().is_some_and(Cancel::is_cancelled);
        (is_late || is_gone).then(Refused::cancelled)
    }

    /// Returns the value at a path, or `None` if it's undefined.
    pub fn value(
        &mut self,
        path: &[String],
        input: Option<&Value>,
    ) -> Result<Option<Value>, Refused> {
        let start = Instant::now();
        // The type checker refuses some paths below rules. As in OPA, this is an internal
        // error and not the client's fault.
        let (query, was_there) = self.world.policies.query(path).map_err(|error| {
            Refused::internal(format!(
                "1 error occurred: {}: {}",
                error.code.as_str(),
                error.message
            ))
        })?;
        self.timers
            .0
            .push(("counter_server_query_cache_hit", was_there.into()));
        if !was_there {
            self.timers.add("timer_rego_query_compile_ns", start);
        }
        let start = Instant::now();
        let result = self.world.value(&query, input, &self.options);
        self.timers.add("timer_rego_query_eval_ns", start);
        let value = result
            .map_err(|error| Refused::of_evaluation(&error, &self.world.policies.texts, ""))?;
        Ok(value
            .filter(|_| !misreads(&self.world.data, path.iter()))
            .and_then(|value| below(value, path))
            // As in OPA, a request for all of `data` doesn't return `data.system`, which
            // decides about access.
            .map(|value| {
                if path.is_empty() {
                    without_system(&value)
                } else {
                    value
                }
            }))
    }

    /// Returns the JSON text of a value, or an error if it's over the limit for
    /// responses.
    fn text(&self, value: &Value) -> Result<String, Refused> {
        let most = self.server.config.response_bytes as u64;
        json::to_json_within(value, most).map_err(|_| too_large(most))
    }

    /// Returns the JSON text of a response as the client asks for it, or an error if
    /// the indented text is over the limit for responses.
    fn laid_out(&self, mut text: String) -> Result<String, Refused> {
        let most = self.server.config.response_bytes;
        if self.ask.parameters.is_on("pretty") {
            return indented(&text, most).ok_or_else(|| too_large(most as u64));
        }
        text.push('\n');
        Ok(text)
    }

    /// Returns an answer with a text from `laid_out`.
    fn answer(&self, status: StatusCode, text: String) -> Result<Answer, Refused> {
        let payer = self.server.payer(&self.ask.peer, self.ask.client.as_ref());
        let held = self
            .server
            .buffers
            .take(&payer, text.len())
            .ok_or_else(|| {
                self.server
                    .events
                    .report(&Event::Refused(Refusal::NoMemory));
                Refused::busy("The memory for responses is in use")
            })?;
        let mut answer = crate::answer::json_answer(status, body_of(text.into_bytes(), held));
        if let Some(id) = self
            .id
            .as_ref()
            .and_then(|id| HeaderValue::from_str(&id.to_string()).ok())
        {
            answer.headers_mut().insert(DECISION_ID, id);
        }
        Ok(answer)
    }

    /// Returns `metrics` as JSON.
    fn metrics(&self) -> String {
        let mut timers = Timers(self.timers.0.clone());
        timers.add("timer_server_handler_ns", self.ask.start);
        let mut metrics = timers.0;
        metrics.sort_unstable();
        // If a metric was added twice, only the larger value is kept, which was measured
        // later.
        metrics.reverse();
        metrics.dedup_by_key(|(name, _)| *name);
        metrics.reverse();
        let members: Vec<String> = metrics
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", members.join(","))
    }

    /// Returns `provenance` as JSON: the version of this server, and the revisions of the
    /// bundles.
    fn provenance(&self) -> String {
        let bundles = self.world.policies.bundles.iter().map(|bundle| {
            let revision = quoted(bundle.revision.as_deref().unwrap_or_default());
            format!("{}:{{\"revision\":{revision}}}", quoted(&bundle.name))
        });
        let bundles: Vec<String> = bundles.collect();
        let version = quoted(env!("CARGO_PKG_VERSION"));
        match bundles.is_empty() {
            true => format!("{{\"version\":{version}}}"),
            false => format!(
                "{{\"version\":{version},\"bundles\":{{{}}}}}",
                bundles.join(",")
            ),
        }
    }

    /// `GET` and `POST` of `/v1/data`. If the decision is undefined, the answer has no
    /// `result`, so clients can distinguish it from `false`.
    fn data(&mut self, path: &[String], document: Option<Value>) -> Result<Answer, Refused> {
        let most = self.options.limits.size;
        let mut warning = "";
        let input = if self.ask.method == Method::GET {
            let read = |text| {
                body::whole_json(text, usize::try_from(most).unwrap_or(usize::MAX)).map_err(
                    |error| {
                        Refused::invalid(format!(
                            "parameter contains malformed input document: {error}"
                        ))
                    },
                )
            };
            self.ask.parameters.one("input")?.map(read).transpose()?
        } else {
            let input = match &document {
                Some(document) if !document.is_null() && document.entries().is_none() => {
                    return Err(Refused::invalid(format!("{OF_BODY}: it must be an object")));
                }
                Some(document) => document
                    .get_str("input")
                    .filter(|input| !input.is_null())
                    .cloned(),
                None => None,
            };
            if input.is_none() {
                warning = ",\"warning\":{\"code\":\"api_usage_warning\",\"message\":\"'input' key missing from the request\"}";
            }
            input
        };
        self.options.strict = self.ask.parameters.is_on("strict-builtin-errors");
        let result = self.value(path, input.as_ref());
        // The text is made before the decision is recorded, because a response over the
        // size limit must be recorded as an error.
        let result = result.and_then(|value| Ok((self.result(value.as_ref(), warning)?, value)));
        let (text, value) = match result {
            Ok(result) => result,
            Err(refused) => {
                self.record(Asked::Path(path), input, Err(refused.cause()), None)?;
                return Err(refused);
            }
        };
        self.record(Asked::Path(path), input, Ok(value.as_ref()), None)?;
        self.answer(StatusCode::OK, text)
    }

    /// Returns the text of a response of `/v1/data`. `warning` is its last member.
    fn result(&self, value: Option<&Value>, warning: &str) -> Result<String, Refused> {
        let text = value.map(|value| self.text(value)).transpose()?;
        let mut all = String::with_capacity(text.as_ref().map_or(0, String::len) + 256);
        all.push('{');
        let mut add = |name: &str, value: &str| {
            let comma = if all.len() > 1 { "," } else { "" };
            all.push_str(&format!("{comma}\"{name}\":"));
            all.push_str(value);
        };
        if let Some(id) = &self.id {
            add("decision_id", &quoted(&id.to_string()));
        }
        if self.ask.parameters.is_on("provenance") {
            add("provenance", &self.provenance());
        }
        if self.ask.parameters.is_on("metrics") {
            add("metrics", &self.metrics());
        }
        if let Some(text) = &text {
            add("result", text);
        }
        all.push_str(if all.len() > 1 {
            warning
        } else {
            warning.trim_start_matches(',')
        });
        all.push('}');
        self.laid_out(all)
    }

    /// `POST` of `/v0/data` and `/`. The body is the input, and the answer is only the
    /// value.
    fn old_data(&mut self, path: &[String], document: Option<Value>) -> Result<Answer, Refused> {
        let input = document.unwrap_or_else(Value::null);
        let found = self
            .value(path, Some(&input))
            .and_then(|value| match value {
                Some(value) => Ok((self.laid_out(self.text(&value)?)?, value)),
                None => {
                    let what = if self.world.policies.has_rule(path) {
                        "undefined"
                    } else {
                        "missing"
                    };
                    let names: String = path.iter().map(|name| format!(".{name}")).collect();
                    Err(Refused::undefined(format!("document {what}: data{names}")))
                }
            });
        let (text, value) = match found {
            Ok(found) => found,
            Err(refused) => {
                let is_undefined = refused.status == StatusCode::NOT_FOUND;
                let result = if is_undefined {
                    Ok(None)
                } else {
                    Err(refused.cause())
                };
                self.record(Asked::Path(path), Some(input), result, None)?;
                return Err(refused);
            }
        };
        self.record(Asked::Path(path), Some(input), Ok(Some(&value)), None)?;
        self.answer(StatusCode::OK, text)
    }

    /// `/v1/query`. A client can evaluate any query here, within the limits.
    fn query(&mut self, document: Option<Value>) -> Result<Answer, Refused> {
        let (text, input) = match &document {
            None => {
                let text = self
                    .ask
                    .parameters
                    .one("q")?
                    .ok_or_else(|| Refused::invalid("missing parameter 'q'"))?;
                (text.to_owned(), None)
            }
            Some(document) => {
                let of_type =
                    || Refused::invalid("the request must be an object, with a string as query");
                if !document.is_null() && document.entries().is_none() {
                    return Err(of_type());
                }
                let text = match document.get_str("query").filter(|query| !query.is_null()) {
                    Some(query) => query.as_str().ok_or_else(of_type)?,
                    None => "",
                };
                (
                    text.to_owned(),
                    document
                        .get_str("input")
                        .filter(|input| !input.is_null())
                        .cloned(),
                )
            }
        };
        if text.len() > query::LONGEST {
            let message = format!("the query is longer than {} bytes", query::LONGEST);
            return Err(Refused::invalid(message));
        }
        if query::is_empty(&text) {
            return Err(Refused::internal("cannot evaluate empty query"));
        }
        let start = Instant::now();
        let world = Arc::clone(&self.world);
        let query = Prepared::new(&world.policies.engine, &text, &self.options)
            .map_err(|error| Refused::of_query(&error, &text))?;
        self.timers.add("timer_rego_query_compile_ns", start);
        let start = Instant::now();
        let solutions = query.solutions(&world, input.as_ref(), &self.options);
        self.timers.add("timer_rego_query_eval_ns", start);
        let found = solutions
            .map_err(|error: EvalError| {
                Refused::of_evaluation(&error, &world.policies.texts, &text)
            })
            .and_then(|solutions| {
                let value = (!solutions.is_empty()).then(|| Value::array(solutions));
                let result = value.as_ref().map(|value| self.text(value)).transpose()?;
                let mut members = Vec::new();
                if self.ask.parameters.is_on("metrics") {
                    members.push(format!("\"metrics\":{}", self.metrics()));
                }
                members.extend(result.map(|text| format!("\"result\":{text}")));
                let all = self.laid_out(format!("{{{}}}", members.join(",")))?;
                Ok((all, value))
            });
        let (all, value) = match found {
            Ok(found) => found,
            Err(refused) => {
                self.record(Asked::Query(&text), input, Err(refused.cause()), None)?;
                return Err(refused);
            }
        };
        self.record(Asked::Query(&text), input, Ok(value.as_ref()), None)?;
        self.answer(StatusCode::OK, all)
    }

    /// Asks the policy for access again if the policies or data have changed since the
    /// first time. Changes run one after another, and an earlier one can remove the
    /// permission for a later one.
    fn is_still_allowed(&self, now: &World) -> Result<(), Refused> {
        if !self.server.config.is_authorized || std::ptr::eq(now, &*self.world) {
            return Ok(());
        }
        authorize(
            now,
            &self.ask,
            None,
            self.server.config.passes_token,
            &self.options,
            &self.server.events,
        )
    }

    fn write(&mut self, path: &[String]) -> Result<Answer, Refused> {
        let document = writes::document(&mut self.ask, self.options.limits.size as usize)?;
        let is_allowed = |now: &World| self.is_still_allowed(now);
        let answer = writes::write(&self.server, &self.ask, path, document.as_ref(), is_allowed)?;
        if !self.ask.parameters.is_on("metrics") || answer.status() != StatusCode::NO_CONTENT {
            return Ok(answer);
        }
        // This answer isn't about a decision, so it has no decision ID.
        self.id = None;
        let metrics = self.metrics();
        let text = self.laid_out(format!("{{\"metrics\":{metrics}}}"))?;
        self.answer(StatusCode::OK, text)
    }

    /// `GET` on `/v1/policies`.
    fn policies(&mut self, id: Option<&str>) -> Result<Answer, Refused> {
        // This answer isn't about a decision, so it has no decision ID.
        self.id = None;
        let value = policies::read(&self.world.policies, id)?;
        let text = self.text(&value)?;
        let text = self.laid_out(format!("{{\"result\":{text}}}"))?;
        self.answer(StatusCode::OK, text)
    }

    fn write_policy(&mut self, id: &str) -> Result<Answer, Refused> {
        self.id = None;
        let start = Instant::now();
        policies::write(&self.server, &self.ask, id, |now| {
            self.is_still_allowed(now)
        })?;
        self.timers.add("timer_rego_module_compile_ns", start);
        let text = match self.ask.parameters.is_on("metrics") {
            true => format!("{{\"metrics\":{}}}", self.metrics()),
            false => "{}".into(),
        };
        self.answer(StatusCode::OK, self.laid_out(text)?)
    }

    /// `/health/<rule>`, which asks `data.system.health.<rule>`.
    fn health(&mut self, rule: &str) -> Result<Answer, Refused> {
        // Health checks aren't recorded, so the answer has no decision ID.
        self.id = None;
        let path = ["system", "health", rule].map(str::to_owned);
        let state = json::parse(r#"{"plugins_ready":true,"plugin_state":{}}"#).ok();
        let what = match self.value(&path, state.as_ref()) {
            Ok(Some(value)) if value.as_bool() == Some(true) => {
                return Ok(crate::answer::json_answer(StatusCode::OK, "{}\n"));
            }
            Ok(Some(_)) => "returned unexpected value".to_owned(),
            Ok(None) => "was undefined".to_owned(),
            Err(refused) => refused.message,
        };
        let text = quoted(&format!("health check (data.system.health.{rule}) {what}"));
        let text = indented(&format!("{{\"error\":{text}}}"), usize::MAX).unwrap_or_default();
        Ok(crate::answer::json_answer(
            StatusCode::INTERNAL_SERVER_ERROR,
            text,
        ))
    }
}

pub(crate) fn too_large(most: u64) -> Refused {
    Refused::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        INTERNAL,
        format!("the response is over the limit of {most} bytes"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_must_be_named() {
        let accepts = |text: &'static str| {
            accepts_gzip(&HeaderMap::from_iter([(
                ACCEPT_ENCODING,
                HeaderValue::from_static(text),
            )]))
        };
        for good in [
            "gzip",
            "GZIP",
            "br, gzip;q=0.5",
            "gzip; q=1",
            "identity;q=0,gzip",
        ] {
            assert!(accepts(good), "{good}");
        }
        for bad in [
            "",
            "*",
            "x-gzip",
            "gzip;q=0",
            "gzip;q=0.0",
            "gzip;q=x",
            "br",
        ] {
            assert!(!accepts(bad), "{bad}");
        }
    }
}
