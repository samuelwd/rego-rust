//! The routes of the OpenID AuthZEN Authorization API 1.0. The crate `authzen-rust` reads
//! the requests and writes the responses. This asks a rule, in the turn of the request.

use std::fmt::Display;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use authzen_rust::EvaluationRequest;
use authzen_rust::server::{Call, Error, ErrorCode, Limits, Pdp, PdpService};
use authzen_rust::{Decision, PdpIdentifier, Scheme, http::request::Parts};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_ENCODING, HeaderName, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use rego_rust::{Value, json};
use tower_service::Service as _;

use crate::answer::{Answer, Refused, quoted};
use crate::api::{Ask, DECISION_ID, Work, too_large, whole};
use crate::authzen_mapping::{self as mapping, Unfit};
use crate::body::json_of;
use crate::buffers::body_of;
use crate::config::Config;
use crate::decisions::{Asked, Told};
use crate::events::{Event, Refusal};
use crate::target;

/// The most bytes of a request. Each of its evaluations is recorded with an input of its
/// own, so a longer one would make the audit log a hundred times as long.
const MOST_BYTES: usize = 256 << 10;

static REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The rule that answers, and the routes.
#[derive(Debug)]
pub(crate) struct Authzen {
    pub rule: Vec<String>,
    service: PdpService<Rule>,
    paths: Vec<Known>,
}

/// A path that the crate answers. Its names are what the policy for access sees, so a request
/// is for it if it has the same names, and the crate gets this text and never the client's.
#[derive(Debug)]
struct Known {
    names: Vec<String>,
    uri: Uri,
    is_batch: bool,
}

impl Known {
    fn new(path: &str, is_batch: bool) -> Result<Self, String> {
        let names = target::names(path)
            .map_err(|_| "the path can't end with a slash or have an empty name")?;
        let uri = path.parse().map_err(|_| "the path isn't valid")?;
        Ok(Known {
            names,
            uri,
            is_batch,
        })
    }
}

impl Authzen {
    /// `identifier` is the URL that clients know the server by, for the metadata.
    pub fn new(rule: Vec<String>, identifier: Option<&str>) -> Result<Self, String> {
        let mut limits = Limits::default();
        limits.max_body_bytes = MOST_BYTES;
        // More than there are threads, which are what limits the requests.
        limits.max_concurrent_requests = 1 << 16;
        // The evaluations have a deadline of their own, which comes first.
        let longest = std::time::Duration::from_secs(1 << 20);
        (limits.evaluation_timeout, limits.evaluations_timeout) = (longest, longest);
        // The path of the identifier is for a proxy, which takes it off.
        let mut builder = PdpService::builder(Rule).limits(limits).base_path("");
        let mut paths = vec![
            Known::new("/access/v1/evaluation", false)?,
            Known::new("/access/v1/evaluations", true)?,
        ];
        if let Some(identifier) = identifier {
            builder = builder.identifier(identifier).allow_http_on_loopback();
            let wrong = |error: &dyn Display| format!("authzen-identifier: {error}");
            let own = PdpIdentifier::new(identifier, Scheme::HttpOnLoopback);
            let own = own.map_err(|error| wrong(&error))?;
            let known = Known::new(&own.metadata_path(), false);
            paths.push(known.map_err(|error| wrong(&error))?);
        }
        let service = builder
            .build()
            .map_err(|error| format!("authzen-identifier: {error}"))?;
        Ok(Authzen {
            rule,
            service,
            paths,
        })
    }
}

/// A request on its way through the crate.
struct State {
    work: Work,
    rule: Vec<String>,
    /// How many bytes the contexts of its decisions can still have.
    left: usize,
    decisions: usize,
    is_batch: bool,
    /// Why a decision isn't recorded. Nothing of the request is answered then.
    unrecorded: Option<Refused>,
}

impl State {
    fn evaluate(&mut self, request: &EvaluationRequest) -> Result<Decision, Refused> {
        if self.unrecorded.is_some() {
            return Err(Refused::busy("The decision can't be logged"));
        }
        self.work.next_decision();
        let index = self.is_batch.then_some(self.decisions);
        self.decisions += 1;
        // An input takes time too, and a request can have a hundred with all its values.
        if let Some(refused) = self.work.ended() {
            let cause = refused.cause();
            let told = Told {
                answer: self.is_batch.then_some(false),
                index,
            };
            let asked = Asked::Path(&self.rule);
            let recorded = self.work.record(asked, None, Err(cause), Some(told));
            self.unrecorded = recorded.err();
            return Err(refused);
        }
        let input = mapping::input(request)
            .ok_or_else(|| Refused::internal("The request can't be evaluated"))?;
        let most = self.work.server.config.response_bytes;
        let found = self.work.value(&self.rule, Some(&input)).and_then(|value| {
            // One that can't be sent is an error in the log too.
            let made = mapping::decision(value.as_ref(), self.left).map_err(|unfit| match unfit {
                Unfit::Context => Refused::internal("The context of the decision isn't an object"),
                Unfit::TooLarge => too_large(most as u64),
            });
            Ok((made?, value))
        });
        let (told, result) = match &found {
            Ok(((decision, _), value)) => (Some(decision.decision), Ok(value.as_ref())),
            // In a batch, the crate says `false` beside the error.
            Err(refused) => (self.is_batch.then_some(false), Err(refused.cause())),
        };
        let told = Told {
            answer: told,
            index,
        };
        let asked = Asked::Path(&self.rule);
        let recorded = self.work.record(asked, Some(input), result, Some(told));
        if let Err(refused) = recorded {
            self.unrecorded = Some(refused);
            return Err(Refused::busy("The decision can't be logged"));
        }
        let ((decision, length), _) = found?;
        self.left -= length;
        Ok(decision)
    }
}

/// What the crate knows of a client: the request that it's for.
#[derive(Clone)]
struct Asking(Arc<Mutex<State>>);

impl Asking {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The crate binds the pages of a search to it, and there's no search.
impl Hash for Asking {
    fn hash<H: Hasher>(&self, to: &mut H) {
        let state = self.state();
        state
            .work
            .ask
            .client
            .as_ref()
            .map(|one| one.name())
            .hash(to);
    }
}

/// Answers from the rule. Which one and with which policies is in the request.
#[derive(Debug)]
struct Rule;

impl Pdp for Rule {
    type Caller = Asking;

    /// The server has done that before.
    async fn authenticate(&self, parts: &Parts) -> Result<Asking, Error> {
        let asking = parts.extensions.get::<Asking>().cloned();
        asking.ok_or_else(Error::unauthorized)
    }

    /// Runs to its end at once: nothing else is on this thread.
    async fn evaluate(
        &self,
        call: &Call<Asking>,
        request: &EvaluationRequest,
    ) -> Result<Decision, Error> {
        let result = call.caller().state().evaluate(request);
        result.map_err(|refused| {
            let code = match refused.status {
                StatusCode::SERVICE_UNAVAILABLE => ErrorCode::Unavailable,
                _ => ErrorCode::Internal,
            };
            Error::new(code, refused.message)
        })
    }
}

/// The body for the policy for access, read as for other routes. What the crate reads
/// later is the same or an error.
pub(crate) fn document(config: &Config, ask: &Ask) -> Result<Option<Value>, Refused> {
    if ask.method != Method::POST {
        return Ok(None);
    }
    if ask.body.len() > MOST_BYTES {
        let message = format!("request body too large: the limit is {MOST_BYTES} bytes");
        return Err(Refused::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            crate::answer::INVALID,
            message,
        ));
    }
    if !config.is_authorized {
        return Ok(None);
    }
    let mut codings = ask.headers.get_all(CONTENT_ENCODING).iter();
    if !codings.all(|coding| coding.as_bytes().eq_ignore_ascii_case(b"identity")) {
        return Err(Refused::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            crate::answer::INVALID,
            "the body must not be compressed",
        ));
    }
    let most = usize::try_from(config.evaluation_bytes).unwrap_or(usize::MAX);
    json_of(ask.body.clone(), most).map_err(Refused::invalid)
}

/// Marks what the crate has answered.
#[derive(Clone)]
struct Made;

/// Answers a request that may be answered, on the thread that it has.
pub(crate) fn answer(mut work: Work) -> Result<Answer, Refused> {
    let server = Arc::clone(&work.server);
    let not_there = || {
        Refused::new(
            StatusCode::NOT_FOUND,
            crate::answer::INVALID,
            "There's nothing at this path",
        )
    };
    let authzen = server.config.authzen.as_ref().ok_or_else(not_there)?;
    let mut paths = authzen.paths.iter();
    let path = paths.find(|path| path.names == work.ask.names);
    let path = path.ok_or_else(not_there)?;
    let mut request = Request::new(Full::<Bytes>::new(
        std::mem::take(&mut work.ask.body).into(),
    ));
    *request.uri_mut() = path.uri.clone();
    *request.method_mut() = work.ask.method.clone();
    *request.headers_mut() = work.ask.headers.clone();
    let payer = server.payer(&work.ask.peer, work.ask.client.as_ref());
    let asking = Asking(Arc::new(Mutex::new(State {
        work,
        rule: authzen.rule.clone(),
        left: server.config.response_bytes,
        decisions: 0,
        is_batch: path.is_batch,
        unrecorded: None,
    })));
    request.extensions_mut().insert(asking.clone());

    // The crate starts tasks, which are to run in this turn. Those of the server's own
    // runtime would keep its other connections waiting.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|_| Refused::internal("An internal error occurred"))?;
    let Ok(response) = runtime.block_on(authzen.service.clone().call(request));
    let (mut parts, body) = response.into_parts();
    let bytes = body.to_bytes();
    drop(body);
    drop(runtime);

    let mut state = asking.state();
    state.work.tell_omitted();
    if let Some(refused) = state.unrecorded.take() {
        return Err(refused);
    }
    let held = server.buffers.take(&payer, bytes.len()).ok_or_else(|| {
        server.events.report(&Event::Refused(Refusal::NoMemory));
        Refused::busy("The memory for responses is in use")
    })?;
    // The records of a batch have it too.
    if state.decisions > 0
        && let Some(id) = &state.work.id
        && let Ok(id) = HeaderValue::from_str(&id.to_string())
    {
        parts.headers.insert(DECISION_ID, id);
    }
    parts.extensions.clear();
    parts.extensions.insert(Made);
    Ok(Response::from_parts(
        parts,
        Full::new(body_of(bytes.into(), held)),
    ))
}

/// Marks an answer to a body over the limit, which has another status in OPA's API.
#[derive(Clone)]
pub(crate) struct TooLarge;

/// What an AuthZEN client needs of its request in any answer: its IDs. `None` for a path
/// of another API.
pub(crate) fn ids(path: &str, headers: &HeaderMap) -> Option<Vec<HeaderValue>> {
    let is_own = path.starts_with("/access/v1/") || path.starts_with("/.well-known/authzen-");
    is_own.then(|| headers.get_all(&REQUEST_ID).iter().cloned().collect())
}

/// Makes an answer of the server itself one of AuthZEN: the error as a string, and the
/// IDs of the request (section 10.1 of the specification).
pub(crate) fn finished(answer: Answer, ids: Vec<HeaderValue>) -> Answer {
    if answer.extensions().get::<Made>().is_some() {
        return answer;
    }
    let (mut parts, body) = answer.into_parts();
    if parts.extensions.get::<TooLarge>().is_some() {
        parts.status = StatusCode::PAYLOAD_TOO_LARGE;
    }
    let code = match parts.status.as_u16() {
        400 => ErrorCode::BadRequest,
        401 => ErrorCode::Unauthorized,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        408 => ErrorCode::RequestTimeout,
        413 => ErrorCode::ContentTooLarge,
        415 => ErrorCode::UnsupportedMediaType,
        501 => ErrorCode::NotImplemented,
        503 => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    };
    let message = std::str::from_utf8(&whole(&body))
        .ok()
        .and_then(|text| json::parse(text).ok())
        .and_then(|body| Some(body.get_str("message")?.as_str()?.to_owned()));
    let text = format!(
        "{{\"code\":{},\"error\":{}}}",
        quoted(code.as_str()),
        quoted(&message.unwrap_or_default())
    );
    for id in ids {
        parts.headers.append(&REQUEST_ID, id);
    }
    Response::from_parts(parts, Full::new(text.into()))
}
