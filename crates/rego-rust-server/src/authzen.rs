//! The routes of the OpenID AuthZEN Authorization API 1.0. The crate `authzen-rust` reads
//! the requests and writes the responses. This module evaluates the rule, on the thread
//! of the request.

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

/// The maximum bytes of a request's body. If the audit log has the inputs, each
/// evaluation is recorded with its own, which repeats the values that all evaluations
/// share. Without this limit, a request with 100 evaluations could take up 100 times its
/// size in the log.
const MOST_BYTES: usize = 256 << 10;

static REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The rule that decides, and the routes.
#[derive(Debug)]
pub(crate) struct Authzen {
    pub rule: Vec<String>,
    service: PdpService<Rule>,
    paths: Vec<Known>,
}

/// A path that the crate answers. A request is for this path if it has the same names,
/// which are also what the policy for access sees. The crate gets `uri` and never the
/// client's own path.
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
    /// `identifier` is the URL by which clients know the server. It is used for the
    /// metadata.
    pub fn new(rule: Vec<String>, identifier: Option<&str>) -> Result<Self, String> {
        let mut limits = Limits::default();
        limits.max_body_bytes = MOST_BYTES;
        // This limit is never reached: there are fewer threads, and they already limit
        // the requests.
        limits.max_concurrent_requests = 1 << 16;
        // The evaluations have their own deadline, `decision-timeout`. The crate's limits
        // are 12 days, so that they don't come first.
        let longest = std::time::Duration::from_secs(1 << 20);
        (limits.evaluation_timeout, limits.evaluations_timeout) = (longest, longest);
        // If the identifier has a path, a proxy in front of this server removes it.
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

/// A request while the crate handles it.
struct State {
    work: Work,
    rule: Vec<String>,
    /// The number of bytes that the contexts of the next decisions can still have.
    left: usize,
    decisions: usize,
    is_batch: bool,
    /// Why a decision couldn't be recorded. In that case the whole request gets an error.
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
        // Making an input takes time too, and each of up to 100 evaluations can repeat
        // all shared values. So the deadline is checked before each evaluation.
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
            // A decision that can't be sent is recorded as an error.
            let made = mapping::decision(value.as_ref(), self.left).map_err(|unfit| match unfit {
                Unfit::Context => Refused::internal("The context of the decision isn't an object"),
                Unfit::TooLarge => too_large(most as u64),
            });
            Ok((made?, value))
        });
        let (told, result) = match &found {
            Ok(((decision, _), value)) => (Some(decision.decision), Ok(value.as_ref())),
            // In a batch, the crate returns `false` together with the error.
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

/// The caller as the crate knows it. It holds the state of the request.
#[derive(Clone)]
struct Asking(Arc<Mutex<State>>);

impl Asking {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The crate uses this hash to bind the pages of a search to a caller. This server has no
/// search.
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

/// Makes each decision with the rule. The request's state has the rule and the policies.
#[derive(Debug)]
struct Rule;

impl Pdp for Rule {
    type Caller = Asking;

    /// The server has already authenticated the client if the settings require it, so
    /// this only returns the request's state.
    async fn authenticate(&self, parts: &Parts) -> Result<Asking, Error> {
        let asking = parts.extensions.get::<Asking>().cloned();
        asking.ok_or_else(Error::unauthorized)
    }

    /// This function blocks until the evaluation ends, which is fine because nothing else
    /// runs on this thread.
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

/// Reads the body for the policy for access, as other routes do. When the crate reads the
/// body later, it gets the same result or returns an error.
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

/// Marks answers that the crate has written.
#[derive(Clone)]
struct Made;

/// Answers a request that the policy for access has allowed, on the thread of the
/// request.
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

    // The crate starts tasks, which must run on this thread. On the server's own runtime,
    // they would delay its other connections.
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
    // The records of the request's decisions have this ID too.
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

/// Marks the answer to a body that is over the limit. AuthZEN uses status 413 for it,
/// unlike OPA's API.
#[derive(Clone)]
pub(crate) struct TooLarge;

/// Returns the request's IDs, which every AuthZEN answer must repeat. Returns `None` for
/// a path of another API.
pub(crate) fn ids(path: &str, headers: &HeaderMap) -> Option<Vec<HeaderValue>> {
    let is_own = path.starts_with("/access/v1/") || path.starts_with("/.well-known/authzen-");
    is_own.then(|| headers.get_all(&REQUEST_ID).iter().cloned().collect())
}

/// Converts an answer that the server itself has made into one of AuthZEN: the error is a
/// string, and the answer has the IDs of the request (section 10.1 of the specification).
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
