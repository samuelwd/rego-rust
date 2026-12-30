//! Sends a request and follows its redirects.

use super::request::{Request, Tls};
use super::response::Response;
use super::{Kind, Made, Unsent, Used, address};
use crate::builtins::gourl::Url;
use crate::builtins::primitives::FIPS;
use crate::error::EvalCode;
use crate::host::Network;
use crate::stop::{Place, Waiting};
use base64::Engine as _;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, mpsc};
use std::time::{Duration, Instant};
use ureq::config::{AutoHeaderValue, Config};
use ureq::http;
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// The initial retry delay and its cap, as in OPA. The remaining time
/// budget can shorten a delay.
const WAITS: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(60));

/// The number of redirects that OPA follows.
const OPAS_REDIRECTS: u32 = 10;

/// How many cancelable requests of an engine may run at a time. The number includes
/// requests whose evaluation has already ended.
const MAX_REQUESTS: usize = 256;

/// Headers that can contain credentials. They are sent only to the origin that
/// the policy named.
const SECRET: [&str; 5] = [
    "Authorization",
    "Cookie",
    "Cookie2",
    "Proxy-Authorization",
    "Www-Authenticate",
];

/// Headers that describe a body. They are removed together with the body.
const OF_BODY: [&str; 4] = [
    "Content-Encoding",
    "Content-Language",
    "Content-Location",
    "Content-Type",
];

/// A resolver that returns up to the first 16 checked addresses, regardless
/// of the host in the URL.
#[derive(Debug)]
struct Checked(Vec<SocketAddr>);

impl Resolver for Checked {
    fn resolve(
        &self,
        _: &http::Uri,
        _: &Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for address in self.0.iter().take(16) {
            out.push(*address);
        }
        Ok(out)
    }
}

/// The certificate authorities that the operating system trusts, read only
/// once.
static MACHINE: LazyLock<Vec<Certificate<'static>>> = LazyLock::new(|| {
    let found = rustls_native_certs::load_native_certs();
    let certs = found.certs.iter();
    certs
        .map(|cert| Certificate::from_der(cert).to_owned())
        .collect()
});

static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(algorithms()));

#[cfg(not(feature = "fips-aws-lc"))]
fn algorithms() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}
#[cfg(feature = "fips-aws-lc")]
use super::approved::provider as algorithms;

/// Returns the algorithms for TLS. In a FIPS build, ends the evaluation if they
/// aren't those of the FIPS module.
fn provider() -> Made<Arc<CryptoProvider>> {
    if FIPS && !PROVIDER.fips() {
        let why = "the FIPS module can't be used for TLS";
        return Err(Unsent::limit(EvalCode::Fips, why));
    }
    Ok(PROVIDER.clone())
}

fn certificates(pem: &str, why: &str) -> Made<Vec<CertificateDer<'static>>> {
    let read: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    match read {
        Ok(found) if !found.is_empty() => Ok(found),
        _ => Err(Unsent::refused(why)),
    }
}

/// Returns the TLS settings with the authorities to trust. They include the
/// client certificate only if `shows_certificate` is true and the policy gave
/// both the certificate and its key.
fn tls_config(network: &Network, tls: &Tls, shows_certificate: bool) -> Made<TlsConfig> {
    let provider = provider()?;
    let own = |pem: &str| -> Made<Vec<Certificate<'static>>> {
        let found = certificates(pem, "could not append certificates")?;
        Ok(found
            .iter()
            .map(|c| Certificate::from_der(c).to_owned())
            .collect())
    };
    let usual = || match &network.authorities {
        Some(pem) => own(pem),
        None => Ok(MACHINE.clone()),
    };
    let mut trusted = Vec::new();
    if tls.authorities.is_empty() || tls.with_usual {
        trusted = usual()?;
    }
    if !tls.authorities.is_empty() {
        trusted.extend(own(&tls.authorities)?);
    }
    let mut client = None;
    if shows_certificate && !tls.certificate.is_empty() && !tls.key.is_empty() {
        let wrong = |why: String| Unsent::refused(format!("tls: {why}"));
        let chain = certificates(
            &tls.certificate,
            "tls: failed to find any PEM data in certificate input",
        )?;
        let key = PrivateKeyDer::from_pem_slice(tls.key.as_bytes());
        let key = key.map_err(|_| wrong("failed to find a private key".into()))?;
        // ureq panics if it can't use the key, so the key is checked first.
        rustls::sign::CertifiedKey::from_der(chain.clone(), key, &provider).map_err(
            |why| match why {
                // In FIPS mode, a refused key ends the evaluation, as it does in the
                // functions for signatures. Otherwise, `not http.send(...)` could
                // become true because of the refusal. A key that doesn't belong to the
                // certificate isn't refused because of FIPS mode, so the call fails as in
                // other builds.
                why if FIPS && !matches!(why, rustls::Error::InconsistentKeys(_)) => {
                    let why = format!("use this tls_client_key in FIPS mode: {why}");
                    Unsent::limit(EvalCode::Internal, why)
                }
                why => wrong(why.to_string()),
            },
        )?;
        let chain: Vec<_> = chain
            .iter()
            .map(|c| Certificate::from_der(c).to_owned())
            .collect();
        let key = PrivateKey::from_pem(tls.key.as_bytes());
        let key = key.map_err(|why| wrong(why.to_string()))?;
        client = Some(ClientCert::new_with_certs(&chain, key));
    }
    Ok(TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(RootCerts::from(trusted))
        .client_cert(client)
        .disable_verification(tls.unverified)
        .build())
}

/// A single request to one URL, without redirects.
struct Hop {
    method: http::Method,
    url: Url,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    /// Whether the URL still has the scheme, host, and port that the policy
    /// named.
    is_first_origin: bool,
}

/// The part of a URL that determines where to connect.
struct Origin {
    host: String,
    port: u16,
    is_https: bool,
}

impl Origin {
    fn of(url: &Url) -> Made<Origin> {
        let wrong = |message: String| {
            Err(Unsent {
                kind: Kind::Network,
                message,
                is_final: true,
            })
        };
        let is_https = match &*url.scheme {
            "https" => true,
            "http" => false,
            "unix" => {
                let why = "a socket of this machine is not supported";
                return Err(Unsent::limit(EvalCode::Internal, why));
            }
            other => return wrong(format!("unsupported protocol scheme {other:?}")),
        };
        let (host, port) = url.host_and_port();
        let port = match &*port {
            "" if is_https => 443,
            "" => 80,
            port => match port.parse() {
                Ok(port) => port,
                Err(_) => return wrong(format!("dial tcp: address {port}: invalid port")),
            },
        };
        if host.is_empty() {
            return wrong("http: no Host in request URL".into());
        }
        // A zone names a network interface of this machine. A name with other
        // characters must be written in its ASCII form.
        if !host.is_ascii() || host.contains(['%', ' ', '@', '/', '\\']) {
            let why = format!("the host {host:?} is not supported");
            return Err(Unsent::limit(EvalCode::Internal, why));
        }
        Ok(Origin {
            host: host.to_ascii_lowercase(),
            port,
            is_https,
        })
    }

    fn is_same(&self, other: &Origin) -> bool {
        (&self.host, self.port, self.is_https) == (&other.host, other.port, other.is_https)
    }
}

/// Returns a host as it is written in a URL, with brackets around an IPv6
/// address.
fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    }
}

/// Returns the URL for messages, with the password hidden.
fn shown(url: &Url) -> String {
    let mut url = url.clone();
    if let Some((_, Some(password))) = &mut url.user {
        *password = b"***".to_vec();
    }
    let text = url.text();
    // Go doesn't escape the asterisks.
    text.replacen(":%2A%2A%2A@", ":***@", 1)
}

/// Gives a network error the form of Go's message. Returns any other error
/// unchanged.
fn lost(hop: &Hop, why: Unsent) -> Unsent {
    if why.kind != Kind::Network {
        return why;
    }
    let method = hop.method.as_str().to_ascii_lowercase();
    let method = format!("{}{}", method[..1].to_ascii_uppercase(), &method[1..]);
    Unsent {
        message: format!("{method} \"{}\": {}", shown(&hop.url), why.message),
        ..why
    }
}

fn told(error: &ureq::Error) -> Unsent {
    let (message, is_final) = match error {
        ureq::Error::Timeout(_) => (
            "context deadline exceeded (Client.Timeout exceeded while awaiting headers)".into(),
            false,
        ),
        ureq::Error::Io(why) if why.kind() == std::io::ErrorKind::ConnectionRefused => {
            ("connect: connection refused".into(), false)
        }
        ureq::Error::Io(why) if why.get_ref().is_some_and(|why| why.is::<rustls::Error>()) => {
            let why = why.get_ref().map(ToString::to_string);
            (format!("tls: {}", why.unwrap_or_default()), true)
        }
        ureq::Error::BodyExceedsLimit(_) => {
            return Unsent::limit(EvalCode::Size, "the body of the response is too large");
        }
        ureq::Error::LargeResponseHeader(..) => return many_headers(),
        // The reason's type isn't exported by the library, so its text is compared.
        ureq::Error::Protocol(why) if why.to_string().contains("too many headers") => {
            return many_headers();
        }
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) => (format!("tls: {error}"), true),
        other => (other.to_string(), false),
    };
    Unsent {
        kind: Kind::Network,
        message,
        is_final,
    }
}

/// The error for response headers above this engine's limit. OPA accepts larger
/// headers, so the error ends the evaluation.
fn many_headers() -> Unsent {
    Unsent::limit(EvalCode::Size, "the headers of the response are too large")
}

/// Sends a request. After an error, retries as often as the policy allows,
/// unless the error is final, the evaluation is stopped, or no time or no
/// requests are left.
pub fn send(used: &mut Used, network: &Network, request: &Request) -> Made<Response> {
    let started = Instant::now();
    let before = used.time;
    let mut wait = WAITS.0;
    let mut tries = 0;
    loop {
        used.time = before + started.elapsed();
        let sent = follow(used, network, request);
        used.time = before + started.elapsed();
        let why = match sent {
            Ok(response) => return Ok(response),
            Err(why) => why,
        };
        if used.stop.is_due() {
            return Err(Unsent::stopped());
        }
        // The embedding program's time limit ended this attempt, or leaves no
        // time for another.
        let is_late = network.time.saturating_sub(used.time) < Duration::from_millis(1);
        if why.kind == Kind::Network && is_late {
            return Err(Unsent::late());
        }
        if why.is_final || tries >= request.retries {
            return Err(why);
        }
        used.left(network)?;
        let time = wait.min(network.time.saturating_sub(used.time));
        used.stop.wait(time, |time| {
            std::thread::sleep(time);
            None::<()>
        });
        wait = (wait * 8 / 5).min(WAITS.1);
        tries += 1;
    }
}

/// Makes one attempt: sends the request, and follows its redirects if the
/// policy allows that.
fn follow(used: &mut Used, network: &Network, request: &Request) -> Made<Response> {
    let started = Instant::now();
    let before = used.time;
    let method = match &*request.method {
        "" => "GET",
        method => method,
    };
    let method = http::Method::from_bytes(method.as_bytes())
        .map_err(|_| Unsent::refused(format!("net/http: invalid method {method:?}")))?;
    let url = Url::parse(&request.url).map_err(Unsent::refused)?;
    let mut hop = Hop {
        method,
        url,
        headers: request.headers.clone(),
        body: request.body.clone(),
        is_first_origin: true,
    };
    let first = Origin::of(&hop.url).map_err(|why| lost(&hop, why))?;
    let mut followed = 0;
    loop {
        used.time = before + started.elapsed();
        let left = used.next(network)?;
        let left = match request.time {
            Some(time) => left.min(time.saturating_sub(started.elapsed())),
            None => left,
        };
        let sent = one(network, used, request, &hop, left);
        let response = sent.map_err(|why| lost(&hop, why))?;
        if !request.follows {
            return Ok(response);
        }
        let Some(next) = redirect(&hop, &response)? else {
            return Ok(response);
        };
        if followed >= network.max_redirects {
            let message = format!("stopped after {followed} redirects");
            let kind = match followed < OPAS_REDIRECTS {
                true => Kind::Limit(EvalCode::Budget),
                false => Kind::Network,
            };
            return Err(lost(
                &next,
                Unsent {
                    kind,
                    message,
                    is_final: true,
                },
            ));
        }
        followed += 1;
        let to = Origin::of(&next.url).map_err(|why| lost(&next, why))?;
        let is_first_origin = to.is_same(&first);
        hop = Hop {
            is_first_origin,
            ..next
        };
        if !is_first_origin {
            hop.headers.retain(|name, _| !SECRET.contains(&&**name));
            hop.headers.remove("Host");
        }
    }
}

/// Returns the request that a redirect leads to, or `None` if the response
/// isn't a redirect.
fn redirect(hop: &Hop, response: &Response) -> Made<Option<Hop>> {
    let keeps_body = matches!(response.code, 307 | 308);
    if !keeps_body && !matches!(response.code, 301..=303) {
        return Ok(None);
    }
    let to = response.headers.get("location");
    let Some(to) = to.and_then(|to| to.first()).filter(|to| !to.is_empty()) else {
        return Ok(None);
    };
    let to = Url::parse(to)
        .map_err(|why| Unsent::refused(format!("failed to parse Location header {to:?}: {why}")))?;
    let mut next = Hop {
        method: hop.method.clone(),
        url: hop.url.resolve(&to),
        headers: hop.headers.clone(),
        body: hop.body.clone(),
        is_first_origin: hop.is_first_origin,
    };
    if !keeps_body {
        if next.method != http::Method::HEAD {
            next.method = http::Method::GET;
        }
        next.body.clear();
        next.headers.retain(|name, _| !OF_BODY.contains(&&**name));
    }
    Ok(Some(next))
}

/// Sends one request to the current addresses of its host.
fn one(
    network: &Network,
    used: &Used,
    request: &Request,
    hop: &Hop,
    time: Duration,
) -> Made<Response> {
    let started = Instant::now();
    let origin = Origin::of(&hop.url)?;
    // Like OPA, reads the policy's certificates even for `http`, and refuses
    // invalid ones. The client certificate is read only for the first origin, and
    // only if the policy also gave its key.
    let is_given = !request.tls.authorities.is_empty() || !request.tls.certificate.is_empty();
    let tls = match origin.is_https || is_given {
        true => tls_config(network, &request.tls, hop.is_first_origin)?,
        false => TlsConfig::default(),
    };
    // Go verifies the server's certificate against `tls_server_name`, or else
    // against the `Host` header if there is one. ureq verifies it against the
    // URL's host. The URL therefore gets that name, and the resolver returns
    // the addresses of the real host.
    let own = hop.headers.get("Host").filter(|host| !host.is_empty());
    let named = Some(&request.tls.server_name).filter(|name| !name.is_empty() && origin.is_https);
    address::check(network, &origin.host, Some(origin.port))?;
    for name in own.into_iter().chain(named) {
        address::check_name(network, name, origin.port)?;
    }
    let found = address::find(network, used, &origin.host, origin.port, time)?;
    let time = time.saturating_sub(started.elapsed());
    if time.is_zero() {
        return Err(told(&ureq::Error::Timeout(ureq::Timeout::Global)));
    }
    let found = found
        .into_iter()
        .map(|ip: IpAddr| SocketAddr::new(ip, origin.port));
    let found = Checked(found.collect());

    let server = match named.or(own).filter(|_| origin.is_https) {
        // Go compares a name with a port to the certificate as it is, so the check always
        // fails, as it does here. Without the check, the port has no effect.
        Some(name) if request.tls.unverified => address::without_port(name),
        Some(name) => name.clone(),
        None => origin.host.clone(),
    };
    let scheme = if origin.is_https { "https" } else { "http" };
    let uri = format!(
        "{scheme}://{}:{}{}",
        bracketed(&server),
        origin.port,
        target(&hop.url)
    );
    let mut builder = http::Request::builder().method(hop.method.clone()).uri(uri);
    let host = own.cloned().unwrap_or_else(|| {
        let written = String::from_utf8_lossy(&hop.url.host).into_owned();
        written
            .strip_suffix(':')
            .map_or(written.clone(), str::to_owned)
    });
    builder = builder.header("Host", host);
    for (name, value) in &hop.headers {
        if name != "Host" && !(name == "User-Agent" && value.is_empty()) {
            // Go accepts any text without control characters as a header's
            // value.
            builder = builder.header(name, value.as_bytes());
        }
    }
    if !hop.headers.contains_key("User-Agent") {
        builder = builder.header(
            "User-Agent",
            concat!("rego-rust/", env!("CARGO_PKG_VERSION")),
        );
    }
    if let Some((name, password)) = &hop.url.user
        && !hop.headers.contains_key("Authorization")
        && hop.is_first_origin
    {
        let password = password.as_deref().unwrap_or_default();
        let pair = [&name[..], b":", password].concat();
        let pair = base64::engine::general_purpose::STANDARD.encode(pair);
        builder = builder.header("Authorization", format!("Basic {pair}"));
    }
    let bad = |why: String| Unsent::refused(format!("net/http: {why}"));

    let config = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .max_idle_connections(0)
        .max_response_header_size(64 * 1024)
        .user_agent(AutoHeaderValue::None)
        .accept(AutoHeaderValue::None)
        .accept_encoding(AutoHeaderValue::None)
        .timeout_global(Some(time))
        .tls_config(tls)
        .build();
    let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), found);
    let has_body = !hop.body.is_empty() || ["POST", "PUT", "PATCH"].contains(&hop.method.as_str());
    let request = builder.body(hop.body.clone());
    let request = request.map_err(|why| bad(why.to_string()))?;
    let longest = network.max_body;
    let run = move |agent: &ureq::Agent| {
        let sent = if has_body {
            agent.run(request)
        } else {
            agent.run(request.map(|_| ()))
        };
        read(longest, sent.map_err(|why| told(&why))?)
    };
    if !used.stop.has_cancel() {
        return run(&agent);
    }
    // Nothing can interrupt a connection attempt. The request therefore runs on a thread
    // that this one doesn't have to wait for, and holds its place until it ends.
    let bytes = (longest as u64).saturating_mul(2);
    let mut places = used
        .stop
        .own_places(bytes)
        .map_err(|full| Unsent::limit(full.code, full.message))?;
    let place = used.running.free(MAX_REQUESTS, bytes, u64::MAX);
    places.push(place.map_err(|_| {
        let message = format!("the engine sends {MAX_REQUESTS} requests already");
        Unsent::limit(EvalCode::Busy, message)
    })?);
    let waiting: Vec<_> = places.iter().map(Place::waiting).collect();
    let (sender, receiver) = mpsc::channel();
    let sending = agent.clone();
    let thread = std::thread::Builder::new().name("rego request".into());
    let spawned = thread.spawn(move || {
        let made = run(&sending);
        drop(places);
        let _ = sender.send(made);
    });
    spawned.map_err(|why| told(&ureq::Error::Io(why)))?;
    // The request has its own timeout, so this wait is a second longer.
    let time = time.saturating_add(Duration::from_secs(1));
    let came = used
        .stop
        .wait(time, |time| receiver.recv_timeout(time).ok());
    if came.is_none() {
        waiting.iter().for_each(Waiting::abandon);
        agent.shutdown();
    }
    came.unwrap_or_else(|| Err(told(&ureq::Error::Timeout(ureq::Timeout::Global))))
}

/// Returns the path and query of a request.
fn target(url: &Url) -> String {
    let mut out = url.escaped_path();
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    if url.force_query || !url.query.is_empty() {
        out.push('?');
        out.push_str(&url.query);
    }
    out
}

fn read(longest: usize, response: http::Response<ureq::Body>) -> Made<Response> {
    let (parts, mut body) = response.into_parts();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in &parts.headers {
        // Go removes these two headers from the response.
        if name == http::header::TRANSFER_ENCODING || name == http::header::TRAILER {
            continue;
        }
        let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
            let message = "a header of the response is not text, which this engine cannot hold";
            return Err(Unsent::limit(EvalCode::Internal, message));
        };
        let values = headers.entry(name.as_str().into()).or_default();
        values.push(value.into());
    }
    // Reads one byte more than allowed, to distinguish a body of exactly the
    // largest size from a larger one.
    let limit = (longest as u64).saturating_add(1);
    let body = body.with_config().limit(limit).read_to_vec();
    let body = body.map_err(|why| told(&why))?;
    if body.len() > longest {
        return Err(told(&ureq::Error::BodyExceedsLimit(limit)));
    }
    let code = parts.status.as_u16();
    let words = parts.status.canonical_reason().unwrap_or("");
    Ok(Response {
        code,
        status: format!("{code} {words}"),
        headers,
        body,
    })
}
