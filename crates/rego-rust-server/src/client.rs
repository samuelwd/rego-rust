//! Sends requests to the service that bundles are downloaded from.

use std::net::{SocketAddr, ToSocketAddrs as _};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Bytes};
use hyper::header::{ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, HOST, HeaderValue, USER_AGENT};
use hyper::{HeaderMap, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::{JoinSet, spawn_blocking};
use tokio_rustls::TlsConnector;

use crate::files;
use crate::load::Failure;
use crate::service::Service;
use crate::tls;

/// The maximum bytes of a response's headers.
const LARGEST_HEADERS: usize = 64 << 10;
/// The maximum bytes of a token file.
const LARGEST_TOKEN: usize = 64 << 10;

pub(crate) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Returns the error for a response whose status isn't the expected one.
pub(crate) fn refused(status: StatusCode) -> String {
    if status.is_redirection() {
        format!("status {status}, and no redirect is followed")
    } else {
        format!("status {}", status.as_u16())
    }
}

/// The token and the TLS settings for a request. Their files are read for each download,
/// so they can be replaced at any time.
pub(crate) struct Access {
    token: Option<HeaderValue>,
    tls: Option<Arc<ClientConfig>>,
}

impl Access {
    pub fn read(service: &Service) -> Result<Self, Failure> {
        let token = service.token.as_deref().map(token).transpose()?;
        let tls = match service.is_https {
            true => Some(tls::client(
                service.authorities.as_deref(),
                service.certificate.as_ref(),
            )?),
            false => None,
        };
        Ok(Access { token, tls })
    }

    /// Sends a request to the service and reads the answer. The body is only read if the
    /// status is 200, and can have at most `most` bytes. The caller must set a time
    /// limit.
    pub async fn send(
        self,
        service: &Service,
        request: Request<Full<Bytes>>,
        most: usize,
    ) -> Result<Reply, String> {
        let found = addresses(&service.host, service.port).await?;
        let found = allowed(found, service.is_local);
        if found.is_empty() {
            return Err(format!("{} has no address", service.host));
        }
        let stream = TcpStream::connect(&found[..])
            .await
            .map_err(|error| format!("can't connect: {error}"))?;
        let Some(config) = self.tls else {
            return ask(service, stream, self.token, request, most).await;
        };
        let name = ServerName::try_from(service.host.clone())
            .map_err(|_| format!("{} can't be in a certificate", service.host))?;
        let stream = TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(|error| format!("the TLS handshake failed: {error}"))?;
        ask(service, stream, self.token, request, most).await
    }
}

/// Returns the addresses that requests may be sent to. If a service without TLS must be
/// on this machine, only loopback addresses are left, whatever its name resolves to.
fn allowed(mut found: Vec<SocketAddr>, is_local: bool) -> Vec<SocketAddr> {
    found.retain(|address| !is_local || address.ip().is_loopback());
    found
}

/// Returns the addresses of a host. A lookup can't be cancelled: it continues until the
/// system stops waiting for its name servers, even if the caller doesn't wait any more.
/// Only one lookup runs at a time, because lookups that hang would otherwise use up the
/// threads for decisions.
async fn addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    static TURN: LazyLock<Arc<Mutex<()>>> = LazyLock::new(Arc::default);
    if let Ok(address) = host.parse() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let name = host.to_owned();
    let look_up = move || {
        (name.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect)
    };
    let found = in_turn(&TURN, look_up).await.ok_or("internal error")?;
    found.map_err(|error| format!("{host}: {error}"))
}

/// Runs a call that can hang on a separate thread. The call starts after the previous one
/// has ended, even if nobody waits for the previous one any more.
async fn in_turn<T: Send + 'static>(
    turn: &Arc<Mutex<()>>,
    call: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let turn = Arc::clone(turn).lock_owned().await;
    let call = spawn_blocking(move || {
        let _turn = turn;
        call()
    });
    call.await.ok()
}

/// Reads a token and returns it as the value of the `Authorization` header.
fn token(path: &Path) -> Result<HeaderValue, Failure> {
    let text = files::read_secret("bundle-token", path, LARGEST_TOKEN)?;
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Failure::of(path, "not a token"));
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {text}"))
        .map_err(|_| Failure::of(path, "not a token"))?;
    value.set_sensitive(true);
    Ok(value)
}

async fn ask(
    service: &Service,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    token: Option<HeaderValue>,
    mut request: Request<Full<Bytes>>,
    most: usize,
) -> Result<Reply, String> {
    let lost = |error: hyper::Error| format!("the connection failed: {error}");
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(LARGEST_HEADERS);
    let connected = builder.handshake(TokioIo::new(stream)).await;
    let (mut sender, connection) = connected.map_err(lost)?;
    // The connection ends when this function returns, whatever the service does.
    let mut driver = JoinSet::new();
    driver.spawn(connection);

    let host = HeaderValue::from_str(&service.authority);
    let agent = concat!("rego-rust-server/", env!("CARGO_PKG_VERSION"));
    let headers = request.headers_mut();
    headers.insert(HOST, host.map_err(|_| "the request can't be made")?);
    headers.insert(USER_AGENT, HeaderValue::from_static(agent));
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    if let Some(token) = token {
        headers.insert(AUTHORIZATION, token);
    }
    let response = sender.send_request(request).await.map_err(lost)?;
    let (head, mut rest) = response.into_parts();
    let mut body = Vec::new();
    if head.status == StatusCode::OK {
        let large = || format!("the answer is over the limit of {most} bytes");
        if rest.size_hint().lower() > most as u64 {
            return Err(large());
        }
        while let Some(frame) = rest.frame().await {
            if let Ok(data) = frame.map_err(lost)?.into_data() {
                if data.len() > most - body.len() {
                    return Err(large());
                }
                body.extend_from_slice(&data);
            }
        }
    }
    Ok(Reply {
        status: head.status,
        headers: head.headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    #[test]
    fn a_local_service_is_asked_on_this_machine_alone() {
        let all: Vec<SocketAddr> = [
            "192.0.2.1:80",
            "127.0.0.1:80",
            "[2001:db8::1]:80",
            "[::1]:80",
        ]
        .map(|address| address.parse().unwrap())
        .into();
        assert_eq!(allowed(all.clone(), true), [all[1], all[3]]);
        assert_eq!(allowed(all.clone(), false), all);
        assert_eq!(allowed(vec![all[0]], true), []);
    }

    /// However many callers stop waiting, only one thread hangs.
    #[tokio::test]
    async fn one_lookup_runs_at_a_time() {
        let (turn, begun) = (Arc::default(), Arc::new(AtomicUsize::new(0)));
        let (go_on, wait) = channel::<()>();
        let mut wait = Some(wait);
        for _ in 0..5 {
            let (begun, wait) = (Arc::clone(&begun), wait.take());
            let hangs = move || {
                begun.fetch_add(1, SeqCst);
                wait.map(|wait| wait.recv())
            };
            let ended = timeout(Duration::from_millis(20), in_turn(&turn, hangs));
            assert!(ended.await.is_err());
        }
        assert!(begun.load(SeqCst) <= 1);
        go_on.send(()).unwrap();
        assert_eq!(in_turn(&turn, || 7).await, Some(7));
    }
}
