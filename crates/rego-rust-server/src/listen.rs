//! Accepts and serves connections: their timeouts, TLS, and how they end.

use std::convert::Infallible;
use std::io::{self, IoSlice};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Sleep, sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::audit::Caller;
use crate::auth::{Certified, seconds};
use crate::connections::Connections;
use crate::events::{Event, Refusal};
use crate::log;
use crate::server::{Peer, Server, Side};
use crate::socket::Accept;

/// The largest size in bytes of the request line and headers of a request.
const HEAD_BYTES: usize = 64 << 10;

/// Accepts connections until `stop` changes.
pub(crate) async fn listen<L: Accept>(
    server: Arc<Server>,
    side: Side,
    listener: L,
    connections: Arc<Connections>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, address) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                static FAILED: log::Repeated = log::Repeated::new();
                // After an aborted connection, the next one can be accepted at once. Any other
                // error is logged and delays the next attempt.
                if error.kind() != io::ErrorKind::ConnectionAborted {
                    FAILED.log(|left_out| tracing::warn!(left_out, %error, "a connection can't be accepted"));
                    // The process may have too many open files. The delay lets some of them
                    // close.
                    sleep(Duration::from_millis(50)).await;
                }
                continue;
            }
        };
        let opened = connections.enter(address.map(|address| address.ip()));
        if opened.has_displaced || opened.place.is_none() {
            server
                .events
                .report(&Event::Refused(Refusal::TooManyConnections));
        }
        if let Some(place) = opened.place {
            let peer = Peer {
                side,
                ip: address.map(|address| address.ip()),
                address: address.map_or_else(|| "unix".into(), |address| address.to_string()),
                certificate: None,
                place,
            };
            tokio::spawn(connection(Arc::clone(&server), peer, stream, stop.clone()));
        }
    }
}

async fn connection<S>(
    server: Arc<Server>,
    mut peer: Peer,
    stream: S,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Read once before the handshake, so that the certificate is recorded with the number of
    // the client CA that these TLS settings use, even if another CA is loaded meanwhile.
    let access = server.files.access();
    let tls = if peer.side == Side::Main {
        access.tls
    } else {
        None
    };
    let Some(tls) = tls else {
        return requests(server, peer, stream, stop).await;
    };
    let start = seconds().unwrap_or(0);
    let handshake = timeout(
        server.config.header_timeout,
        TlsAcceptor::from(tls).accept(stream),
    );
    let result = tokio::select! {
        _ = stop.changed() => return,
        _ = peer.place.displaced() => return,
        result = handshake => result,
    };
    let reason = match result {
        Ok(Ok(stream)) => {
            // If the settings have a client CA, the TLS verifier has already checked the
            // chain.
            let chain = stream.get_ref().1.peer_certificates();
            match chain
                .map(|chain| Certified::read(chain, access.authority, start))
                .transpose()
            {
                Ok(certificate) => {
                    // If a policy authorizes requests, it can still refuse this client, so the
                    // client isn't recognized yet.
                    if let Some(certificate) = &certificate
                        && !server.config.is_authorized
                    {
                        peer.place.recognize(Some(&certificate.client));
                    }
                    peer.certificate = certificate;
                    return requests(server, peer, stream, stop).await;
                }
                Err(reason) => reason.to_owned(),
            }
        }
        Ok(Err(error)) => error.to_string(),
        Err(_) => "it took too long".into(),
    };
    let caller = Caller {
        peer: &peer,
        client: None,
        headers: None,
    };
    let refusal = Refusal::Handshake(caller, &reason);
    server.events.report(&Event::Refused(refusal));
}

/// Answers the requests of a connection.
async fn requests<S>(server: Arc<Server>, peer: Peer, stream: S, mut stop: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = Arc::new(peer);
    let header_timeout = server.config.header_timeout;
    let is_answered = Arc::new(AtomicBool::new(true));
    let stream = TokioIo::new(Timed {
        stream,
        limit: server.config.body_timeout,
        timer: None,
        is_answered: Arc::clone(&is_answered),
        head: Head::Rest,
    });
    let service = service_fn(|request| {
        let answer = Arc::clone(&server).answer(Arc::clone(&peer), request);
        let is_answered = Arc::clone(&is_answered);
        async move {
            let answer = answer.await;
            is_answered.store(true, Relaxed);
            Ok::<_, Infallible>(answer)
        }
    });
    // Hyper answers the requests of a connection one at a time, so the limit on connections
    // also limits concurrent requests. TLS offers only HTTP/1.1.
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(HEAD_BYTES)
        .serve_connection(stream, service);
    let mut connection = pin!(connection);
    // An error needs no handling: hyper has already answered invalid HTTP, and any other
    // error, such as a disconnect or a timeout, has ended the connection.
    let to_the_end = async {
        tokio::select! {
            _ = connection.as_mut() => {}
            _ = stop.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    };
    tokio::select! {
        _ = to_the_end => {}
        _ = peer.place.displaced() => {}
    }
}

/// A stream that fails if written data can't be sent within a time limit. Hyper has no such
/// limit, so a client that doesn't read could hold its response in memory.
///
/// The stream also replaces each `#` in a request line with a NUL byte, so that hyper answers
/// with status 400. Hyper would otherwise silently cut the target at the `#`, while a proxy
/// that allows only some paths may read the target differently. The `#` can be missed in a
/// request that arrives before the previous response is ready.
struct Timed<S> {
    stream: S,
    limit: Duration,
    /// Starts at the first write that has to wait, and is cleared when a flush completes.
    timer: Option<Pin<Box<Sleep>>>,
    /// True until the first bytes of a request arrive: at the start of the connection and
    /// after each response.
    is_answered: Arc<AtomicBool>,
    head: Head,
}

/// The position in a request of the next byte.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Head {
    /// Before the request line, where empty lines are allowed.
    Before,
    Line,
    /// After the request line.
    Rest,
}

impl<S> Timed<S> {
    fn look_at_line(&mut self, new: &mut [u8]) {
        if !new.is_empty() && self.is_answered.swap(false, Relaxed) {
            self.head = Head::Before;
        }
        for byte in new {
            match (self.head, *byte) {
                (Head::Rest, _) => return,
                (Head::Before, b'\r' | b'\n') => {}
                (Head::Line, b'\r' | b'\n') => self.head = Head::Rest,
                (_, b'#') => (self.head, *byte) = (Head::Line, 0),
                (_, _) => self.head = Head::Line,
            }
        }
    }

    fn check<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_pending() {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(sleep(self.limit)));
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        }
        result
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if let Some(new) = buffer.filled_mut().get_mut(before..) {
            self.look_at_line(new);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.check(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, slices);
        self.check(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if result.is_ready() {
            self.timer = None;
        }
        self.check(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.check(cx, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timed() -> Timed<()> {
        Timed {
            stream: (),
            limit: Duration::ZERO,
            timer: None,
            is_answered: Arc::new(AtomicBool::new(true)),
            head: Head::Rest,
        }
    }

    /// Returns the bytes that hyper receives if the request arrives in these pieces.
    fn seen<'t>(pieces: impl IntoIterator<Item = &'t [u8]>) -> String {
        let mut timed = timed();
        let mut all = Vec::new();
        for piece in pieces {
            let mut piece = piece.to_vec();
            timed.look_at_line(&mut piece);
            all.append(&mut piece);
        }
        String::from_utf8(all).expect("it was a text")
    }

    #[test]
    fn only_the_request_line_loses_its_fragment_wherever_the_request_is_cut() {
        for (request, expected) in [
            (
                "\r\nGET /a HTTP/1.1\r\nHost: b\r\nX: #1\r\n\r\n#",
                "\r\nGET /a HTTP/1.1\r\nHost: b\r\nX: #1\r\n\r\n#",
            ),
            (
                "\n\r\nGET /a#b#c HTTP/1.1\nX: #1\r\n\r\n",
                "\n\r\nGET /a\0b\0c HTTP/1.1\nX: #1\r\n\r\n",
            ),
            (
                "#GET / HTTP/1.1\r\n#: 1\r\n",
                "\0GET / HTTP/1.1\r\n#: 1\r\n",
            ),
        ] {
            let bytes = request.as_bytes();
            assert_eq!(seen(bytes.chunks(1)), expected, "byte by byte");
            for at in 0..=bytes.len() {
                let (one, two) = bytes.split_at(at);
                assert_eq!(seen([one, two]), expected, "cut at {at}");
            }
        }
    }
}
