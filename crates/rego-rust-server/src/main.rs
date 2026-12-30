//! An HTTP server that evaluates Rego policies, with the paths of [OPA's REST
//! API](https://www.openpolicyagent.org/docs/rest-api). `docs/server.md` describes the settings
//! and the paths.

mod answer;
mod api;
mod audit;
mod audit_config;
mod auth;
mod authorize;
mod authzen;
mod authzen_mapping;
mod body;
mod buffers;
mod bundle;
mod changes;
mod client;
mod config;
mod connections;
mod decisions;
mod download;
mod events;
mod files;
mod fips;
mod gate;
mod hosts;
mod layers;
mod listen;
mod load;
mod loads;
mod log;
mod metrics;
mod policies;
mod query;
mod records;
mod saved;
mod server;
mod service;
mod settings;
mod shares;
mod signature;
mod socket;
mod sources;
mod status;
mod target;
mod texts;
mod tls;
mod weight;
mod world;
mod writes;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::audit::{Audit, Ended, Watched};
use crate::changes::Seen;
use crate::config::{Command, Config, Health};
use crate::connections::Connections;
use crate::events::{Event, Events, one_line};
use crate::load::{Files, Part};
use crate::server::{Server, Side};
use crate::socket::{Address, UnixSocket};

/// The largest number of open connections to the admin listener, and to the metrics listener.
const OTHER_CONNECTIONS: usize = 32;

fn main() -> ExitCode {
    log::quiet_panics();
    let result = match config::read(std::env::args_os().skip(1), std::env::vars_os()) {
        Err(error) => {
            log::plain(error);
            return ExitCode::from(2);
        }
        Ok(Command::Print(text)) => {
            let _ = io::stdout().write_all(text.as_bytes());
            Ok(())
        }
        Ok(Command::CheckHealth(config, health)) => {
            check_health(&config, health).map_err(log::plain)
        }
        Ok(Command::Run(config)) => {
            log::start(config.log_format, config.log_level);
            if let Err(ended) = run(*config) {
                tracing::error!("{}", one_line(&ended.reason));
                return ExitCode::from(ended.code);
            }
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// The number of open files that the process needs besides the connections for decisions: for
/// the other listeners, `http.send`, and the files that a reload reads.
const OTHER_FILES: usize = 150;

/// Returns the number of files that the process may have open, or `None` if the system doesn't
/// provide the limit.
fn open_files() -> Option<usize> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

/// Checks that the process may have enough open files. If the limit on files is reached before
/// the limit on connections, old connections don't make room for new ones, and a reload can't
/// open its files.
fn check_open_files(config: &Config, most: Option<usize>) -> Result<(), String> {
    let needed = config.connections + OTHER_FILES;
    match most {
        Some(most) if most < needed => Err(format!(
            "connections = {} needs a limit of {needed} open files, and it's {most}: raise it, \
             such as with ulimit -n, or lower connections",
            config.connections
        )),
        _ => Ok(()),
    }
}

fn run(config: Config) -> Result<(), Ended> {
    fips::check()?;
    check_open_files(&config, open_files())?;
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // One thread for each evaluation, one for the admin listener, one to load each part,
        // one to look for changed files, one each for downloads, the status, and host name
        // lookups, and two for saved copies of bundles, which a disk that doesn't respond can
        // block forever.
        .max_blocking_threads(config.threads + 7 + Part::ALL.len())
        // Each worker thread uses memory of its own. The worker threads handle only the network
        // and timers, because evaluations run on the blocking threads.
        .worker_threads(config.threads.min(cores))
        .build()
        .map_err(|error| format!("the threads can't be started: {error}"))?;
    let result = runtime.block_on(serve(config));
    // The connection of an evaluation that still runs has ended, so nobody waits for the
    // result.
    runtime.shutdown_background();
    result
}

async fn serve(config: Config) -> Result<(), Ended> {
    let on = |kind| signal(kind).map_err(|error| format!("a signal can't be handled: {error}"));
    // The handlers are set up before the load, because a SIGHUP during the load would otherwise
    // end the process.
    let (hangup, terminate, interrupt) = (
        on(SignalKind::hangup())?,
        on(SignalKind::terminate())?,
        on(SignalKind::interrupt())?,
    );
    let audit = config.audit.as_ref().map(Audit::start).transpose()?;
    let events = Events::new(audit);
    if let Some(audit) = &events.audit {
        audit.started(&config.given);
    }
    let end = config.shutdown_timeout;
    let (config, seen, files) = tokio::task::spawn_blocking(move || {
        // Recorded before the load, so that a change during the load is detected afterward.
        let seen = Seen::now(&config);
        let files = Files::load(&config);
        (config, seen, files)
    })
    .await
    .map_err(|_| "the policies can't be loaded".to_owned())?;
    let files = match files {
        Ok(files) => files,
        Err((part, failure)) => {
            if let Some(audit) = &events.audit {
                audit.load_failed(part, &failure);
                audit.close(end);
            }
            return Err(failure.to_string().into());
        }
    };
    let server = Arc::new(Server::new(config, events, files));
    let result = run_until_told(&server, seen, hangup, terminate, interrupt).await;
    // The audit log is closed after the requests have ended, so that it includes their records.
    // The records of requests that still run after the shutdown timeout can be missing.
    let closed = tokio::task::spawn_blocking(move || {
        if let Some(audit) = &server.events.audit {
            audit.close(end);
        }
    });
    let _ = closed.await;
    Ok(result?)
}

/// Checks the destinations of the audit log at regular intervals, and logs changes in their
/// state.
async fn watch_audit(server: Arc<Server>) {
    let Some(audit) = &server.events.audit else {
        return;
    };
    let mut watched = Watched::default();
    loop {
        sleep(audit::LOOK_EVERY).await;
        watched.look(audit);
    }
}

/// Starts the listeners and answers requests until a signal stops the server.
async fn run_until_told(
    server: &Arc<Server>,
    seen: Seen,
    mut hangup: Signal,
    mut terminate: Signal,
    mut interrupt: Signal,
) -> Result<(), String> {
    let config = &server.config;
    let connections = Connections::new(
        config.connections,
        Some(config.connections_per_address),
        config.part(),
    );
    for part in Part::of(&server.config) {
        server
            .events
            .report(&Event::Loaded(&server.files.loaded(part)));
    }
    let events = &server.events;
    if fips::ON {
        events.report(&Event::Fips);
    }
    events.report(&Event::LongCalls(config.long_call_bytes));
    warn_of_exposure(config);

    let (stop, stopped) = watch::channel(false);
    let decisions = start(
        server,
        Side::Main,
        &config.listen,
        Arc::clone(&connections),
        stopped,
    )
    .await?;
    // The other listeners stay open during the shutdown, so that they can report that the
    // server is stopping.
    let (stop_others, others_stopped) = watch::channel(false);
    let mut others = Vec::new();
    for (side, address) in [
        (Side::Admin, &config.admin),
        (Side::Metrics, &config.metrics),
    ] {
        if let Some(address) = address {
            // These listeners have no limit for each address. When all places are taken, a new
            // connection displaces an unrecognized one, or is refused if all are recognized.
            let connections = Connections::new(OTHER_CONNECTIONS, None, config.part());
            others.push(start(server, side, address, connections, others_stopped.clone()).await?);
        }
    }
    tokio::spawn(watch_audit(Arc::clone(server)));
    tokio::spawn(download::watch(Arc::clone(server)));
    tokio::spawn(status::watch(Arc::clone(server)));
    tokio::spawn(saved::watch(Arc::clone(server)));
    if let Some(every) = config.watch_interval {
        tokio::spawn(changes::watch(Arc::clone(server), seen, every));
    }

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                // The reload runs in its own task and logs its own result, so this loop can
                // wait for the next signal.
                tokio::spawn(Arc::clone(server).reload());
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    // From here on, the health check reports that the server isn't ready. The delay gives
    // clients and load balancers time to notice.
    server.is_stopping.store(true, Relaxed);
    server.events.report(&Event::Stops);
    tokio::select! {
        _ = sleep(config.shutdown_delay) => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    let _ = stop.send(true);
    // After the listener has ended, no new connection is accepted.
    let _ = decisions.await;
    if timeout(config.shutdown_timeout, connections.end())
        .await
        .is_err()
    {
        server.events.report(&Event::CutOff {
            connections: connections.running(),
        });
    }
    let _ = stop_others.send(true);
    for other in others {
        let _ = other.await;
    }
    Ok(())
}

/// Starts listening on an address, and logs the address.
async fn start(
    server: &Arc<Server>,
    side: Side,
    address: &Address,
    connections: Arc<Connections>,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String> {
    let cannot = |error| format!("can't listen on {address}: {error}");
    let scheme = if side == Side::Main && server.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let what = match side {
        Side::Main => "decisions",
        Side::Admin => "admin",
        Side::Metrics => "metrics",
    };
    let says = |at: String| server.events.report(&Event::Listens { what, at: &at });
    Ok(match address {
        Address::Tcp(wanted) => {
            let listener = socket::listen(*wanted).map_err(cannot)?;
            // Port 0 asks for any free port, so the address is read back from the listener.
            says(format!(
                "{scheme}://{}",
                listener.local_addr().map_err(cannot)?
            ));
            tokio::spawn(listen::listen(
                Arc::clone(server),
                side,
                listener,
                connections,
                stop,
            ))
        }
        Address::Unix(file) => {
            let mode = match side {
                Side::Main => server.config.socket_mode,
                // The metrics listener can't be a Unix socket.
                Side::Admin | Side::Metrics => server.config.admin_socket_mode,
            };
            let listener = UnixSocket::bind(file, mode).map_err(cannot)?;
            says(address.to_string());
            tokio::spawn(listen::listen(
                Arc::clone(server),
                side,
                listener,
                connections,
                stop,
            ))
        }
    })
}

/// Logs a warning for each risk that the settings leave open.
fn warn_of_exposure(config: &Config) {
    let address = &config.listen;
    if !address.is_local() && !config::asks_who(config) {
        tracing::warn!(%address, "clients aren't authenticated: whoever reaches this can ask for decisions");
    }
    if !address.is_local() && config.tls.is_none() {
        tracing::warn!(%address, "there's no TLS: whoever is on the way can read and change decisions");
    }
    if config.service.is_some() && config.verify_keys.is_empty() {
        tracing::warn!(
            "there's no bundle-verify-key: whoever can change a bundle at the service decides on the policies"
        );
    }
    let has_network = config.network.as_ref();
    if has_network.is_some_and(|network| network.authorities.is_none()) && !tls::has_machine_roots()
    {
        tracing::warn!(
            "the system has no CA certificates: http.send can't use https without network-ca"
        );
    }
    if let Some(address) = config.admin.as_ref().filter(|address| !address.is_local()) {
        tracing::warn!(%address, "admin-listen has no authentication: whoever reaches this can change the policies and the data");
    }
}

/// Asks the server that runs with the same settings for its health, such as for the health
/// check of a container.
fn check_health(config: &Config, health: Health) -> Result<(), String> {
    let address = match config.metrics.as_ref().or(config.admin.as_ref()) {
        Some(address) => address,
        None if config.tls.is_some() => {
            return Err("with TLS, the health check needs metrics-listen or admin-listen".into());
        }
        None => &config.listen,
    };
    let answer = ask_for_health(address).map_err(|error| format!("{address}: {error}"))?;
    let status = answer.strip_prefix("HTTP/1.1 ");
    match (status.and_then(|rest| rest.split(' ').next()), health) {
        // A server that answers is live, whatever the status. A bundle service or audit log
        // receiver that is down is no reason to restart the server.
        (Some(_), Health::Live) | (Some("200"), Health::Ready) => Ok(()),
        (Some(status), Health::Ready) => Err(format!("{address} isn't ready: status {status}")),
        (None, _) => Err(format!("{address} gives no answer")),
    }
}

fn ask_for_health(address: &Address) -> io::Result<String> {
    let most = Duration::from_secs(3);
    match address {
        Address::Unix(path) => {
            let stream = UnixStream::connect(path)?;
            stream.set_read_timeout(Some(most))?;
            stream.set_write_timeout(Some(most))?;
            ask(stream)
        }
        Address::Tcp(address) => {
            let mut address = *address;
            match address.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => address.set_ip(Ipv4Addr::LOCALHOST.into()),
                IpAddr::V6(ip) if ip.is_unspecified() => address.set_ip(Ipv6Addr::LOCALHOST.into()),
                _ => {}
            }
            let stream = TcpStream::connect_timeout(&address, most)?;
            stream.set_read_timeout(Some(most))?;
            stream.set_write_timeout(Some(most))?;
            ask(stream)
        }
    }
}

fn ask(mut stream: impl Read + Write) -> io::Result<String> {
    stream.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(answer)
}
