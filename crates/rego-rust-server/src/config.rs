//! Checks the settings, and refuses settings that can't be used together.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use tracing::Level;

use crate::audit::Source;
use crate::authzen::Authzen;
use crate::log::Format;
use crate::service::Service;
use crate::settings::Given;
use crate::socket::Address;

/// The settings of a running server.
#[derive(Debug)]
pub(crate) struct Config {
    pub folder: Option<PathBuf>,
    /// Policy and data files.
    pub files: Vec<PathBuf>,
    pub bundles: Vec<PathBuf>,
    /// The service that more bundles are downloaded from.
    pub service: Option<Service>,
    /// The IDs and files of the keys that bundles must be signed with. If this is empty,
    /// bundles must not be signed.
    pub verify_keys: Vec<(String, PathBuf)>,
    pub verify_scope: String,
    /// The names in the path of `default-decision`, which starts below `data`.
    pub default_decision: Vec<String>,
    /// `None` if there are no AuthZEN routes.
    pub authzen: Option<Authzen>,
    pub watch_interval: Option<Duration>,
    pub listen: Address,
    pub admin: Option<Address>,
    /// The listener that has only the metrics and the health. Anybody who can reach it
    /// can read them.
    pub metrics: Option<Address>,
    pub socket_mode: u32,
    pub admin_socket_mode: u32,
    /// The host names that requests can have, in addition to addresses and `localhost`.
    pub allowed_hosts: Vec<String>,
    pub tls: Option<TlsFiles>,
    pub tokens: Option<PathBuf>,
    /// Whether `system.authz` gets the bearer token. The server doesn't check the token
    /// itself then.
    pub passes_token: bool,
    /// Whether `system.authz` decides about each request.
    pub is_authorized: bool,
    pub data_writes: bool,
    /// Whether `listen` also has the Policy API.
    pub policy_writes: bool,
    pub query_api: bool,
    pub threads: usize,
    pub queue: usize,
    pub connections: usize,
    pub connections_per_address: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub decision_timeout: Duration,
    pub shutdown_delay: Duration,
    pub shutdown_timeout: Duration,
    pub budget: u64,
    pub evaluation_bytes: u64,
    /// The maximum bytes for the long calls of all clients. The limit applies while
    /// abandoned calls run.
    pub long_call_bytes: u64,
    pub request_bytes: usize,
    pub gzip_request_bytes: usize,
    pub response_bytes: usize,
    pub gzip_response_bytes: usize,
    pub data_bytes: usize,
    /// The maximum bytes of all policies together.
    pub policy_bytes: usize,
    pub buffer_bytes: usize,
    /// `None` if there is no audit log.
    pub audit: Option<Source>,
    /// The names of the settings that were given.
    pub given: String,
    pub runtime: Option<PathBuf>,
    pub network: Option<NetworkSettings>,
    pub log_print: bool,
    pub log_format: Format,
    pub log_level: Level,
    pub log_policy_errors: bool,
}

#[derive(Debug)]
pub(crate) struct TlsFiles {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub client_ca: Option<PathBuf>,
}

/// The hosts and addresses that `http.send` can reach.
#[derive(Debug)]
pub(crate) struct NetworkSettings {
    pub hosts: Vec<String>,
    pub private: Vec<(IpAddr, u8)>,
    pub authorities: Option<PathBuf>,
}

/// What `health-check` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    /// Whether the process answers. If it doesn't, a restart helps.
    Live,
    /// Whether the server can make decisions now.
    Ready,
}

/// What the command line asks for.
#[derive(Debug)]
pub(crate) enum Command {
    Run(Box<Config>),
    CheckHealth(Box<Config>, Health),
    /// Print this text and exit.
    Print(String),
}

fn network(given: &Given) -> Result<Option<NetworkSettings>, String> {
    let texts = |name| given.0.get(name).cloned().unwrap_or_default();
    let (hosts, ranges) = (texts("network-host"), texts("network-private"));
    let authorities = given.path("network-ca");
    if hosts.is_empty() {
        return match ranges.is_empty() && authorities.is_none() {
            true => Ok(None),
            false => Err("network-private and network-ca need a network-host".into()),
        };
    }
    if hosts
        .iter()
        .any(|host| host.is_empty() || host.contains(['/', '*', '@', ' ']))
    {
        return Err(
            "network-host must be a host such as api.example.com or api.example.com:443".into(),
        );
    }
    let range = |text: &String| {
        let (address, length) = text.split_once('/')?;
        let (address, length): (IpAddr, u8) = (address.parse().ok()?, length.parse().ok()?);
        (length <= if address.is_ipv4() { 32 } else { 128 }).then_some((address, length))
    };
    let private: Option<Vec<_>> = ranges.iter().map(range).collect();
    let private = private.ok_or("network-private must be an address range such as 10.1.0.0/16")?;
    Ok(Some(NetworkSettings {
        hosts,
        private,
        authorities,
    }))
}

/// Splits a rule's path, such as `app/allow`, into its names.
fn rule_path(setting: &str, text: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = text
        .trim_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect();
    match names.iter().any(String::is_empty) {
        true => Err(format!(
            "{setting} must be the path of a rule, such as app/allow"
        )),
        false => Ok(names),
    }
}

fn authzen(given: &Given) -> Result<Option<Authzen>, String> {
    match (given.text("authzen-rule"), given.text("authzen-identifier")) {
        (Some(rule), identifier) => {
            Authzen::new(rule_path("authzen-rule", rule)?, identifier).map(Some)
        }
        (None, None) => Ok(None),
        (None, Some(_)) => Err("authzen-identifier needs an authzen-rule".into()),
    }
}

fn audit(given: &Given) -> Result<Option<Source>, String> {
    let format = given.text("audit-log").map(str::to_owned);
    let include = given.0.get("audit-include").cloned().unwrap_or_default();
    let source = match (format, given.path("audit-config")) {
        (Some(format), None) => Source::Stdout(format, include),
        (None, None) if include.is_empty() => return Ok(None),
        (None, None) => return Err("audit-include needs audit-log".into()),
        (None, Some(path)) if include.is_empty() => Source::File(path),
        (_, Some(_)) => {
            return Err(
                "audit-config can't be given with audit-log or audit-include: the file has members \
                 for both"
                    .into(),
            );
        }
    };
    // The file is read when the server starts. A health check doesn't need it.
    if matches!(source, Source::Stdout(..)) {
        source
            .check()
            .map_err(|error| format!("audit-log: {error}"))?;
    }
    Ok(Some(source))
}

/// Returns whether a setting has the value `second`. Its only other valid value is `off`.
fn is_second(given: &Given, name: &str, second: &str) -> Result<bool, String> {
    match given.text(name) {
        Some("off") => Ok(false),
        Some(value) if value == second => Ok(true),
        _ => Err(format!("{name} must be off or {second}")),
    }
}

fn config(given: &Given) -> Result<Config, String> {
    let address = "an IP address and a port, such as 127.0.0.1:8181, or unix: and a path";
    let tls = match (
        given.path("tls-cert"),
        given.path("tls-key"),
        given.path("client-ca"),
    ) {
        (Some(certificate), Some(key), client_ca) => Some(TlsFiles {
            certificate,
            key,
            client_ca,
        }),
        (None, None, None) => None,
        _ => {
            return Err(
                "tls-cert and tls-key must be given together, and client-ca only with them".into(),
            );
        }
    };
    let threads = match given.text("threads") {
        Some(_) => given.number("threads")?,
        // Each thread can take much memory, so there are more than 4 only if the setting
        // says so.
        None => std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4),
    };
    let evaluation_bytes = given.number("evaluation-bytes")? as u64;
    let config = Config {
        folder: given.path("policies"),
        files: given.many("policy"),
        bundles: given.many("bundle"),
        service: Service::read(given)?,
        verify_keys: given
            .pairs("bundle-verify-key")?
            .into_iter()
            .map(|(id, path)| (id, path.into()))
            .collect(),
        verify_scope: given.text("bundle-verify-scope").unwrap_or_default().into(),
        default_decision: rule_path(
            "default-decision",
            given.text("default-decision").unwrap_or_default(),
        )?,
        authzen: authzen(given)?,
        watch_interval: match given.path("watch-interval") {
            Some(_) => Some(given.seconds("watch-interval")?),
            None => None,
        },
        listen: given
            .read("listen", address)?
            .ok_or("listen has no value")?,
        admin: given.read("admin-listen", address)?,
        metrics: given
            .read(
                "metrics-listen",
                "an IP address and a port, such as 127.0.0.1:8383",
            )?
            .map(Address::Tcp),
        socket_mode: given.mode("socket-mode")?,
        admin_socket_mode: given.mode("admin-socket-mode")?,
        allowed_hosts: given.hosts("allowed-host")?,
        tls,
        tokens: given.path("tokens"),
        passes_token: is_second(given, "authentication", "token")?,
        is_authorized: is_second(given, "authorization", "basic")?,
        data_writes: given.is_on("data-writes"),
        policy_writes: given.is_on("policy-writes"),
        query_api: is_second(given, "query-api", "on")?,
        threads,
        queue: given.number("queue")?,
        connections: given.number("connections")?,
        connections_per_address: match given.text("connections-per-address") {
            Some(_) => given.number("connections-per-address")?,
            None => (given.number("connections")? / 2).max(1),
        },
        header_timeout: given.seconds("header-timeout")?,
        body_timeout: given.seconds("body-timeout")?,
        decision_timeout: given.seconds("decision-timeout")?,
        shutdown_delay: given.seconds("shutdown-delay")?,
        shutdown_timeout: given.seconds("shutdown-timeout")?,
        budget: given.number("budget")? as u64,
        evaluation_bytes,
        long_call_bytes: match given.text("long-call-bytes") {
            Some(_) => given.number("long-call-bytes")? as u64,
            // A call needs at most three times `evaluation-bytes`: once for a copy of its
            // text, and twice for its result, which can take twice what is counted. So
            // each thread can leave its largest call behind, and a quarter of this limit
            // is still free.
            None => evaluation_bytes.saturating_mul((threads as u64).saturating_mul(4)),
        },
        request_bytes: given.number("request-bytes")?,
        gzip_request_bytes: given.number("gzip-request-bytes")?,
        response_bytes: given.number("response-bytes")?,
        gzip_response_bytes: given.number("gzip-response-bytes")?,
        data_bytes: given.number("data-bytes")?,
        policy_bytes: given.number("policy-bytes")?,
        buffer_bytes: given.number("buffer-bytes")?,
        audit: audit(given)?,
        given: names(given),
        runtime: given.path("runtime"),
        network: network(given)?,
        log_print: given.is_on("log-print"),
        log_format: match given.text("log-format") {
            Some("text") => Format::Text,
            Some("json") => Format::Json,
            _ => return Err("log-format must be text or json".into()),
        },
        log_level: match given.text("log-level") {
            Some("error") => Level::ERROR,
            Some("warn") => Level::WARN,
            Some("info") => Level::INFO,
            Some("debug") => Level::DEBUG,
            _ => return Err("log-level must be error, warn, info, or debug".into()),
        },
        log_policy_errors: given.is_on("log-policy-errors"),
    };
    if !config.verify_scope.is_empty() && config.verify_keys.is_empty() {
        return Err("bundle-verify-scope needs a bundle-verify-key".into());
    }
    check_access(&config)?;
    check_exposure(&config, given)?;
    check_effect(&config, given)?;
    // The limits of a semaphore are higher, and no machine needs more threads.
    if config.threads > 1024 || config.queue > 1 << 20 || config.connections > 1 << 20 {
        return Err(
            "threads must be at most 1024, and queue and connections at most 1048576".into(),
        );
    }
    let largest = config
        .request_bytes
        .max(config.gzip_request_bytes)
        .max(config.response_bytes);
    if config.buffer_bytes < largest.saturating_mul(4) || config.buffer_bytes > 1 << 40 {
        return Err("buffer-bytes must be at least four times request-bytes, gzip-request-bytes, and response-bytes".into());
    }
    // The engine doesn't read more than this.
    if config.policy_bytes > 16 << 20 {
        return Err("policy-bytes must be at most 16777216".into());
    }
    let listeners = [
        ("listen", Some(&config.listen)),
        ("admin-listen", config.admin.as_ref()),
        ("metrics-listen", config.metrics.as_ref()),
    ];
    let any_port =
        |address: &Address| matches!(address, Address::Tcp(address) if address.port() == 0);
    for (at, (name, address)) in listeners.iter().enumerate() {
        let is_same = |(_, other): &&(&str, _)| address.is_some() && other == address;
        if let Some((other, _)) = listeners[..at].iter().find(is_same)
            && !address.is_some_and(any_port)
        {
            return Err(format!("{name} must differ from {other}"));
        }
    }
    Ok(config)
}

impl Config {
    /// Returns the divisor for one client's part of the connections and of the memory: 2
    /// means a half, and so on. A client that uses a certificate on some connections and
    /// a token on others has two names, and so two parts. The divisor is 3 then, so that
    /// something is left for others.
    pub fn part(&self) -> usize {
        let tls = self.tls.as_ref();
        let has_ca = tls.is_some_and(|files| files.client_ca.is_some());
        if has_ca && self.tokens.is_some() {
            3
        } else {
            2
        }
    }
}

/// Returns whether the server checks who a client is or what the client may do.
pub(crate) fn asks_who(config: &Config) -> bool {
    let has_ca = config
        .tls
        .as_ref()
        .is_some_and(|files| files.client_ca.is_some());
    config.tokens.is_some() || has_ca || config.is_authorized
}

fn check_access(config: &Config) -> Result<(), String> {
    if config.passes_token && !config.is_authorized {
        return Err(
            "authentication = token needs authorization = basic, or nobody checks the token".into(),
        );
    }
    if config.passes_token && config.tokens.is_some() {
        return Err("authentication = token and tokens can't be given together".into());
    }
    for (is_on, name) in [
        (config.data_writes, "data-writes"),
        (config.policy_writes, "policy-writes"),
    ] {
        if is_on && !config.listen.is_local() && !asks_who(config) {
            return Err(format!(
                "other machines can reach listen, so {name} needs tokens, client-ca, or authorization"
            ));
        }
    }
    Ok(())
}

/// The settings that decide who has access, what clients can do, and what the server can
/// reach and reveal. They come first in the audit log, which cuts long lists.
const FIRST: [&str; 26] = [
    "insecure-listen",
    "insecure-admin-listen",
    "insecure-bundle-service",
    "tokens",
    "client-ca",
    "tls-cert",
    "authentication",
    "authorization",
    "authzen-rule",
    "policy-writes",
    "data-writes",
    "query-api",
    "runtime",
    "network-host",
    "network-private",
    "bundle-service",
    "bundle-verify-key",
    "bundle-persist",
    "listen",
    "admin-listen",
    "metrics-listen",
    "allowed-host",
    "log-policy-errors",
    "log-print",
    "audit-config",
    "audit-include",
];

/// Returns the names of the settings that were given, without those that are `false`.
fn names(given: &Given) -> String {
    let is_on = |name: &&&str| given.is_given(name);
    let first = FIRST.iter().filter(is_on);
    let others = given.0.keys().filter(|name| !FIRST.contains(name));
    let names: Vec<&str> = first.chain(others.filter(is_on)).copied().collect();
    names.join(" ")
}

/// Checks that the main and the admin listener are protected if other machines can reach
/// them, or that a setting explicitly allows them without protection.
fn check_exposure(config: &Config, given: &Given) -> Result<(), String> {
    if !config.listen.is_local() && config.tls.is_none() {
        if config.tokens.is_some() || config.passes_token {
            return Err("tokens need TLS, or whoever is on the way can read them: give tls-cert and tls-key, \
                        or listen on a loopback address or a Unix socket"
                .into());
        }
        if !given.is_on("insecure-listen") {
            return Err(format!(
                "other machines can reach {}, so tls-cert and tls-key are required, or insecure-listen",
                config.listen
            ));
        }
    }
    match &config.admin {
        Some(address) if !address.is_local() && !given.is_on("insecure-admin-listen") => {
            Err(format!(
                "other machines can reach {address}, and admin-listen has no authentication, so insecure-admin-listen \
             is required"
            ))
        }
        _ => Ok(()),
    }
}

/// Refuses a setting that has no effect together with the others. Whoever sets it expects
/// an effect.
fn check_effect(config: &Config, given: &Given) -> Result<(), String> {
    let is_unix = |address: Option<&Address>| matches!(address, Some(Address::Unix(_)));
    let is_exposed = |address: Option<&Address>| address.is_some_and(|one| !one.is_local());
    let (listen, admin) = (Some(&config.listen), config.admin.as_ref());
    let has_tcp =
        !is_unix(listen) || (admin.is_some() && !is_unix(admin)) || config.metrics.is_some();
    let has_bundle = !config.bundles.is_empty() || config.service.is_some();
    for (name, has_effect, needs) in [
        ("socket-mode", is_unix(listen), "listen with a Unix socket"),
        (
            "admin-socket-mode",
            is_unix(admin),
            "admin-listen with a Unix socket",
        ),
        (
            "connections-per-address",
            !is_unix(listen),
            "listen with an IP address",
        ),
        ("allowed-host", has_tcp, "an IP address to listen on"),
        ("bundle-verify-key", has_bundle, "a bundle"),
        (
            "insecure-listen",
            is_exposed(listen) && config.tls.is_none(),
            "a listen address that other machines reach, without TLS",
        ),
        (
            "insecure-admin-listen",
            is_exposed(admin),
            "an admin-listen address that other machines reach",
        ),
    ] {
        if given.is_given(name) && !has_effect {
            return Err(format!("{name} has no effect: it needs {needs}"));
        }
    }
    if config.connections_per_address > config.connections {
        return Err("connections-per-address is more than connections".into());
    }
    Ok(())
}

/// Reads the settings from the command line, the environment, and the file.
pub(crate) fn read(
    arguments: impl Iterator<Item = OsString>,
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Command, String> {
    let mut own = Given::from_environment(variables)?;
    if let Some(text) = own.read_arguments(arguments)? {
        return Ok(Command::Print(text));
    }
    let mut given = match own.path("config") {
        None => Given::default(),
        Some(path) => std::fs::read_to_string(&path)
            .map_err(|error| error.to_string())
            .and_then(|text| Given::from_file(&text))
            .map_err(|error| format!("{path:?}: {error}"))?,
    };
    given.0.extend(own.0);
    let config = Box::new(config(&given)?);
    match given.text("health-check") {
        None => {}
        Some("live") => return Ok(Command::CheckHealth(config, Health::Live)),
        Some("ready") => return Ok(Command::CheckHealth(config, Health::Ready)),
        Some(_) => return Err("health-check must be live or ready".into()),
    }
    let has_files =
        config.folder.is_some() || !config.files.is_empty() || !config.bundles.is_empty();
    if !has_files && config.service.is_none() {
        return Err(
            "no policies: give --policies <folder>, --policy <file>, --bundle <file>, or --bundle-service <url>"
                .into(),
        );
    }
    Ok(Command::Run(config))
}

#[cfg(test)]
mod tests;
