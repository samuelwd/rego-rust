//! The settings by name: the table of all settings, and the values that the command line,
//! the environment, and a settings file give them.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

/// The prefix of the environment variable of each setting.
const PREFIX: &str = "REGO_SERVER_";

pub(crate) enum Kind {
    One,
    /// Can be repeated, also in the settings file. The environment variable is a list
    /// separated by `:`.
    Many,
    /// Like `Many`, but separated by `,`, for values that can contain a port.
    List,
    /// Has no value on the command line, and `true` or `false` elsewhere.
    Switch,
}

pub(crate) struct Setting {
    pub name: &'static str,
    pub kind: Kind,
    pub value: &'static str,
    pub default: &'static str,
    pub help: &'static str,
}

const fn one(
    name: &'static str,
    value: &'static str,
    default: &'static str,
    help: &'static str,
) -> Setting {
    Setting {
        name,
        kind: Kind::One,
        value,
        default,
        help,
    }
}

const fn many(name: &'static str, value: &'static str, help: &'static str) -> Setting {
    Setting {
        name,
        kind: Kind::Many,
        value,
        default: "",
        help,
    }
}

const fn list(name: &'static str, value: &'static str, help: &'static str) -> Setting {
    Setting {
        name,
        kind: Kind::List,
        value,
        default: "",
        help,
    }
}

const fn switch(name: &'static str, help: &'static str) -> Setting {
    Setting {
        name,
        kind: Kind::Switch,
        value: "",
        default: "",
        help,
    }
}

pub(crate) const SETTINGS: &[Setting] = &[
    one(
        "config",
        "<file>",
        "",
        "File with settings, a line for each: listen = 127.0.0.1:8181",
    ),
    one(
        "policies",
        "<folder>",
        "",
        "Folder of policies (*.rego) and data (*.json, *.yaml, *.yml)",
    ),
    many("policy", "<file>", "Policy or data file; can be repeated"),
    many(
        "bundle",
        "<file>",
        "Bundle: a .tar.gz file or a folder; can be repeated",
    ),
    one(
        "bundle-service",
        "<url>",
        "",
        "HTTPS service to download bundles from",
    ),
    switch(
        "insecure-bundle-service",
        "Allow a bundle service on another machine without TLS",
    ),
    list(
        "bundle-download",
        "<name>=<path>",
        "Bundle to download, and its path below the URL of the service; can be repeated",
    ),
    switch(
        "bundle-status",
        "Send OPA's status event to /status below the URL of the bundle service",
    ),
    one(
        "bundle-token",
        "<file>",
        "",
        "Bearer token for the bundle service",
    ),
    one(
        "bundle-ca",
        "<file>",
        "",
        "CA certificates for the bundle service, PEM; those of the system if not set",
    ),
    one(
        "bundle-cert",
        "<file>",
        "",
        "Client certificate for the bundle service, PEM",
    ),
    one("bundle-cert-key", "<file>", "", "Its private key, PEM"),
    one(
        "bundle-interval",
        "<seconds>",
        "60",
        "Time between two looks for a new bundle, and up to half of it more",
    ),
    one("bundle-timeout", "<seconds>", "60", "Time for one download"),
    one(
        "bundle-download-bytes",
        "<bytes>",
        "67108864",
        "Limit for a compressed bundle",
    ),
    one(
        "bundle-persist",
        "<folder>",
        "",
        "Save each downloaded bundle here, for a start while the service doesn't respond",
    ),
    list(
        "bundle-verify-key",
        "<id>=<file>",
        "Public key or certificate, PEM. With one, each bundle must be signed; can be repeated",
    ),
    one(
        "bundle-verify-scope",
        "<text>",
        "",
        "Scope that the signatures of bundles must have; none if not set",
    ),
    one(
        "default-decision",
        "<path>",
        "system/main",
        "Rule that POST / asks for",
    ),
    one(
        "authzen-rule",
        "<path>",
        "",
        "Rule that answers AuthZEN requests, such as app/allow; no AuthZEN routes if not set",
    ),
    one(
        "authzen-identifier",
        "<url>",
        "",
        "URL that AuthZEN clients use for this server, for its AuthZEN metadata; none if not set",
    ),
    one(
        "watch-interval",
        "<seconds>",
        "",
        "Time between looks for changed files, to reload them; off if not set",
    ),
    one(
        "listen",
        "<address>",
        "127.0.0.1:8181",
        "Address for decisions: <IP address>:<port> or unix:<path>",
    ),
    switch(
        "insecure-listen",
        "Let other machines reach listen without TLS",
    ),
    one(
        "admin-listen",
        "<address>",
        "",
        "Address for changes of data, reload, metrics, and health; off if not set",
    ),
    one(
        "metrics-listen",
        "<IP address>:<port>",
        "",
        "Address for metrics and health alone, without authentication; off if not set",
    ),
    switch(
        "insecure-admin-listen",
        "Let other machines reach admin-listen, which has no authentication",
    ),
    one(
        "socket-mode",
        "<octal>",
        "600",
        "File mode of the Unix socket for decisions",
    ),
    one(
        "admin-socket-mode",
        "<octal>",
        "600",
        "File mode of the Unix socket for admin",
    ),
    many(
        "allowed-host",
        "<name>",
        "Host name that requests can have; can be repeated",
    ),
    one(
        "tls-cert",
        "<file>",
        "",
        "Certificate chain of the server, PEM",
    ),
    one("tls-key", "<file>", "", "Private key of the server, PEM"),
    one("client-ca", "<file>", "", "CA certificates of clients, PEM"),
    one(
        "tokens",
        "<file>",
        "",
        "Bearer tokens of clients: a name and a token on each line",
    ),
    one(
        "authentication",
        "<scheme>",
        "off",
        "token passes the bearer token to system.authz as input.identity",
    ),
    one(
        "authorization",
        "<scheme>",
        "off",
        "basic asks the rule data.system.authz.allow about each request",
    ),
    switch(
        "policy-writes",
        "Let clients of listen read and change the policies. Those of admin-listen can in any case",
    ),
    switch(
        "data-writes",
        "Let clients of listen change data. Those of admin-listen can in any case",
    ),
    one(
        "query-api",
        "<state>",
        "off",
        "off, or on to answer /v1/query, which evaluates any query that a client sends",
    ),
    one(
        "threads",
        "<number>",
        "",
        "Requests evaluated at once; the number of cores if not set, and at most 4",
    ),
    one(
        "queue",
        "<number>",
        "256",
        "Requests that wait for a thread; more get status 503",
    ),
    one("connections", "<number>", "256", "Open connections"),
    one(
        "connections-per-address",
        "<number>",
        "",
        "Open connections of one client address; half of connections if not set",
    ),
    one(
        "header-timeout",
        "<seconds>",
        "30",
        "Time to receive the next request's headers, or finish a TLS handshake",
    ),
    one(
        "body-timeout",
        "<seconds>",
        "10",
        "Time to receive a request body, and to send a response",
    ),
    one(
        "decision-timeout",
        "<seconds>",
        "5",
        "Time to evaluate a request",
    ),
    one(
        "shutdown-delay",
        "<seconds>",
        "0",
        "Time after SIGTERM in which new connections are still accepted",
    ),
    one(
        "shutdown-timeout",
        "<seconds>",
        "5",
        "Time to finish open requests after that",
    ),
    one(
        "budget",
        "<steps>",
        "100000000",
        "Evaluation steps per request",
    ),
    one(
        "evaluation-bytes",
        "<bytes>",
        "67108864",
        "Memory for the values that one evaluation makes",
    ),
    one(
        "long-call-bytes",
        "<bytes>",
        "",
        "Memory for all long calls while some still run after their evaluation was cancelled; 4 x threads x evaluation-bytes if not set",
    ),
    one(
        "request-bytes",
        "<bytes>",
        "4194304",
        "Size of a request body",
    ),
    one(
        "gzip-request-bytes",
        "<bytes>",
        "8388608",
        "Size of a compressed request body after it's unpacked",
    ),
    one(
        "response-bytes",
        "<bytes>",
        "4194304",
        "Size of a result as JSON, or with pretty of the whole response, before it's compressed",
    ),
    one(
        "data-bytes",
        "<bytes>",
        "268435456",
        "Memory that all data can take, from files and after a change",
    ),
    one(
        "policy-bytes",
        "<bytes>",
        "1048576",
        "Size of all policies together, from files, bundles, and uploads",
    ),
    one(
        "gzip-response-bytes",
        "<bytes>",
        "1024",
        "Smallest response that is compressed for clients that accept gzip",
    ),
    one(
        "buffer-bytes",
        "<bytes>",
        "67108864",
        "Request and response bodies held at once; more requests get status 503",
    ),
    one(
        "audit-log",
        "<format>",
        "",
        "Write a record of each decision to standard output: json, opa, ocsf, ecs, cef, or leef",
    ),
    list(
        "audit-include",
        "<path>",
        "Value that these records have too, such as /decision/input/user; can be repeated",
    ),
    one(
        "audit-config",
        "<file>",
        "",
        "JSON file with the destinations of the audit log, in place of the two above",
    ),
    one(
        "runtime",
        "<file>",
        "",
        "JSON file with the object that opa.runtime returns",
    ),
    list(
        "network-host",
        "<host>",
        "Host that http.send can reach; can be repeated",
    ),
    list(
        "network-private",
        "<range>",
        "Private address range for those hosts, such as 10.1.0.0/16; can be repeated",
    ),
    one(
        "network-ca",
        "<file>",
        "",
        "CA certificates that http.send trusts instead of the system's, PEM",
    ),
    switch("log-print", "Log what policies print"),
    one(
        "log-format",
        "<format>",
        "text",
        "Lines of the log: text or json",
    ),
    one(
        "log-level",
        "<level>",
        "info",
        "Least important lines in the log: error, warn, info, or debug",
    ),
    switch(
        "log-policy-errors",
        "Log the text of load errors, which can quote a policy",
    ),
    one(
        "health-check",
        "<what>",
        "",
        "Ask the running server if it's live or ready, and exit with 0 or 1",
    ),
];

pub(crate) fn variable(name: &str) -> String {
    format!("{PREFIX}{}", name.to_uppercase().replace('-', "_"))
}

fn help() -> String {
    let mut text = String::from(
        "rego-rust-server: Rego decisions over HTTP, on the paths of OPA's REST API\n\n\
         Usage: rego-rust-server --policies <folder> [options]\n\n\
         Each option has an environment variable: REGO_SERVER_LISTEN for --listen.\n\
         The command line takes precedence over it, and it over the file of --config.\n\nOptions:\n",
    );
    for one in SETTINGS {
        let _ = write!(text, "  --{} {}\n      {}", one.name, one.value, one.help);
        if !one.default.is_empty() {
            let _ = write!(text, " [default: {}]", one.default);
        }
        text.push('\n');
    }
    text.push_str("  --version\n  --help\n");
    text
}

/// Returns whether a name can be used in a path, a log, and a metric without escaping.
fn is_plain(name: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
    (1..=100).contains(&name.len()) && name.bytes().all(is_plain)
}

/// The values of the settings that are given.
#[derive(Default)]
pub(crate) struct Given(pub BTreeMap<&'static str, Vec<String>>);

impl Given {
    pub fn from_environment(
        variables: impl Iterator<Item = (OsString, OsString)>,
    ) -> Result<Self, String> {
        let mut given = Given::default();
        for (name, value) in variables {
            let Some(name) = name.to_str().filter(|name| name.starts_with(PREFIX)) else {
                continue;
            };
            let Some(one) = SETTINGS.iter().find(|one| variable(one.name) == name) else {
                // Kubernetes sets these for a service named `rego-server`.
                let rest = &name[PREFIX.len()..];
                if rest.starts_with("SERVICE_") || rest == "PORT" || rest.starts_with("PORT_") {
                    continue;
                }
                return Err(format!("unknown environment variable {name}"));
            };
            let value = value
                .into_string()
                .map_err(|_| format!("{name} isn't valid UTF-8"))?;
            let values: Vec<String> = match one.kind {
                Kind::Many => value.split(':').map(str::to_owned).collect(),
                Kind::List => value.split(',').map(str::to_owned).collect(),
                Kind::Switch if value != "true" && value != "false" => {
                    return Err(format!("{name} must be true or false"));
                }
                _ => vec![value],
            };
            // An empty `REGO_SERVER_TOKENS` would otherwise start a server that requires
            // no tokens.
            if values.iter().any(|value| value.trim().is_empty()) {
                return Err(format!(
                    "{name} is empty, or has an empty value: remove it, or give it a value"
                ));
            }
            given.0.insert(one.name, values);
        }
        Ok(given)
    }

    /// Reads the text of a settings file. An error includes the line number but not the
    /// line, because the line may contain a secret.
    pub fn from_file(text: &str) -> Result<Self, String> {
        let mut given = Given::default();
        for (line, number) in text.lines().map(str::trim).zip(1..) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let wrong = |what: &str| format!("line {number}: {what}");
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| wrong("a line must be <name> = <value>"))?;
            let (name, value) = (name.trim(), value.trim());
            let one = SETTINGS
                .iter()
                .find(|one| one.name == name && !["config", "health-check"].contains(&name));
            let one = one.ok_or_else(|| wrong("there's no such setting"))?;
            if matches!(one.kind, Kind::Switch) && value != "true" && value != "false" {
                return Err(wrong("the value must be true or false"));
            }
            if value.is_empty() {
                return Err(wrong("the value is empty"));
            }
            let values = given.0.entry(one.name).or_default();
            if !values.is_empty() && !matches!(one.kind, Kind::Many | Kind::List) {
                return Err(wrong("the setting is given twice"));
            }
            values.push(value.into());
        }
        Ok(given)
    }

    pub fn read_arguments(
        &mut self,
        arguments: impl Iterator<Item = OsString>,
    ) -> Result<Option<String>, String> {
        let mut found: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        let mut arguments = arguments.map(|argument| {
            argument
                .into_string()
                .map_err(|_| "an argument isn't valid UTF-8".to_owned())
        });
        while let Some(argument) = arguments.next().transpose()? {
            match argument.as_str() {
                "--help" | "-h" => return Ok(Some(help())),
                "--version" | "-V" => {
                    return Ok(Some(
                        concat!("rego-rust-server ", env!("CARGO_PKG_VERSION"), "\n").into(),
                    ));
                }
                _ => {}
            }
            // The errors here and below don't quote a value, because it may be a
            // misplaced secret.
            let written = argument
                .strip_prefix("--")
                .ok_or("there's a value without an option; --help lists all options")?;
            let (name, attached) = match written.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (written, None),
            };
            let one = SETTINGS
                .iter()
                .find(|one| one.name == name)
                .ok_or_else(|| format!("unknown option --{name}; --help lists all options"))?;
            let value = match (&one.kind, attached) {
                (Kind::Switch, None) => String::from("true"),
                (Kind::Switch, Some(_)) => return Err(format!("--{name} takes no value")),
                (_, Some(value)) => value,
                (_, None) => arguments
                    .next()
                    .transpose()?
                    .ok_or_else(|| format!("--{name} needs a value"))?,
            };
            if value.trim().is_empty() {
                return Err(format!("--{name} is empty"));
            }
            let values = found.entry(one.name).or_default();
            if !values.is_empty() && !matches!(one.kind, Kind::Many | Kind::List) {
                return Err(format!("--{name} is given twice"));
            }
            values.push(value);
        }
        self.0.extend(found);
        Ok(None)
    }

    pub fn many(&self, name: &str) -> Vec<PathBuf> {
        self.0
            .get(name)
            .into_iter()
            .flatten()
            .map(PathBuf::from)
            .collect()
    }

    pub fn is_on(&self, name: &str) -> bool {
        self.0
            .get(name)
            .is_some_and(|values| values.iter().any(|value| value == "true"))
    }

    /// Returns the values of a setting with the form `<name>=<value>`. A repeated name is
    /// an error.
    pub fn pairs(&self, name: &str) -> Result<Vec<(String, String)>, String> {
        let mut pairs = Vec::<(String, String)>::new();
        for text in self.0.get(name).into_iter().flatten() {
            let (own, value) = text
                .split_once('=')
                .filter(|(own, value)| is_plain(own) && !value.is_empty())
                .ok_or_else(|| {
                    format!("{name} must be <name>=<value>, and the name of A-Z a-z 0-9 - . _")
                })?;
            if pairs.iter().any(|(other, _)| other == own) {
                return Err(format!("{name} has the name {own} twice"));
            }
            pairs.push((own.into(), value.into()));
        }
        Ok(pairs)
    }

    /// Returns the first value of a setting, or its default from the table. An empty
    /// default counts as no value.
    pub fn text(&self, name: &str) -> Option<&str> {
        let given = self
            .0
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str);
        let default = || {
            SETTINGS
                .iter()
                .find(|one| one.name == name)
                .map(|one| one.default)
        };
        given.or_else(default).filter(|value| !value.is_empty())
    }

    /// Returns whether a setting has a value other than `false`, which turns a switch
    /// off.
    pub fn is_given(&self, name: &str) -> bool {
        self.0.get(name).is_some_and(|values| *values != ["false"])
    }

    pub fn path(&self, name: &str) -> Option<PathBuf> {
        self.text(name).map(PathBuf::from)
    }

    pub fn read<T: FromStr>(&self, name: &str, what: &str) -> Result<Option<T>, String> {
        self.text(name)
            .map(|text| {
                text.parse()
                    .map_err(|_| format!("{name} must be {what}, not {text:?}"))
            })
            .transpose()
    }

    pub fn number(&self, name: &str) -> Result<usize, String> {
        let number = self
            .read(name, "a number")?
            .ok_or_else(|| format!("{name} has no value"))?;
        if number == 0 && !["queue", "shutdown-delay", "gzip-response-bytes"].contains(&name) {
            Err(format!("{name} must be at least 1"))
        } else {
            Ok(number)
        }
    }

    pub fn seconds(&self, name: &str) -> Result<Duration, String> {
        let seconds = self.number(name)?;
        // A longer time could overflow the clock.
        match u32::try_from(seconds) {
            Ok(seconds) => Ok(Duration::from_secs(seconds.into())),
            Err(_) => Err(format!("{name} is too long")),
        }
    }

    pub fn mode(&self, name: &str) -> Result<u32, String> {
        match self.text(name).map(|mode| u32::from_str_radix(mode, 8)) {
            Some(Ok(mode)) if mode <= 0o777 => Ok(mode),
            _ => Err(format!("{name} must be a file mode such as 660")),
        }
    }

    /// Returns host names as they appear in a `Host` header, without a port.
    pub fn hosts(&self, name: &str) -> Result<Vec<String>, String> {
        let hosts = self.0.get(name).cloned().unwrap_or_default();
        let is_name = |host: &String| {
            host.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
        };
        match hosts.iter().find(|host| !is_name(host)) {
            Some(wrong) => Err(format!(
                "{name} must be a host name without a port, not {wrong:?}"
            )),
            None => Ok(hosts),
        }
    }
}
