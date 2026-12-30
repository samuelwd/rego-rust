//! The settings of the audit log. They come from the file of `--audit-config`, or from
//! the options for standard output. `docs/audit-log.md` describes the members.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Display};
use std::fs::File;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use audit_log::{
    AuditLog, Catalog, Destination, Elasticsearch, Endpoint, Format, HashKey, LogFile, OnFull,
    Privacy, Service, Splunk, Spool, StartError, Sync, Syslog,
};
use serde::{Deserialize, Deserializer};

use crate::hosts::is_local;
use crate::{files, tls};

/// Defines a JSON object whose members are all optional. An unknown member, a duplicate
/// member, or a member that is `null` is an error.
macro_rules! object {
    ($(#[$note:meta])* $name:ident { $($member:ident: $type:ty,)* }) => {
        $(#[$note])*
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct $name {
            $(#[serde(deserialize_with = "given")] $member: Option<$type>,)*
        }

        impl $name {
            /// Returns the first member that was set but not used.
            fn left(&self) -> Option<&'static str> {
                $(if self.$member.is_some() {
                    return Some(stringify!($member));
                })*
                None
            }
        }
    };
}

fn given<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

object!(Whole {
    destinations: Vec<Given>,
    include: Vec<String>,
    mask: Vec<String>,
    hash: Vec<String>,
    hash_key: PathBuf,
    attributes: Vec<Attribute>,
    labels: BTreeMap<String, String>,
    instance: String,
    record_bytes: usize,
    text_bytes: usize,
    queue_records: usize,
    queue_bytes: usize,
});

object!(
    /// A destination, with the members of every type of destination.
    Given {
        r#type: String,
        name: String,
        format: String,
        on_full: String,
        queue_records: usize,
        queue_bytes: usize,
        path: PathBuf,
        rotate_bytes: u64,
        rotate_seconds: u64,
        keep: usize,
        sync_seconds: u64,
        chain: bool,
        spool: PathBuf,
        spool_bytes: u64,
        batch_records: usize,
        batch_bytes: usize,
        timeout_seconds: u64,
        refused_records: PathBuf,
        refused_bytes: u64,
        url: String,
        token: PathBuf,
        ca: PathBuf,
        cert: PathBuf,
        cert_key: PathBuf,
        header_files: BTreeMap<String, PathBuf>,
        insecure: bool,
        lines: bool,
        index: String,
        source: String,
        source_type: String,
        data_stream: String,
        address: String,
        facility: u8,
        message_bytes: usize,
        server_name: String,
    }
);

/// An attribute whose values are recorded, for a server whose requests have attributes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attribute {
    pub category: String,
    pub id: String,
}

/// What the server needs to know about a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    pub name: String,
    pub stops: bool,
    /// The number of records that can wait in memory. `None` if there is a spool, which
    /// has room for more.
    pub queue: Option<usize>,
    /// The number of bytes that can wait in memory. `None` if there is a spool.
    pub bytes: Option<usize>,
}

/// The settings of a log that isn't started yet.
pub(crate) struct Settings {
    destinations: Vec<Destination>,
    pub lines: Vec<Line>,
    /// The number of events that can wait to become records.
    pub queue: usize,
    pub queue_bytes: usize,
    /// The paths of the values that are included, masked, or hashed.
    paths: Vec<String>,
    privacy: Privacy,
    pub attributes: Vec<Attribute>,
    pub labels: BTreeMap<String, String>,
    pub instance: Option<String>,
    record_bytes: usize,
    pub text_bytes: usize,
}

const MIB: u64 = 1 << 20;
const MOST_LABELS: usize = 16;

impl Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("lines", &self.lines)
            .finish_non_exhaustive()
    }
}

/// Returns the format with this name. On standard output, OPA adds a few members to each
/// event.
fn format(name: &str, is_stdout: bool) -> Result<Format, String> {
    Ok(match name {
        "json" => Format::Json,
        "opa" if is_stdout => Format::OpaConsole,
        "opa" => Format::Opa,
        "ocsf" => Format::Ocsf,
        "ecs" => Format::Ecs,
        "cef" => Format::Cef,
        "leef" => Format::Leef,
        _ => return Err("the format must be json, opa, ocsf, ecs, cef, or leef".into()),
    })
}

/// Returns the given number or the default, or an error if it's out of range. The crate
/// would silently use the nearest number that it allows.
fn number<T: Copy + PartialOrd + Display>(
    name: &str,
    given: Option<T>,
    default: T,
    range: RangeInclusive<T>,
) -> Result<T, String> {
    let number = given.unwrap_or(default);
    if range.contains(&number) {
        return Ok(number);
    }
    let (least, most) = (range.start(), range.end());
    Err(format!("{name} must be from {least} to {most}"))
}

/// Returns an error if a file can't be read now. Otherwise a wrong name would only show
/// when the first record is sent.
fn readable(name: &str, path: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    if let Some(path) = &path {
        let is_file = File::open(path).and_then(|file| Ok(file.metadata()?.is_file()));
        match is_file {
            Ok(true) => {}
            Ok(false) => return Err(format!("{name}: {path:?} isn't a file")),
            Err(error) => return Err(format!("{name}: {path:?}: {error}")),
        }
    }
    Ok(path)
}

/// Removes the name or value from an error about an unknown member or a wrong type,
/// because it can be a secret in the wrong place. The error still ends with the line and
/// column.
fn without_value(error: &str) -> String {
    match error.rsplit_once(", expected ") {
        Some((start, expected)) if start.starts_with("invalid ") => {
            format!("a value is wrong: expected {expected}")
        }
        Some((start, expected)) if start.starts_with("unknown field") => {
            format!("the name of a member is wrong: expected {expected}")
        }
        _ => error.to_owned(),
    }
}

/// Does the same as [`readable`] for a file with a secret. If there is no such file, the
/// error doesn't quote the name, because somebody may have set the secret itself instead
/// of a file name.
fn secret(name: &str, path: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    if let Some(path) = &path {
        files::check_secret(path).map_err(|error| format!("{name}: {error}"))?;
    }
    readable(name, path)
}

/// Returns an error if no CA file is set and the system has no CA certificates, because
/// then the receiver's certificate can't be checked. This doesn't read the file.
fn check_roots(ca: Option<&PathBuf>) -> Result<(), String> {
    match ca.is_some() || tls::has_machine_roots() {
        true => Ok(()),
        false => Err("the system has no CA certificates: set ca".into()),
    }
}

impl Given {
    fn number<T: Copy + PartialOrd + Display>(
        name: &str,
        member: &mut Option<T>,
        default: T,
        range: RangeInclusive<T>,
    ) -> Result<T, String> {
        number(name, member.take(), default, range)
    }

    /// Returns `cert` and `cert_key`. If one of them is set, the other must be too.
    fn identity(&mut self) -> Result<Option<(PathBuf, PathBuf)>, String> {
        let (cert, key) = (self.cert.take(), self.cert_key.take());
        match (readable("cert", cert)?, secret("cert_key", key)?) {
            (Some(cert), Some(key)) => Ok(Some((cert, key))),
            (None, None) => Ok(None),
            _ => Err("cert and cert_key go together".into()),
        }
    }

    /// Returns the address of an HTTP receiver. `token` is left out, because its use
    /// depends on the receiver.
    fn endpoint(&mut self) -> Result<Endpoint, String> {
        let url = self.url.take().ok_or("url is missing")?;
        // The error doesn't quote the URL, because it may contain a password.
        let wrong = "url must be such as https://logs.example.com/path, without a user";
        let (scheme, rest) = url.split_once("://").ok_or(wrong)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(wrong.into());
        }
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
            _ => authority,
        };
        let is_insecure = self.insecure.take().unwrap_or(false);
        match scheme {
            "https" if is_insecure => return Err("insecure is for an http URL".into()),
            "https" => {}
            "http" if is_insecure || is_local(host) => {}
            "http" => {
                return Err("whoever is on the way can read what goes to an http URL: \
                            use https, or set insecure to true"
                    .into());
            }
            _ => return Err(wrong.into()),
        }
        if scheme == "https" {
            check_roots(self.ca.as_ref())?;
        }
        let mut endpoint = Endpoint::new(url);
        if is_insecure {
            endpoint = endpoint.plain_http();
        }
        if let Some(ca) = readable("ca", self.ca.take())? {
            endpoint = endpoint.ca_file(ca);
        }
        if let Some((cert, key)) = self.identity()? {
            endpoint = endpoint.client_certificate(cert, key);
        }
        for (name, file) in self.header_files.take().unwrap_or_default() {
            if let Some(file) = secret("header_files", Some(file))? {
                endpoint = endpoint.header_file(&name, file);
            }
        }
        Ok(endpoint)
    }

    /// Returns the same address, with `token` as a bearer token.
    fn with_bearer(&mut self) -> Result<Endpoint, String> {
        let endpoint = self.endpoint()?;
        Ok(match secret("token", self.token.take())? {
            Some(token) => endpoint.bearer_file(token),
            None => endpoint,
        })
    }

    fn syslog(&mut self) -> Result<Syslog, String> {
        let wrong = "address must be tls://<host>:<port>, tcp://<host>:<port>, or unix:<path>";
        let address = self.address.take().ok_or("address is missing")?;
        let is_insecure = self.insecure.take().unwrap_or(false);
        // Returns the host if the address has a host and a port.
        let host = |address: &str| {
            let (host, port) = address.rsplit_once(':')?;
            (!host.is_empty() && port.parse::<u16>().is_ok()).then(|| host.to_owned())
        };
        let mut syslog = if let Some(path) = address.strip_prefix("unix:") {
            if path.is_empty() || is_insecure {
                return Err(wrong.into());
            }
            Syslog::unix(path)
        } else if let Some(address) = address.strip_prefix("tls://") {
            host(address).ok_or(wrong)?;
            if is_insecure {
                return Err("insecure is for a tcp address".into());
            }
            check_roots(self.ca.as_ref())?;
            let mut syslog = Syslog::tls(address);
            if let Some(ca) = readable("ca", self.ca.take())? {
                syslog = syslog.ca_file(ca);
            }
            if let Some((cert, key)) = self.identity()? {
                syslog = syslog.client_certificate(cert, key);
            }
            match self.server_name.take() {
                Some(name) => syslog.server_name(name),
                None => syslog,
            }
        } else if let Some(address) = address.strip_prefix("tcp://") {
            if !is_local(&host(address).ok_or(wrong)?) && !is_insecure {
                return Err(
                    "whoever is on the way can read what goes to a tcp address: \
                            use tls, or set insecure to true"
                        .into(),
                );
            }
            Syslog::tcp(address)
        } else {
            return Err(wrong.into());
        };
        syslog = syslog.facility(Self::number("facility", &mut self.facility, 13, 0..=23)?);
        let bytes = &mut self.message_bytes;
        Ok(syslog.longest_message(Self::number("message_bytes", bytes, 8000, 2048..=2 << 20)?))
    }

    fn sync(&mut self) -> Result<Sync, String> {
        let seconds = Self::number("sync_seconds", &mut self.sync_seconds, 1, 0..=3600)?;
        Ok(match seconds {
            0 => Sync::Always,
            seconds => Sync::Every(Duration::from_secs(seconds)),
        })
    }

    fn file(&mut self) -> Result<LogFile, String> {
        let mut file = LogFile::new(self.path.take().ok_or("path is missing")?);
        let bytes = &mut self.rotate_bytes;
        let most = 1 << 50;
        file = file.rotate_at(Self::number(
            "rotate_bytes",
            bytes,
            100 * MIB,
            64 << 10..=most,
        )?);
        if self.rotate_seconds.is_some() {
            let range = 1..=u32::MAX.into();
            let seconds = Self::number("rotate_seconds", &mut self.rotate_seconds, 1, range)?;
            file = file.rotate_after(Duration::from_secs(seconds));
        }
        if let Some(keep) = self.keep.take() {
            file = file.keep(keep);
        }
        file = file.sync(self.sync()?);
        Ok(match self.chain.take() {
            Some(true) => file.chain(),
            _ => file,
        })
    }

    /// Adds the settings that all receivers outside this process have.
    fn remote(&mut self, mut destination: Destination) -> Result<Destination, String> {
        if let Some(folder) = self.spool.take() {
            let range = MIB..=1 << 50;
            let bytes = Self::number("spool_bytes", &mut self.spool_bytes, 256 * MIB, range)?;
            let spool = Spool::new(folder).size(bytes).sync(self.sync()?);
            destination = destination.spool(spool);
        }
        let records = Self::number("batch_records", &mut self.batch_records, 500, 1..=100_000)?;
        let range = 1..=64 << 20;
        let bytes = Self::number("batch_bytes", &mut self.batch_bytes, 1 << 20, range)?;
        destination = destination.batch(records, bytes);
        let seconds = &mut self.timeout_seconds;
        let seconds = Self::number("timeout_seconds", seconds, 10, 1..=3600)?;
        destination = destination.timeout(Duration::from_secs(seconds));
        if let Some(path) = self.refused_records.take() {
            let range = 1..=1 << 50;
            let bytes = Self::number("refused_bytes", &mut self.refused_bytes, 100 * MIB, range)?;
            destination = destination.refused_records(path, bytes);
        }
        Ok(destination)
    }

    fn splunk(&mut self) -> Result<Splunk, String> {
        let token = secret("token", self.token.take())?.ok_or("token is missing")?;
        let mut splunk = Splunk::new(self.endpoint()?, token);
        if let Some(index) = self.index.take() {
            splunk = splunk.index(index);
        }
        if let Some(source) = self.source.take() {
            splunk = splunk.source(source);
        }
        Ok(match self.source_type.take() {
            Some(source_type) => splunk.source_type(source_type),
            None => splunk,
        })
    }

    fn elasticsearch(&mut self) -> Result<Elasticsearch, String> {
        let mut elasticsearch = Elasticsearch::new(self.endpoint()?);
        if let Some(token) = secret("token", self.token.take())? {
            elasticsearch = elasticsearch.api_key_file(token);
        }
        Ok(match self.data_stream.take() {
            Some(name) => elasticsearch.data_stream(name),
            None => elasticsearch,
        })
    }

    /// Returns the destination, and what the server needs to know about it.
    fn made(mut self) -> Result<(Destination, Line), String> {
        let kind = self.r#type.take().ok_or("type is missing")?;
        let has_spool = self.spool.is_some();
        let (mut made, is_remote) = match kind.as_str() {
            "stdout" => (Destination::stdout(), false),
            "file" => (Destination::file(self.file()?), false),
            "opa" => (Destination::opa(self.with_bearer()?), true),
            "http" => match self.lines.take() {
                Some(true) => (Destination::http_lines(self.with_bearer()?), true),
                _ => (Destination::http(self.with_bearer()?), true),
            },
            "otlp" => (Destination::otlp(self.with_bearer()?), true),
            "splunk" => (Destination::splunk(self.splunk()?), true),
            "elasticsearch" => (Destination::elasticsearch(self.elasticsearch()?), true),
            "syslog" => (Destination::syslog(self.syslog()?), true),
            _ => {
                return Err(
                    "type must be stdout, file, syslog, opa, http, otlp, splunk, \
                            or elasticsearch"
                        .into(),
                );
            }
        };
        if is_remote {
            made = self.remote(made)?;
        }
        if let Some(name) = self.format.take() {
            made = made.format(format(&name, kind == "stdout")?);
        }
        let stops = match self.on_full.take().as_deref() {
            None | Some("drop") => false,
            Some("stop") => true,
            Some(_) => return Err("on_full must be drop or stop".into()),
        };
        if stops {
            made = made.on_full(OnFull::Stop);
        }
        let records = &mut self.queue_records;
        let queue = Self::number("queue_records", records, 8192, 1..=1 << 20)?;
        let range = 1 << 10..=1 << 30;
        let bytes = Self::number("queue_bytes", &mut self.queue_bytes, 32 << 20, range)?;
        let name = self.name.take().unwrap_or(kind);
        let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
        if !(1..=100).contains(&name.len()) || !name.bytes().all(is_plain) {
            return Err("name must have 1 to 100 of A-Z a-z 0-9 - . _".into());
        }
        if let Some(member) = self.left() {
            return Err(match member {
                "spool_bytes" | "sync_seconds" if is_remote => format!("{member} needs a spool"),
                "refused_bytes" if is_remote => "refused_bytes needs refused_records".into(),
                _ => format!("{member} isn't for this type or address"),
            });
        }
        let line = Line {
            name: name.clone(),
            stops,
            queue: (!has_spool).then_some(queue),
            bytes: (!has_spool).then_some(bytes),
        };
        Ok((made.name(name).queue(queue, bytes), line))
    }
}

impl Settings {
    /// Returns the settings for only standard output, with a format and the paths of the
    /// values to include.
    pub fn stdout(format: &str, include: Vec<String>) -> Result<Self, String> {
        Self::of(Whole {
            destinations: Some(vec![Given {
                r#type: Some("stdout".into()),
                format: Some(format.into()),
                ..Given::default()
            }]),
            include: Some(include),
            ..Whole::default()
        })
    }

    /// Reads the settings from the text of a file.
    pub fn read(text: &str) -> Result<Self, String> {
        Self::of(serde_json::from_str(text).map_err(|error| without_value(&error.to_string()))?)
    }

    fn of(mut whole: Whole) -> Result<Self, String> {
        let (mut destinations, mut lines) = (Vec::new(), Vec::<Line>::new());
        for (given, number) in whole
            .destinations
            .take()
            .unwrap_or_default()
            .into_iter()
            .zip(1..)
        {
            let (one, line) = given
                .made()
                .map_err(|error| format!("destination {number}: {error}"))?;
            if lines.iter().any(|other| other.name == line.name) {
                return Err(format!(
                    "destination {number}: another one has the name {}, so give this one a name",
                    line.name
                ));
            }
            destinations.push(one);
            lines.push(line);
        }
        if lines.is_empty() {
            return Err("destinations is missing or empty".into());
        }
        let mut privacy = Privacy::new();
        let mut paths = Vec::new();
        for path in whole.include.take().unwrap_or_default() {
            privacy = privacy
                .allow(&path)
                .map_err(|error| format!("include: {error}"))?;
            paths.push(path);
        }
        for path in whole.mask.take().unwrap_or_default() {
            privacy = privacy
                .mask(&path)
                .map_err(|error| format!("mask: {error}"))?;
            paths.push(path);
        }
        let hashed = whole.hash.take().unwrap_or_default();
        let has_hash = !hashed.is_empty();
        for path in hashed {
            privacy = privacy
                .hash(&path)
                .map_err(|error| format!("hash: {error}"))?;
            paths.push(path);
        }
        if let Some(path) = whole.hash_key.take() {
            if !has_hash {
                return Err("hash_key has no effect: it needs hash".into());
            }
            files::check_secret(&path).map_err(|error| format!("hash_key: {error}"))?;
            let key = HashKey::from_file(&path);
            let key = key.map_err(|error| format!("hash_key: {path:?}: {error}"))?;
            privacy = privacy.hash_key(key);
        }
        let labels = whole.labels.take().unwrap_or_default();
        if labels.len() > MOST_LABELS {
            return Err(format!("labels has more than {MOST_LABELS} members"));
        }
        let queue = number(
            "queue_records",
            whole.queue_records.take(),
            8192,
            1..=1 << 20,
        )?;
        let range = 64 << 10..=1 << 32;
        let queue_bytes = number("queue_bytes", whole.queue_bytes.take(), 32 << 20, range)?;
        let range = 4 << 10..=1 << 20;
        let record_bytes = number("record_bytes", whole.record_bytes.take(), 64 << 10, range)?;
        let text_bytes = number("text_bytes", whole.text_bytes.take(), 1024, 1..=64 << 10)?;
        let (attributes, instance) = (whole.attributes.take(), whole.instance.take());
        debug_assert_eq!(whole.left(), None, "a member without a use");
        Ok(Settings {
            destinations,
            lines,
            queue,
            queue_bytes,
            paths,
            privacy,
            attributes: attributes.unwrap_or_default(),
            labels,
            instance,
            record_bytes,
            text_bytes,
        })
    }

    /// Returns whether records may have a value at `place`, such as `/decision/input`, or
    /// below it. If not, the server doesn't need to provide the value.
    pub fn wants(&self, place: &str) -> bool {
        let is_in = |inner: &str, outer: &str| {
            let rest = inner.strip_prefix(outer);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        self.paths.iter().any(|path| {
            // A `*` stands for any name, so such a path always counts, without a closer
            // check.
            path.contains('*') || is_in(path, place) || is_in(place, path)
        })
    }

    /// Opens the destinations. `instance` is the name of this process.
    pub fn start(
        self,
        service: Service,
        catalog: Catalog,
        instance: String,
    ) -> Result<AuditLog, StartError> {
        let mut service = service.instance(instance);
        for (name, value) in self.labels {
            service = service.label(name, value);
        }
        let mut builder = AuditLog::builder(service)
            .catalog(catalog)
            .privacy(self.privacy)
            .queue(self.queue, self.queue_bytes)
            .longest_record(self.record_bytes)
            .longest_text(self.text_bytes);
        for destination in self.destinations {
            builder = builder.to(destination);
        }
        builder.start()
    }
}

#[cfg(test)]
mod tests;
