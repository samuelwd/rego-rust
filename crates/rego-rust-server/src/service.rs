//! The settings of the service that bundles are downloaded from.

use std::path::PathBuf;
use std::time::Duration;

use hyper::Uri;

use crate::hosts::is_local;
use crate::settings::Given;

/// The largest number of bundles to download.
const MOST_BUNDLES: usize = 32;

#[derive(Debug)]
pub(crate) struct Service {
    pub is_https: bool,
    /// A host name or IP address. An IPv6 address has no brackets here.
    pub host: String,
    pub port: u16,
    /// The host and port as written in the settings.
    pub authority: String,
    /// Whether the host must resolve to this machine, because the connection
    /// has no TLS.
    pub is_local: bool,
    /// The name of each bundle, and the path and query of its URL.
    pub bundles: Vec<(String, String)>,
    /// The path that status events are sent to, or `None` if they aren't sent.
    pub status: Option<String>,
    pub token: Option<PathBuf>,
    pub authorities: Option<PathBuf>,
    /// The files with the client certificate and its key.
    pub certificate: Option<(PathBuf, PathBuf)>,
    pub interval: Duration,
    /// The time limit for one download.
    pub time: Duration,
    /// The largest size of a compressed bundle in bytes.
    pub most: usize,
    /// The folder for copies of the bundles, if they are saved.
    pub persist: Option<PathBuf>,
}

/// Settings that are refused if there's no `bundle-service`.
const OF_SERVICE: [&str; 11] = [
    "insecure-bundle-service",
    "bundle-download",
    "bundle-status",
    "bundle-token",
    "bundle-ca",
    "bundle-cert",
    "bundle-cert-key",
    "bundle-interval",
    "bundle-timeout",
    "bundle-download-bytes",
    "bundle-persist",
];

impl Service {
    pub fn read(given: &Given) -> Result<Option<Self>, String> {
        let Some(url) = given.path("bundle-service") else {
            return match OF_SERVICE.iter().find(|name| given.is_given(name)) {
                Some(name) => Err(format!("{name} needs a bundle-service")),
                None => Ok(None),
            };
        };
        // The error doesn't quote the URL, because it may contain a password.
        let wrong = "bundle-service must be a URL such as https://bundles.example.com/opa, \
                     without a user, a query, or a fragment";
        let url = url.to_str().ok_or(wrong)?;
        let uri: Uri = url.parse().map_err(|_| wrong)?;
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return Err(wrong.into());
        };
        let is_https = match scheme {
            "https" => true,
            "http" => false,
            _ => return Err(wrong.into()),
        };
        // `Uri` silently drops a fragment.
        if authority.as_str().contains('@') || url.contains(['?', '#']) {
            return Err(wrong.into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = match authority.port_u16() {
            Some(port) => port,
            // The authority has something after the host that isn't a valid
            // port.
            None if authority.as_str() != authority.host() => return Err(wrong.into()),
            None if is_https => 443,
            None => 80,
        };
        if host.is_empty() || port == 0 {
            return Err(wrong.into());
        }
        let is_insecure = given.is_on("insecure-bundle-service");
        let is_loopback = is_local(&host);
        let token = given.path("bundle-token");
        if !is_https && !is_loopback {
            if token.is_some() {
                return Err("bundle-token needs a bundle-service with https, or whoever is on the way can read it".into());
            }
            if !is_insecure {
                return Err("bundle-service has no TLS, so whoever is on the way can change the policies: use https, \
                            or set insecure-bundle-service"
                    .into());
            }
        }
        if is_insecure && (is_https || is_loopback) {
            return Err(
                "insecure-bundle-service has no effect: it's for http to another machine".into(),
            );
        }
        let authorities = given.path("bundle-ca");
        let certificate = match (given.path("bundle-cert"), given.path("bundle-cert-key")) {
            (Some(certificate), Some(key)) => Some((certificate, key)),
            (None, None) => None,
            _ => return Err("bundle-cert and bundle-cert-key must be given together".into()),
        };
        if !is_https && (authorities.is_some() || certificate.is_some()) {
            return Err("bundle-ca and bundle-cert need a bundle-service with https".into());
        }
        Ok(Some(Service {
            is_https,
            host,
            port,
            authority: authority.to_string(),
            is_local: !is_https && !is_insecure,
            bundles: bundles(given, uri.path())?,
            status: given
                .is_on("bundle-status")
                .then(|| format!("{}/status", uri.path().trim_end_matches('/'))),
            token,
            authorities,
            certificate,
            interval: given.seconds("bundle-interval")?,
            time: given.seconds("bundle-timeout")?,
            most: given.number("bundle-download-bytes")?,
            persist: given.path("bundle-persist"),
        }))
    }
}

/// Returns the names of the bundles, and their paths appended to the path of
/// the service.
fn bundles(given: &Given, base: &str) -> Result<Vec<(String, String)>, String> {
    let mut bundles = given.pairs("bundle-download")?;
    if bundles.is_empty() {
        return Err("bundle-service needs a bundle-download".into());
    }
    if bundles.len() > MOST_BUNDLES {
        return Err(format!(
            "there can be {MOST_BUNDLES} of bundle-download at most"
        ));
    }
    for (name, path) in &mut bundles {
        let whole = format!(
            "{}/{}",
            base.trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        if path.contains('#') || whole.parse::<Uri>().is_err() {
            return Err(format!("the path of the bundle {name} can't be in a URL"));
        }
        *path = whole;
    }
    Ok(bundles)
}
