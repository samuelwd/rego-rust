//! The service that bundles are downloaded from, as the settings have it.

use std::path::PathBuf;
use std::time::Duration;

use hyper::Uri;

use crate::hosts::is_local;
use crate::settings::Given;

/// How many bundles there can be.
const MOST_BUNDLES: usize = 32;

#[derive(Debug)]
pub(crate) struct Service {
    pub is_https: bool,
    /// A name or an address, without the brackets of an IPv6 address.
    pub host: String,
    pub port: u16,
    /// Host and port as the settings have them.
    pub authority: String,
    /// Whether it must be on this machine, as there's no TLS.
    pub is_local: bool,
    /// The name of each bundle, and the path and query of its URL.
    pub bundles: Vec<(String, String)>,
    /// The path that takes the status, if it's to be sent.
    pub status: Option<String>,
    pub token: Option<PathBuf>,
    pub authorities: Option<PathBuf>,
    /// The files with the client certificate and its key.
    pub certificate: Option<(PathBuf, PathBuf)>,
    pub interval: Duration,
    /// For one download.
    pub time: Duration,
    /// The size of a compressed bundle.
    pub most: usize,
    /// The folder for a copy of each.
    pub persist: Option<PathBuf>,
}

/// Settings that mean nothing without a service.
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
        // The URL isn't quoted: somebody may have put a password there.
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
        // `Uri` drops a fragment without a word.
        if authority.as_str().contains('@') || url.contains(['?', '#']) {
            return Err(wrong.into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = match authority.port_u16() {
            Some(port) => port,
            // Something that isn't a port.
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

/// The names of the bundles, and their paths below that of the service.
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
