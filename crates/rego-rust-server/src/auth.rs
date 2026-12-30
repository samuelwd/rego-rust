//! Who sent a request: a client with a certificate, which the TLS handshake has
//! checked, or a client with a bearer token (RFC 6750). The admin listener asks
//! for neither.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{Digest, SHA256, digest};
use hyper::HeaderMap;
use hyper::header::AUTHORIZATION;
use rustls::pki_types::CertificateDer;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use x509_cert::ext::pkix::ExtendedKeyUsage;

use crate::files;
use crate::load::Failure;
use crate::texts::hex;

/// An authenticated client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Client {
    /// The subject of the client's certificate, or the certificate's hash if
    /// the subject is empty.
    Certificate(Arc<str>),
    /// The name of the client's token in the token file.
    Token(Arc<str>),
}

impl Client {
    /// Names a certificate by its subject (RFC 4514). If the subject is empty,
    /// as in a certificate that has only alternative names, the name is the
    /// certificate's SHA-256 hash.
    fn of_certificate(certificate: &CertificateDer<'_>, read: &Certificate) -> Self {
        let mut name = read.tbs_certificate().subject().to_string();
        if name.is_empty() {
            name = format!("sha256:{}", hex(digest(&SHA256, certificate).as_ref()));
        }
        Client::Certificate(name.into())
    }
}

impl Client {
    pub fn name(&self) -> &str {
        match self {
            Client::Certificate(name) | Client::Token(name) => name,
        }
    }
}

/// Returns the unchecked token of a request, for a policy to check. As in OPA,
/// the scheme must be written exactly as `Bearer`.
pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    value
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

impl fmt::Display for Client {
    /// The name is quoted, because the subject of a certificate can have any
    /// character.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Client::Certificate(subject) => write!(f, "certificate {subject:?}"),
            Client::Token(name) => write!(f, "token {name:?}"),
        }
    }
}

/// Returns the current time in seconds since 1970, or `None` if the clock is
/// set to an earlier time.
pub(crate) fn seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// What a handshake found in a client certificate. The connection can last
/// longer than the certificate is valid.
#[derive(Debug, Clone)]
pub(crate) struct Certified {
    pub client: Client,
    /// The last second in which the client's certificate and the others that it
    /// sent are all valid. Others that had expired before the handshake don't
    /// count.
    until: u64,
    /// The version of the client CA certificates that the chain was checked
    /// with. It increases when they change.
    authority: u64,
}

impl Certified {
    /// Reads the certificates that a client sent, starting with its own. The
    /// handshake that accepted them began at `start`.
    pub fn read(
        chain: &[CertificateDer<'_>],
        authority: u64,
        start: u64,
    ) -> Result<Self, &'static str> {
        let read = |certificate: &CertificateDer<'_>| {
            Certificate::from_der(certificate).map_err(|_| "a client certificate can't be read")
        };
        let (own, others) = chain.split_first().ok_or("there's no client certificate")?;
        let certificate = read(own)?;
        // The verifier accepts a certificate that has no extended key usage,
        // but this server doesn't.
        let usage = certificate
            .tbs_certificate()
            .get_extension::<ExtendedKeyUsage>()
            .ok()
            .flatten();
        if !usage.is_some_and(|(_, usage)| usage.0.contains(&ID_KP_CLIENT_AUTH)) {
            return Err("the client certificate isn't for client authentication");
        }
        let end = |certificate: &Certificate| {
            certificate
                .tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration()
                .as_secs()
        };
        let mut until = end(&certificate);
        for other in others {
            // A certificate that had already expired isn't part of the chain
            // that the verifier accepted.
            until = Some(end(&read(other)?))
                .filter(|end| *end >= start)
                .map_or(until, |end| until.min(end));
        }
        Ok(Certified {
            client: Client::of_certificate(own, &certificate),
            until,
            authority,
        })
    }

    /// Returns whether the certificates are still valid, and the client CA is
    /// still the one that they were checked with.
    pub fn holds(&self, authority: u64) -> bool {
        self.authority == authority && seconds().is_some_and(|now| now <= self.until)
    }
}

/// The minimum number of characters of a token. That is 128 bits if the token
/// is random and hexadecimal.
const SHORTEST: usize = 32;
const LARGEST_FILE: usize = 1 << 20;

/// The valid tokens. Only their hashes are kept.
pub(crate) struct Tokens(Vec<(Arc<str>, Digest)>);

impl Tokens {
    pub fn read(path: &Path) -> Result<Self, Failure> {
        Tokens::of(&files::read_secret("tokens", path, LARGEST_FILE)?, path)
    }

    /// Reads a text with a name and a token on each line. Errors never quote
    /// the text.
    pub fn of(text: &str, path: &Path) -> Result<Self, Failure> {
        let mut tokens: Vec<(Arc<str>, Digest)> = Vec::new();
        for (line, number) in text.lines().zip(1..) {
            let wrong = |what: &str| Failure::of(path, format_args!("line {number}: {what}"));
            let mut words = line.split_whitespace();
            let Some(name) = words.next().filter(|word| !word.starts_with('#')) else {
                continue;
            };
            let (Some(token), None) = (words.next(), words.next()) else {
                return Err(wrong("a line must have a name and a token"));
            };
            if token.len() < SHORTEST {
                return Err(wrong("the token is shorter than 32 characters"));
            }
            // The characters that a token in `Authorization` can have
            // (RFC 6750, section 2.1).
            if !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
            {
                return Err(wrong(
                    "the token has a character other than A-Z a-z 0-9 - . _ ~ + / =",
                ));
            }
            let hash = digest(&SHA256, token.as_bytes());
            if tokens
                .iter()
                .any(|(_, other)| other.as_ref() == hash.as_ref())
            {
                return Err(wrong("the token is there twice"));
            }
            tokens.push((name.into(), hash));
        }
        if tokens.is_empty() {
            Err(Failure::of(path, "there's no token in it"))
        } else {
            Ok(Tokens(tokens))
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    fn client(&self, token: &[u8]) -> Option<Client> {
        let hash = digest(&SHA256, token);
        let mut found = None;
        // Every hash is compared completely, also after a match, so the time
        // doesn't reveal which token matched or how much of a hash was the
        // same.
        for (name, own) in &self.0 {
            if verify_slices_are_equal(own.as_ref(), hash.as_ref()).is_ok() {
                found = Some(name);
            }
        }
        found.map(|name| Client::Token(Arc::clone(name)))
    }

    /// Returns the client of a request, or `None` if the client isn't
    /// authenticated. A client with a certificate needs no token, but if it
    /// sends one, the token must be valid.
    pub fn authenticate(
        &self,
        headers: &HeaderMap,
        certificate: Option<&Client>,
    ) -> Option<Client> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        match (values.next(), values.next()) {
            (None, _) => certificate.cloned(),
            (Some(value), None) => {
                let (scheme, token) = value.as_bytes().split_at_checked(b"Bearer ".len())?;
                if scheme.eq_ignore_ascii_case(b"Bearer ") {
                    self.client(token.trim_ascii())
                } else {
                    None
                }
            }
            (Some(_), Some(_)) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, KeyPair};

    use super::*;

    /// Returns a certificate for client authentication that expires in this
    /// many seconds.
    fn ends_in(seconds: i64) -> CertificateDer<'static> {
        let now = SystemTime::now();
        let time = Duration::from_secs(seconds.unsigned_abs());
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_after = if seconds < 0 { now - time } else { now + time }.into();
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .clone()
    }

    #[test]
    fn the_first_certificate_to_end_counts() {
        let now = seconds().unwrap();
        let until = |ends: &[i64]| {
            let chain: Vec<_> = ends.iter().map(|end| ends_in(*end)).collect();
            Certified::read(&chain, 1, now)
                .unwrap()
                .until
                .saturating_sub(now)
        };
        for (ends, first) in [
            (&[1000][..], 1000),
            (&[1000, 500, 800], 500),
            (&[1000, 2000], 1000),
            (&[1000, -9], 1000),
        ] {
            assert!(
                (first..first + 5).contains(&until(ends)),
                "{ends:?}: {}",
                until(ends)
            );
        }
        // The client's own certificate counts even if it has expired.
        assert_eq!(until(&[-9, 1000]), 0);
        let one = Certified::read(&[ends_in(1000)], 1, now).unwrap();
        assert!(one.holds(1) && !one.holds(2));
        assert!(!Certified::read(&[ends_in(-9)], 1, now).unwrap().holds(1));
        assert!(Certified::read(&[ends_in(1000), b"none"[..].into()], 1, now).is_err());
        assert!(Certified::read(&[], 1, now).is_err());
    }
}
