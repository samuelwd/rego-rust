//! Checks the signatures of bundles: `.signatures.json` has a JSON Web Token that
//! lists the hash of each file.

use std::collections::BTreeMap;
use std::path::Path;

use aws_lc_rs::digest::{Algorithm, Context, SHA256, SHA384, SHA512, digest};
use aws_lc_rs::signature::{self as lc, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rego_rust::{Value, json, parse_yaml};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::bundle::add_text;
use crate::config::Config;
use crate::files;
use crate::load::Failure;
use crate::texts::{cut, hex};

/// The largest file with a key.
const LARGEST_KEY: usize = 64 << 10;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// An algorithm of a token (RFC 7518, section 3.1), and what checks it.
type Scheme = (&'static str, &'static dyn VerificationAlgorithm);

/// The algorithms that go with a public key, and its bits. HMAC is none of them:
/// whoever can check that can sign with it. An RSA key has 2048 bits at least.
fn schemes_of(pem: &str) -> Option<(Vec<Scheme>, Vec<u8>)> {
    let key = if let Ok(der) = CertificateDer::from_pem_slice(pem.as_bytes()) {
        let certificate = Certificate::from_der(&der).ok()?;
        certificate
            .tbs_certificate()
            .subject_public_key_info()
            .clone()
    } else {
        let der = SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes()).ok()?;
        SubjectPublicKeyInfoOwned::from_der(&der).ok()?
    };
    let bits = key.subject_public_key.as_bytes()?.to_vec();
    let algorithm = key.algorithm;
    let curve = algorithm
        .parameters
        .and_then(|curve| curve.decode_as().ok());
    let schemes: Vec<Scheme> = match (algorithm.oid, curve) {
        (RSA, _) => vec![
            ("RS256", &lc::RSA_PKCS1_2048_8192_SHA256),
            ("RS384", &lc::RSA_PKCS1_2048_8192_SHA384),
            ("RS512", &lc::RSA_PKCS1_2048_8192_SHA512),
            ("PS256", &lc::RSA_PSS_2048_8192_SHA256),
            ("PS384", &lc::RSA_PSS_2048_8192_SHA384),
            ("PS512", &lc::RSA_PSS_2048_8192_SHA512),
        ],
        (EC, Some(P256)) => vec![("ES256", &lc::ECDSA_P256_SHA256_FIXED)],
        (EC, Some(P384)) => vec![("ES384", &lc::ECDSA_P384_SHA384_FIXED)],
        (EC, Some(P521)) => vec![("ES512", &lc::ECDSA_P521_SHA512_FIXED)],
        (ED25519, _) => vec![("EdDSA", &lc::ED25519)],
        _ => return None,
    };
    Some((schemes, bits))
}

/// The algorithms of the hashes of files.
const HASHES: [(&str, &Algorithm); 3] = [
    ("SHA-256", &SHA256),
    ("SHA-384", &SHA384),
    ("SHA-512", &SHA512),
];

/// A public key, and the algorithms that go with its kind.
struct Key {
    id: String,
    bits: Vec<u8>,
    schemes: Vec<Scheme>,
}

/// The keys that bundles must be signed with.
pub(crate) struct Keys {
    keys: Vec<Key>,
    scope: String,
}

/// A text from a bundle as an error shows it: quoted, and not too long.
pub(crate) fn shown(text: &str) -> String {
    format!("{:?}", cut(text, 100))
}

/// What the token has of the signer, and nobody has checked before the signature.
fn text_member<'v>(value: &'v Value, name: &str) -> Result<Option<&'v str>, String> {
    let member = value.get_str(name).filter(|member| !member.is_null());
    let text = member.map(|member| {
        member
            .as_str()
            .ok_or_else(|| format!("the token's {name} isn't a string"))
    });
    Ok(text.transpose()?.filter(|text| !text.is_empty()))
}

/// A time of the token in seconds since 1970.
fn time_member(value: &Value, name: &str) -> Result<Option<f64>, String> {
    let time = value.get_str(name).map(|time| {
        // A string would be quoted.
        let time = json::to_json(time).parse::<f64>().ok();
        time.filter(|time| time.is_finite())
            .ok_or_else(|| format!("the token's {name} isn't a time"))
    });
    time.transpose()
}

impl Keys {
    /// Reads the keys of the settings, if they have any. What they're made of is added
    /// to the hash.
    pub fn read(config: &Config, hash: &mut Context) -> Result<Option<Self>, Failure> {
        if config.verify_keys.is_empty() {
            return Ok(None);
        }
        add_text(hash, &config.verify_scope);
        let mut files = Vec::new();
        for (id, path) in &config.verify_keys {
            let pem = files::read(path, LARGEST_KEY)?;
            add_text(hash, id);
            add_text(hash, &pem);
            files.push((id.clone(), path.as_path(), pem));
        }
        Keys::new(files, config.verify_scope.clone()).map(Some)
    }

    /// Takes IDs, files, and their contents.
    pub fn new(files: Vec<(String, &Path, String)>, scope: String) -> Result<Self, Failure> {
        let key = |(id, path, pem): (String, &Path, String)| {
            let what = "not a public key or certificate in PEM (RSA, EC, or Ed25519)";
            let (schemes, bits) = schemes_of(&pem).ok_or_else(|| Failure::of(path, what))?;
            Ok(Key { id, bits, schemes })
        };
        let keys = files.into_iter().map(key).collect::<Result<_, _>>()?;
        Ok(Keys { keys, scope })
    }

    /// Checks the token of a `.signatures.json`, and gives the files that it lists.
    pub fn verify(&self, text: &str, now: u64) -> Result<Listed, String> {
        let value = json::parse(text).map_err(|_| "not valid JSON")?;
        // `opa build` names OPA's own way to sign, and `opa sign` names none.
        let plugin = value.get_str("plugin");
        if plugin.is_some_and(|name| !["", "_default"].iter().any(|own| *name == (*own).into())) {
            return Err("signatures of a plugin aren't supported".into());
        }
        let tokens = value.get_str("signatures").and_then(Value::items);
        let Some([token]) = tokens else {
            return Err("there must be one signature".into());
        };
        let token = token.as_str().ok_or("the signature isn't a string")?;
        let no_token = "the signature isn't a JSON Web Token";
        let (signed, signature) = token.rsplit_once('.').ok_or(no_token)?;
        let (header, payload) = signed.split_once('.').ok_or(no_token)?;
        let decoded = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| no_token);
        let object = |part: &str| {
            let text = String::from_utf8(decoded(part)?).map_err(|_| no_token)?;
            let value = json::parse(&text).map_err(|_| no_token)?;
            value.entries().is_some().then_some(value).ok_or(no_token)
        };
        let (header, payload) = (&object(header)?, &object(payload)?);
        let signature = decoded(signature)?;
        // It names what a reader must know to understand the token.
        if header.get_str("crit").is_some() {
            return Err("the token has a crit header, which isn't supported".into());
        }
        let id = match text_member(header, "kid")? {
            Some(id) => Some(id),
            None => text_member(payload, "keyid")?,
        };
        let key = match (id, self.keys.as_slice()) {
            (Some(id), keys) => keys
                .iter()
                .find(|key| key.id == id)
                .ok_or_else(|| format!("there's no bundle-verify-key {}", shown(id)))?,
            (None, [key]) => key,
            (None, _) => return Err("the token doesn't say with which key it's signed".into()),
        };
        let name = text_member(header, "alg")?.unwrap_or_default();
        let scheme = key.schemes.iter().find(|(own, _)| *own == name);
        let (_, algorithm) =
            scheme.ok_or_else(|| format!("the algorithm {} isn't one for the key", shown(name)))?;
        UnparsedPublicKey::new(*algorithm, &key.bits)
            .verify(signed.as_bytes(), &signature)
            .map_err(|_| format!("the signature isn't one of the key {:?}", key.id))?;

        // From here on, it's what the signer wrote.
        let now = now as f64;
        if time_member(payload, "exp")?.is_some_and(|end| end <= now) {
            return Err("the signature has expired".into());
        }
        if time_member(payload, "nbf")?.is_some_and(|start| start > now) {
            return Err("the signature isn't valid yet".into());
        }
        let scope = text_member(payload, "scope")?.unwrap_or_default();
        if scope != self.scope {
            return Err(format!(
                "the scope of the signature is {}, and not the one of bundle-verify-scope",
                shown(scope)
            ));
        }
        let files = payload.get_str("files").and_then(Value::items);
        let mut listed = Listed(BTreeMap::new());
        for file in files.ok_or("the token has no list of files")? {
            let member = |name| {
                let text = file.get_str(name).and_then(Value::as_str);
                text.ok_or_else(|| format!("a file in the token has no {name}"))
            };
            let (name, hash, algorithm) = (member("name")?, member("hash")?, member("algorithm")?);
            let algorithm = HASHES
                .iter()
                .find(|(own, _)| *own == algorithm)
                .ok_or_else(|| format!("the hash algorithm {} isn't supported", shown(algorithm)))?
                .1;
            let hash = (algorithm, hash.to_ascii_lowercase());
            if listed.0.insert(name.into(), hash).is_some() {
                return Err(format!("the token has {} twice", shown(name)));
            }
        }
        Ok(listed)
    }
}

/// The files that a signature lists, with their hashes, until each is found.
#[derive(Debug)]
pub(crate) struct Listed(BTreeMap<String, (&'static Algorithm, String)>);

/// A value as `opa sign` hashes it: with sorted keys, without spaces, and with only
/// those characters escaped that JSON or JavaScript asks for.
fn canonical(value: &Value) -> String {
    let text = json::to_json(value);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        // Two characters, or six with `\u`.
        let length = if rest[at..].starts_with("\\u") { 6 } else { 2 };
        let end = (at + length).min(rest.len());
        out.push_str(match &rest[at..end] {
            "\\u003c" => "<",
            "\\u003e" => ">",
            "\\u0026" => "&",
            other => other,
        });
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

impl Listed {
    /// Checks a file against its hash. Of a manifest or data it's that of the value.
    pub fn check(&mut self, names: &[String], bytes: &[u8]) -> Result<(), String> {
        let path = names.join("/");
        let (algorithm, want) = self
            .0
            .remove(&path)
            .ok_or_else(|| format!("{} isn't in the signature", shown(&path)))?;
        let broken = || format!("{}: not valid JSON or YAML", shown(&path));
        let text = || std::str::from_utf8(bytes).map_err(|_| broken());
        let value = match names.last().map(String::as_str) {
            Some("data.json" | ".manifest") => Some(json::parse(text()?).map_err(|_| broken())?),
            Some("data.yaml" | "data.yml") => Some(parse_yaml(text()?).map_err(|_| broken())?),
            _ => None,
        };
        let hash = match value {
            Some(value) => digest(algorithm, canonical(&value).as_bytes()),
            None => digest(algorithm, bytes),
        };
        match hex(hash.as_ref()) == want {
            true => Ok(()),
            false => Err(format!("{} isn't the file that was signed", shown(&path))),
        }
    }

    /// Checks that no file is missing.
    pub fn finish(self) -> Result<(), String> {
        match self.0.keys().next() {
            Some(name) => Err(format!(
                "{} is in the signature, and not there",
                shown(name)
            )),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
