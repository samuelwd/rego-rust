//! Signs bundles with a key that is generated for each test. The unit tests and the
//! fuzz targets also use this module.

use std::collections::BTreeMap;
use std::io::Write as _;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::write::GzEncoder;

pub(crate) struct Signer {
    pair: EcdsaKeyPair,
    /// The public key in PEM.
    pub public: String,
}

/// The files of a bundle.
pub(crate) type Files<'t> = BTreeMap<&'t str, String>;

impl Signer {
    pub fn new() -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let public: PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
        let lines = STANDARD.encode(public.as_ref());
        Signer {
            public: format!("-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n"),
            pair,
        }
    }

    /// Returns a signed token with the given header and payload.
    pub fn token(&self, header: &str, payload: &str) -> String {
        let text = [header, payload]
            .map(|part| URL_SAFE_NO_PAD.encode(part))
            .join(".");
        let signature = self
            .pair
            .sign(&SystemRandom::new(), text.as_bytes())
            .unwrap();
        format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// Returns the text of a `.signatures.json` for these files. `more` contains
    /// additional payload members, each followed by a comma. JSON files must have
    /// sorted keys and no spaces outside strings, because their text is hashed as
    /// it is.
    pub fn sign(&self, files: &Files<'_>, more: &str) -> String {
        let files = files.iter().map(|(name, text)| {
            let hash = digest(&SHA256, text.as_bytes());
            let hash: String = hash
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!(r#"{{"name":"{name}","hash":"{hash}","algorithm":"SHA-256"}}"#)
        });
        let files = files.collect::<Vec<_>>().join(",");
        let payload = format!(r#"{{{more}"files":[{files}]}}"#);
        signatures(&self.token(r#"{"alg":"ES256"}"#, &payload))
    }
}

pub(crate) fn signatures(token: &str) -> String {
    format!(r#"{{"signatures":["{token}"]}}"#)
}

/// Returns a gzip-compressed tar file.
pub(crate) fn archive(files: &Files<'_>) -> Vec<u8> {
    let to = GzEncoder::new(Vec::new(), Compression::fast());
    let mut to = tar::Builder::new(to);
    for (name, text) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        to.append_data(&mut header, name, text.as_bytes()).unwrap();
    }
    let mut to = to.into_inner().unwrap();
    to.flush().unwrap();
    to.finish().unwrap()
}
