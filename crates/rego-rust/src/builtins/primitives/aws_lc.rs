//! Signatures, the MACs of tokens, and keys, with `aws-lc-rs`.

use super::{Curve, Hash, Level, Padding, RsaParts};
use crate::builtins::{Failure, failed};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPairComponents, KeySize, RsaSignaturePadding};
use aws_lc_rs::signature::{
    self as lc, KeyPair as _, RsaParameters, RsaPublicKeyComponents, VerificationAlgorithm,
};
use aws_lc_rs::{agreement, digest, hmac};

fn checks(
    algorithm: &'static dyn VerificationAlgorithm,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    lc::UnparsedPublicKey::new(algorithm, key)
        .verify(message, signature)
        .is_ok()
}

/// Returns `None` for P-224, which `aws-lc-rs` doesn't have.
fn ecdsa(curve: Curve, hash: Hash) -> Option<&'static lc::EcdsaVerificationAlgorithm> {
    Some(match (curve, hash) {
        (Curve::P224, _) => return None,
        (Curve::P256, Hash::Sha256) => &lc::ECDSA_P256_SHA256_ASN1,
        (Curve::P256, Hash::Sha384) => &lc::ECDSA_P256_SHA384_ASN1,
        (Curve::P256, Hash::Sha512) => &lc::ECDSA_P256_SHA512_ASN1,
        (Curve::P384, Hash::Sha256) => &lc::ECDSA_P384_SHA256_ASN1,
        (Curve::P384, Hash::Sha384) => &lc::ECDSA_P384_SHA384_ASN1,
        (Curve::P384, Hash::Sha512) => &lc::ECDSA_P384_SHA512_ASN1,
        (Curve::P521, Hash::Sha256) => &lc::ECDSA_P521_SHA256_ASN1,
        (Curve::P521, Hash::Sha384) => &lc::ECDSA_P521_SHA384_ASN1,
        (Curve::P521, Hash::Sha512) => &lc::ECDSA_P521_SHA512_ASN1,
    })
}

/// Verifies a signature in ASN.1 with a public key `04 || x || y`.
pub fn verify_ecdsa(
    curve: Curve,
    hash: Hash,
    point: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    Ok(ecdsa(curve, hash).is_some_and(|by| checks(by, point, message, signature)))
}

pub fn verify_ed25519(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, Failure> {
    Ok(checks(&lc::ED25519, key, message, signature))
}

fn ml_dsa(level: Level) -> &'static lc::PqdsaVerificationAlgorithm {
    match level {
        Level::L44 => &lc::ML_DSA_44,
        Level::L65 => &lc::ML_DSA_65,
        Level::L87 => &lc::ML_DSA_87,
    }
}

pub fn verify_ml_dsa(
    level: Level,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    Ok(checks(ml_dsa(level), key, message, signature))
}

/// Verifies a signature with an RSA key of 1,024 to 8,192 bits. PSS, and PKCS
/// #1 with SHA-384, need at least 2,048 bits.
pub fn verify_rsa(
    [n, e]: [&[u8]; 2],
    padding: Padding,
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    let parameters = match (padding, hash) {
        (Padding::Pkcs1, Hash::Sha256) => &lc::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        (Padding::Pkcs1, Hash::Sha512) => &lc::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        _ => {
            let padding = match padding {
                Padding::Pkcs1 => RsaSignaturePadding::PKCS1,
                Padding::Pss => RsaSignaturePadding::PSS,
            };
            match RsaParameters::get(padding, digest_of(hash), KeySize::Rsa2048) {
                Some(parameters) => parameters,
                None => return crate::builtins::crypto::unable("check this RSA signature"),
            }
        }
    };
    let Ok(key) = (RsaPublicKeyComponents { n, e }).to_parsed_public_key(parameters) else {
        return Ok(false);
    };
    Ok(key.verify_sig(message, signature).is_ok())
}

fn digest_of(hash: Hash) -> &'static digest::Algorithm {
    match hash {
        Hash::Sha256 => &digest::SHA256,
        Hash::Sha384 => &digest::SHA384,
        Hash::Sha512 => &digest::SHA512,
    }
}

fn mac_key(hash: Hash, secret: &[u8]) -> hmac::Key {
    let algorithm = match hash {
        Hash::Sha256 => hmac::HMAC_SHA256,
        Hash::Sha384 => hmac::HMAC_SHA384,
        Hash::Sha512 => hmac::HMAC_SHA512,
    };
    hmac::Key::new(algorithm, secret)
}

pub fn mac(hash: Hash, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Failure> {
    let tag = hmac::sign(&mac_key(hash, secret), message);
    Ok(tag.as_ref().to_vec())
}

/// Verifies a MAC in a time that doesn't depend on where the two differ.
pub fn verify_mac(hash: Hash, secret: &[u8], message: &[u8], tag: &[u8]) -> Result<bool, Failure> {
    Ok(hmac::verify(&mac_key(hash, secret), message, tag).is_ok())
}

pub fn sha256(message: &[u8]) -> Result<Vec<u8>, Failure> {
    let digest = digest::digest(&digest::SHA256, message);
    Ok(digest.as_ref().to_vec())
}

/// Whether `04 || x || y` is a point on the curve. Always `false` for P-224.
pub fn is_on(curve: Curve, point: &[u8]) -> Result<bool, Failure> {
    // The digest doesn't matter for this check.
    let by = ecdsa(curve, Hash::Sha256);
    Ok(by.is_some_and(|by| lc::ParsedPublicKey::new(by, point).is_ok()))
}

/// Whether the bytes are a public key of this ML-DSA size.
pub fn is_ml_dsa(level: Level, key: &[u8]) -> Result<bool, Failure> {
    Ok(lc::ParsedPublicKey::new(ml_dsa(level), key).is_ok())
}

/// The public key of a private key, or `None` if the private key is invalid.
type Derived = Result<Option<Vec<u8>>, Failure>;

fn agreed(algorithm: &'static agreement::Algorithm, d: &[u8]) -> Option<Vec<u8>> {
    let key = agreement::PrivateKey::from_private_key(algorithm, d).ok()?;
    Some(key.compute_public_key().ok()?.as_ref().to_vec())
}

/// Derives the public key of `d`, which has to be as long as the numbers of the
/// curve. Returns `None` for P-224.
pub fn ec_public(curve: Curve, d: &[u8]) -> Derived {
    Ok(match curve {
        Curve::P224 => None,
        Curve::P256 => agreed(&agreement::ECDH_P256, d),
        Curve::P384 => agreed(&agreement::ECDH_P384, d),
        Curve::P521 => agreed(&agreement::ECDH_P521, d),
    })
}

#[cfg(not(feature = "fips-aws-lc"))]
pub fn x25519_public(d: &[u8]) -> Derived {
    Ok(agreed(&agreement::X25519, d))
}

pub fn ed25519_public(seed: &[u8]) -> Derived {
    let pair = lc::Ed25519KeyPair::from_seed_unchecked(seed);
    Ok(pair.ok().map(|pair| pair.public_key().as_ref().to_vec()))
}

pub fn ml_dsa_public(level: Level, seed: &[u8]) -> Derived {
    let algorithm = match level {
        Level::L44 => &lc::ML_DSA_44_SIGNING,
        Level::L65 => &lc::ML_DSA_65_SIGNING,
        Level::L87 => &lc::ML_DSA_87_SIGNING,
    };
    let pair = lc::PqdsaKeyPair::from_seed(algorithm, seed);
    Ok(pair.ok().map(|pair| pair.public_key().as_ref().to_vec()))
}

/// A signature, or `None` if the key is refused.
type Signed = Result<Option<Vec<u8>>, Failure>;

/// Returns the two numbers of an ECDSA signature, `r` and `s`, one after the
/// other. P-256 and P-384 need the digest of their own size, and P-521 takes
/// any. Returns `None` for another combination, or if `point` isn't the public
/// key of `d`.
pub fn sign_ecdsa(curve: Curve, hash: Hash, d: &[u8], point: &[u8], message: &[u8]) -> Signed {
    let algorithm = match (curve, hash) {
        (Curve::P256, Hash::Sha256) => &lc::ECDSA_P256_SHA256_FIXED_SIGNING,
        (Curve::P384, Hash::Sha384) => &lc::ECDSA_P384_SHA384_FIXED_SIGNING,
        (Curve::P521, Hash::Sha256) => &lc::ECDSA_P521_SHA256_FIXED_SIGNING,
        (Curve::P521, Hash::Sha384) => &lc::ECDSA_P521_SHA384_FIXED_SIGNING,
        (Curve::P521, Hash::Sha512) => &lc::ECDSA_P521_SHA512_FIXED_SIGNING,
        _ => return Ok(None),
    };
    let Ok(pair) = lc::EcdsaKeyPair::from_private_key_and_public_key(algorithm, d, point) else {
        return Ok(None);
    };
    match pair.sign(&SystemRandom::new(), message) {
        Ok(signature) => Ok(Some(signature.as_ref().to_vec())),
        Err(_) => failed("signing failed"),
    }
}

pub fn sign_ed25519(seed: &[u8], public: &[u8], message: &[u8]) -> Signed {
    let Ok(pair) = lc::Ed25519KeyPair::from_seed_and_public_key(seed, public) else {
        return Ok(None);
    };
    match pair.try_sign(message) {
        Ok(signature) => Ok(Some(signature.as_ref().to_vec())),
        Err(_) => failed("signing failed"),
    }
}

/// Signs with an RSA key of 2,048 to 8,192 bits. `aws-lc-rs` checks that the
/// numbers of the key belong together.
pub fn sign_rsa(key: &RsaParts<'_>, padding: Padding, hash: Hash, message: &[u8]) -> Signed {
    let components = KeyPairComponents {
        public_key: RsaPublicKeyComponents { n: key.n, e: key.e },
        d: key.d,
        p: key.p,
        q: key.q,
        dP: key.dp,
        dQ: key.dq,
        qInv: key.qinv,
    };
    let Ok(pair) = lc::RsaKeyPair::from_components(&components) else {
        return Ok(None);
    };
    let encoding: &'static dyn lc::RsaEncoding = match (padding, hash) {
        (Padding::Pkcs1, Hash::Sha256) => &lc::RSA_PKCS1_SHA256,
        (Padding::Pkcs1, Hash::Sha384) => &lc::RSA_PKCS1_SHA384,
        (Padding::Pkcs1, Hash::Sha512) => &lc::RSA_PKCS1_SHA512,
        (Padding::Pss, Hash::Sha256) => &lc::RSA_PSS_SHA256,
        (Padding::Pss, Hash::Sha384) => &lc::RSA_PSS_SHA384,
        (Padding::Pss, Hash::Sha512) => &lc::RSA_PSS_SHA512,
    };
    let mut signature = vec![0; pair.public_modulus_len()];
    match pair.sign(encoding, &SystemRandom::new(), message, &mut signature) {
        Ok(()) => Ok(Some(signature)),
        Err(_) => failed("signing failed"),
    }
}
