//! Signatures and MACs, all of them `aws-lc-rs`'s. This file says which of the
//! library's algorithms a key may be used with, and what each costs.

use super::der::{Der, INTEGER, SEQUENCE};
use super::keys::{Curve, Level, Private, Public, RsaPrivate, RsaPublic};
use super::{Context, Failure, failed, unable};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPairComponents, KeySize, RsaSignaturePadding};
use aws_lc_rs::signature::{
    self as lc, RsaParameters, RsaPublicKeyComponents, VerificationAlgorithm,
};
use aws_lc_rs::{digest, hmac};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    Pkcs1,
    Pss,
}

/// The kind of signature an algorithm's name stands for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Mac(Hash),
    Rsa(Padding, Hash),
    Ecdsa(Hash),
    Ed25519,
}

/// A check costs steps by the time it takes: about one for each tenth of a
/// microsecond.
fn cost(key: &Public) -> u64 {
    match key {
        Public::Rsa(key) => {
            let words = key.n.len() as u64 / 8 + 1;
            20 + words * words / 4
        }
        Public::Ec { curve, .. } => match curve {
            Curve::P224 => 10,
            Curve::P256 => 600,
            Curve::P384 => 2500,
            Curve::P521 => 4000,
        },
        Public::MlDsa(..) => 1500,
        _ => 600,
    }
}

/// Whether the signature is the key's. `false` too when the key is of another
/// kind than the scheme needs: the token never chooses how a key is used.
pub fn verify(
    context: &mut Context,
    key: &Public,
    scheme: Scheme,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    context.tick(cost(key) + message.len() as u64 / 16)?;
    match (scheme, key) {
        (Scheme::Rsa(padding, hash), Public::Rsa(key)) => {
            verify_rsa(key, padding, hash, message, signature)
        }
        (Scheme::Ecdsa(hash), Public::Ec { curve, point }) => {
            // OPA parts a signature in the middle, whatever its length.
            let (r, s) = signature.split_at(signature.len() / 2);
            let Some(algorithm) = ecdsa(*curve, hash) else {
                return on_p224(r, s);
            };
            let Some(signature) = ecdsa_der(r, s) else {
                return Ok(false);
            };
            Ok(checks(algorithm, point, message, &signature))
        }
        (Scheme::Ed25519, Public::Ed25519(key)) => {
            match checks(&lc::ED25519, key, message, signature) {
                false if is_loose(key) => {
                    unable("check a signature by an Ed25519 key that is not in its own form")
                }
                valid => Ok(valid),
            }
        }
        _ => Ok(false),
    }
}

/// Whether an Ed25519 key is written in a form that Go takes, and that RFC 8032
/// and this library refuse: with a `y` of the field's prime or more, or with a
/// sign for the `x` of 0, whose `y` is 1 or one less than the prime.
fn is_loose(key: &[u8]) -> bool {
    let Ok([first, middle @ .., last]) = <&[u8; 32]>::try_from(key) else {
        return false;
    };
    let all = |byte: u8| middle.iter().all(|b| *b == byte);
    let past = |least: u8| all(0xff) && last & 0x7f == 0x7f && *first >= least;
    past(0xed) || last & 0x80 != 0 && (past(0xec) || *first == 1 && all(0) && last & 0x7f == 0)
}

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

/// A certificate's own signature, which is in ASN.1 for ECDSA.
pub fn verify_asn1(
    context: &mut Context,
    key: &Public,
    scheme: Scheme,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    match (scheme, key) {
        (Scheme::Ecdsa(hash), Public::Ec { curve, point }) => {
            context.tick(cost(key) + message.len() as u64 / 16)?;
            match ecdsa(*curve, hash) {
                Some(algorithm) => Ok(checks(algorithm, point, message, signature)),
                None => match two_numbers(signature) {
                    Some((r, s)) => on_p224(r, s),
                    None => Ok(false),
                },
            }
        }
        _ => verify(context, key, scheme, message, signature),
    }
}

pub fn verify_ml_dsa(
    context: &mut Context,
    level: Level,
    key: &Public,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    context.tick(cost(key) + message.len() as u64 / 16)?;
    match key {
        Public::MlDsa(of, bytes) if *of == level => {
            Ok(checks(ml_dsa(level), bytes, message, signature))
        }
        _ => Ok(false),
    }
}

pub fn ml_dsa(level: Level) -> &'static lc::PqdsaVerificationAlgorithm {
    match level {
        Level::L44 => &lc::ML_DSA_44,
        Level::L65 => &lc::ML_DSA_65,
        Level::L87 => &lc::ML_DSA_87,
    }
}

/// `None` for the curve that the library does not have.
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

/// A signature said to be by a key on P-224. It is none when one of its numbers
/// is zero or longer than the curve's, and nearly every signature by a key on
/// another curve is of that kind.
fn on_p224(r: &[u8], s: &[u8]) -> Result<bool, Failure> {
    let possible = |number: &[u8]| {
        let first = number.iter().position(|b| *b != 0);
        first.is_some_and(|first| number.len() - first <= Curve::P224.size())
    };
    if possible(r) && possible(s) {
        return unable("check a signature by a key on the curve P-224");
    }
    Ok(false)
}

/// The two numbers of a signature in ASN.1, each above nothing.
fn two_numbers(signature: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut all = Der(signature);
    let mut inner = all.read(SEQUENCE, "").ok()?;
    let mut number = || {
        let body = inner.element(INTEGER, "").ok()?.body;
        (*body.first()? & 0x80 == 0).then_some(body)
    };
    let both = (number()?, number()?);
    (all.is_empty() && inner.is_empty()).then_some(both)
}

/// The two numbers as ASN.1 has them. `None` when they are longer than any
/// curve's, which no check would pass.
fn ecdsa_der(r: &[u8], s: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(144);
    for number in [r, s] {
        let first = number.iter().position(|b| *b != 0)?;
        let number = &number[first..];
        if number.len() > 66 {
            return None;
        }
        let sign = usize::from(number[0] & 0x80 != 0);
        body.extend([2, u8::try_from(number.len() + sign).ok()?]);
        body.extend(&[0][..sign]);
        body.extend(number);
    }
    let length = u8::try_from(body.len()).ok()?;
    let mut out = vec![0x30];
    if length > 0x7f {
        out.push(0x81);
    }
    out.push(length);
    out.append(&mut body);
    Some(out)
}

/// What Go's `crypto/rsa` asks of a public key before it uses it.
fn sound(key: &RsaPublic) -> bool {
    key.bits() >= 1024
        && key.n.last().is_some_and(|b| b & 1 == 1)
        && key.e >= 3
        && key.e & 1 == 1
        && i32::try_from(key.e).is_ok()
}

fn verify_rsa(
    key: &RsaPublic,
    padding: Padding,
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    if !sound(key) || signature.len() != key.n.len() {
        return Ok(false);
    }
    let parameters = match (padding, hash, key.bits()) {
        (_, _, 8193..) => return unable("check a signature by an RSA key of more than 8192 bits"),
        (Padding::Pkcs1, Hash::Sha256, _) => &lc::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        (Padding::Pkcs1, Hash::Sha512, _) => &lc::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        (_, _, ..2048) => {
            return unable("check an RS384 or PS signature by an RSA key of less than 2048 bits");
        }
        _ => match RsaParameters::get(rsa_padding(padding), digest_of(hash), KeySize::Rsa2048) {
            Some(parameters) => parameters,
            None => return unable("check this RSA signature"),
        },
    };
    let e = key.e.to_be_bytes();
    let first = e.iter().position(|b| *b != 0).unwrap_or(0);
    let components = RsaPublicKeyComponents {
        n: &key.n[..],
        e: &e[first..],
    };
    let Ok(key) = components.to_parsed_public_key(parameters) else {
        return Ok(false);
    };
    Ok(key.verify_sig(message, signature).is_ok())
}

fn rsa_padding(padding: Padding) -> RsaSignaturePadding {
    match padding {
        Padding::Pkcs1 => RsaSignaturePadding::PKCS1,
        Padding::Pss => RsaSignaturePadding::PSS,
    }
}

fn digest_of(hash: Hash) -> &'static digest::Algorithm {
    match hash {
        Hash::Sha256 => &digest::SHA256,
        Hash::Sha384 => &digest::SHA384,
        Hash::Sha512 => &digest::SHA512,
    }
}

fn mac_of(hash: Hash) -> hmac::Algorithm {
    match hash {
        Hash::Sha256 => hmac::HMAC_SHA256,
        Hash::Sha384 => hmac::HMAC_SHA384,
        Hash::Sha512 => hmac::HMAC_SHA512,
    }
}

/// Compares in a time that says nothing of where the two differ.
pub fn verify_mac(
    context: &mut Context,
    secret: &[u8],
    hash: Hash,
    message: &[u8],
    tag: &[u8],
) -> Result<bool, Failure> {
    context.tick(10 + (secret.len() + message.len()) as u64 / 16)?;
    let key = hmac::Key::new(mac_of(hash), secret);
    Ok(hmac::verify(&key, message, tag).is_ok())
}

pub fn mac(secret: &[u8], hash: Hash, message: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(mac_of(hash), secret);
    hmac::sign(&key, message).as_ref().to_vec()
}

pub fn sha256(message: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, message).as_ref().to_vec()
}

/// A public key is no secret, so nothing is signed with one.
pub const ED25519_SECRET: &str = "make an HS signature with an Ed25519 key";

/// Signs as a token holds a signature: ECDSA's two numbers side by side.
pub fn sign(
    context: &mut Context,
    key: &Private,
    scheme: Scheme,
    message: &[u8],
) -> Result<Vec<u8>, Failure> {
    context.tick(message.len() as u64 / 16)?;
    match (scheme, key) {
        (Scheme::Rsa(padding, hash), Private::Rsa(key)) => {
            sign_rsa(context, key, padding, hash, message)
        }
        (Scheme::Ecdsa(hash), Private::Ec { curve, d, point }) => {
            context.tick(if *curve == Curve::P521 { 4000 } else { 1000 })?;
            let algorithm = match (curve, hash) {
                (Curve::P256, Hash::Sha256) => &lc::ECDSA_P256_SHA256_FIXED_SIGNING,
                (Curve::P384, Hash::Sha384) => &lc::ECDSA_P384_SHA384_FIXED_SIGNING,
                (Curve::P521, Hash::Sha256) => &lc::ECDSA_P521_SHA256_FIXED_SIGNING,
                (Curve::P521, Hash::Sha384) => &lc::ECDSA_P521_SHA384_FIXED_SIGNING,
                (Curve::P521, Hash::Sha512) => &lc::ECDSA_P521_SHA512_FIXED_SIGNING,
                _ => return unable("sign with a key whose curve is not the algorithm's"),
            };
            // The library refuses halves that do not belong together.
            let pair = lc::EcdsaKeyPair::from_private_key_and_public_key(algorithm, d, point);
            let Ok(pair) = pair else {
                return unable("sign with a key whose two halves do not belong together");
            };
            match pair.sign(&SystemRandom::new(), message) {
                Ok(signature) => Ok(signature.as_ref().to_vec()),
                Err(_) => failed("signing failed"),
            }
        }
        (Scheme::Ed25519, Private::Ed25519 { seed, public }) => {
            context.tick(600)?;
            let pair = lc::Ed25519KeyPair::from_seed_and_public_key(seed, public)
                .map_err(|_| Failure::Failed("the key was refused for signing".into()))?;
            match pair.try_sign(message) {
                Ok(signature) => Ok(signature.as_ref().to_vec()),
                Err(_) => failed("signing failed"),
            }
        }
        (Scheme::Mac(_), Private::Ed25519 { .. }) => unable(ED25519_SECRET),
        _ => failed("the key is not of the kind the algorithm needs"),
    }
}

fn sign_rsa(
    context: &mut Context,
    key: &RsaPrivate,
    padding: Padding,
    hash: Hash,
    message: &[u8],
) -> Result<Vec<u8>, Failure> {
    let words = key.public.n.len() as u64 / 8 + 1;
    context.tick(1000 + words * words * words / 4)?;
    if !sound(&key.public) {
        return failed("the RSA key is too small or is not sound");
    }
    if !(2048..=8192).contains(&key.public.bits()) {
        return unable("sign with an RSA key that is not of 2048 to 8192 bits");
    }
    let worked_out;
    let [dp, dq, qinv] = match &key.given {
        [Some(dp), Some(dq), Some(qinv)] if key.primes.len() == 2 => {
            if !key.near() {
                return failed("the RSA key's parts do not belong together");
            }
            [dp, dq, qinv]
        }
        _ => {
            key.check(context)?;
            worked_out = key.crt(context)?;
            [&worked_out.dp, &worked_out.dq, &worked_out.qinv]
        }
    };
    let e = key.public.e.to_be_bytes();
    let first = e.iter().position(|b| *b != 0).unwrap_or(0);
    let components = KeyPairComponents {
        public_key: RsaPublicKeyComponents {
            n: &key.public.n[..],
            e: &e[first..],
        },
        d: &key.d[..],
        p: &key.primes[0][..],
        q: &key.primes[1][..],
        dP: &dp[..],
        dQ: &dq[..],
        qInv: &qinv[..],
    };
    let Ok(pair) = lc::RsaKeyPair::from_components(&components) else {
        return failed("the RSA key was refused for signing");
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
        Ok(()) => Ok(signature),
        Err(_) => failed("signing failed"),
    }
}
