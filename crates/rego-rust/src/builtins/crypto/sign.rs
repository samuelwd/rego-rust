//! Signatures and MACs. This file has the rules for which algorithm a key can
//! be used with, and the cost of each operation. `primitives` does the
//! cryptography.

use super::der::{Der, INTEGER, SEQUENCE};
use super::keys::{Curve, Level, Private, Public, RsaPrivate, RsaPublic};
use super::{Context, Failure, failed, unable};
use crate::builtins::primitives::{FIPS, RsaParts, Work, extra, signatures};
pub use crate::builtins::primitives::{Hash, Padding};

/// The kind of signature that an algorithm uses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Mac(Hash),
    Rsa(Padding, Hash),
    Ecdsa(Hash),
    Ed25519,
}

/// Returns the steps for verifying a signature with this key. One step is about
/// a tenth of a microsecond.
fn cost(key: &Public) -> u64 {
    match key {
        Public::Rsa(key) => {
            let words = key.n.len() as u64 / 8 + 1;
            20 + words * words / 4
        }
        Public::Ec { curve, .. } => {
            let cost = match curve {
                Curve::P224 => 10,
                Curve::P256 => 600,
                Curve::P384 => 2500,
                Curve::P521 => 4000,
            };
            cost + extra(Work::EcVerify(*curve))
        }
        Public::MlDsa(..) => 1500,
        _ => 600,
    }
}

/// Returns whether the signature was made with this key. Returns `false` if the
/// key is of a different kind than the scheme needs, so a token can't choose
/// how a key is used.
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
            // OPA splits a signature in the middle, whatever its length.
            let (r, s) = signature.split_at(signature.len() / 2);
            if *curve == Curve::P224 {
                return on_p224(r, s);
            }
            let Some(signature) = ecdsa_der(r, s) else {
                return Ok(false);
            };
            signatures::verify_ecdsa(*curve, hash, point, message, &signature)
        }
        (Scheme::Ed25519, Public::Ed25519(key)) => {
            if is_loose(key) {
                return unable("check a signature by an Ed25519 key that is not in its own form");
            }
            signatures::verify_ed25519(key, message, signature)
        }
        _ => Ok(false),
    }
}

/// Returns whether an Ed25519 key has a form that Go accepts, but RFC 8032 and
/// this library refuse: with a `y` that isn't less than the field's prime, or
/// with the sign bit set although `x` is 0, which is the case if `y` is 1 or
/// the prime minus 1.
fn is_loose(key: &[u8]) -> bool {
    let Ok([first, middle @ .., last]) = <&[u8; 32]>::try_from(key) else {
        return false;
    };
    let all = |byte: u8| middle.iter().all(|b| *b == byte);
    let past = |least: u8| all(0xff) && last & 0x7f == 0x7f && *first >= least;
    past(0xed) || last & 0x80 != 0 && (past(0xec) || *first == 1 && all(0) && last & 0x7f == 0)
}

/// Verifies the signature of a certificate, which uses ASN.1 for ECDSA.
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
            if *curve != Curve::P224 {
                return signatures::verify_ecdsa(*curve, hash, point, message, signature);
            }
            match two_numbers(signature) {
                Some((r, s)) => on_p224(r, s),
                None => Ok(false),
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
            signatures::verify_ml_dsa(level, bytes, message, signature)
        }
        _ => Ok(false),
    }
}

/// Handles a signature for a key on P-224. The signature is invalid if one of
/// its numbers is zero or longer than 28 bytes, which is the case for nearly
/// every signature with a key on a larger curve. Otherwise the evaluation ends,
/// because this engine can't verify the signature.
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

/// Returns the two numbers of an ASN.1 signature, which can't be negative.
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

/// Encodes the two numbers in ASN.1. Returns `None` if one is zero or longer
/// than the numbers of any supported curve, because such a signature is never
/// valid.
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

/// Returns whether a public key meets the requirements of Go's `crypto/rsa`.
fn sound(key: &RsaPublic) -> bool {
    key.bits() >= 1024
        && key.n.last().is_some_and(|b| b & 1 == 1)
        && key.e >= 3
        && key.e & 1 == 1
        && i32::try_from(key.e).is_ok()
}

/// The error for an RSA key whose modulus has an odd number of bits. FIPS
/// 186-5, section 5.1, requires an even number, and AWS-LC's module doesn't
/// approve other keys.
const ODD: &str = "use an RSA key with an odd number of bits, which FIPS mode refuses";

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
    if FIPS && key.bits() % 2 == 1 {
        return unable(ODD);
    }
    if FIPS && key.bits() < 2048 {
        // The FIPS module itself would still verify with such a key (SP
        // 800-131A, "legacy use").
        return unable(
            "check a signature by an RSA key of less than 2048 bits, which FIPS mode refuses",
        );
    }
    let short = match (padding, hash) {
        (Padding::Pkcs1, Hash::Sha256 | Hash::Sha512) => 1024,
        _ => 2048,
    };
    if key.bits() > 8192 {
        return unable("check a signature by an RSA key of more than 8192 bits");
    }
    if key.bits() < short {
        return unable("check an RS384 or PS signature by an RSA key of less than 2048 bits");
    }
    let e = key.e.to_be_bytes();
    let first = e.iter().position(|b| *b != 0).unwrap_or(0);
    signatures::verify_rsa([&key.n, &e[first..]], padding, hash, message, signature)
}

/// Verifies a MAC. The time of the comparison doesn't depend on where the two
/// values differ.
pub fn verify_mac(
    context: &mut Context,
    secret: &[u8],
    hash: Hash,
    message: &[u8],
    tag: &[u8],
) -> Result<bool, Failure> {
    context.tick(10 + extra(Work::Mac) + (secret.len() + message.len()) as u64 / 16)?;
    signatures::verify_mac(hash, secret, message, tag)
}

/// What the error says if an Ed25519 key, public or private, is given for an HS
/// signature. A public key isn't secret, so it's never used as the secret of a
/// signature.
pub const ED25519_SECRET: &str = "make an HS signature with an Ed25519 key";

/// Signs a message. The signature has the form that tokens use, which for ECDSA
/// is the two numbers next to each other.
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
            let cost = if *curve == Curve::P521 { 4000 } else { 1000 };
            context.tick(cost + extra(Work::EcSign(*curve)))?;
            if !matches!(
                (curve, hash),
                (Curve::P256, Hash::Sha256) | (Curve::P384, Hash::Sha384) | (Curve::P521, _)
            ) {
                return unable("sign with a key whose curve is not the algorithm's");
            }
            match signatures::sign_ecdsa(*curve, hash, d, point, message)? {
                Some(signature) => Ok(signature),
                None => unable("sign with a key whose two halves do not belong together"),
            }
        }
        (Scheme::Ed25519, Private::Ed25519 { seed, public }) => {
            context.tick(600)?;
            match signatures::sign_ed25519(seed, public, message)? {
                Some(signature) => Ok(signature),
                None => failed("the key was refused for signing"),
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
    if FIPS && key.public.bits() % 2 == 1 {
        return unable(ODD);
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
    let parts = RsaParts {
        n: &key.public.n,
        e: &e[first..],
        d: &key.d,
        p: &key.primes[0],
        q: &key.primes[1],
        dp,
        dq,
        qinv,
    };
    match signatures::sign_rsa(&parts, padding, hash, message)? {
        Some(signature) => Ok(signature),
        None => failed("the RSA key was refused for signing"),
    }
}
