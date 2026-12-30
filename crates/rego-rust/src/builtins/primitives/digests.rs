//! Digests and MACs with the RustCrypto crates.

use super::{Digest, Sum};
use crate::builtins::Failure;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Digest as _;
use std::hash::{BuildHasher, RandomState};

pub fn digest(kind: Digest, message: &[u8]) -> Result<Sum, Failure> {
    Ok(match kind {
        Digest::Md5 => Sum::of(&md5::Md5::digest(message)),
        Digest::Sha1 => Sum::of(&sha1::Sha1::digest(message)),
        Digest::Sha256 => Sum::of(&sha2::Sha256::digest(message)),
        Digest::Sha512 => Sum::of(&sha2::Sha512::digest(message)),
    })
}

fn begun<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<M, Failure> {
    let mac = <M as KeyInit>::new_from_slice(key);
    let mut mac = mac.map_err(|e| Failure::Failed(e.to_string()))?;
    mac.update(message);
    Ok(mac)
}

fn whole<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Sum, Failure> {
    Ok(Sum::of(&begun::<M>(key, message)?.finalize().into_bytes()))
}

pub fn mac(kind: Digest, key: &[u8], message: &[u8]) -> Result<Sum, Failure> {
    match kind {
        Digest::Md5 => whole::<Hmac<md5::Md5>>(key, message),
        Digest::Sha1 => whole::<Hmac<sha1::Sha1>>(key, message),
        Digest::Sha256 => whole::<Hmac<sha2::Sha256>>(key, message),
        Digest::Sha512 => whole::<Hmac<sha2::Sha512>>(key, message),
    }
}

/// Whether two texts are equal. This compares their HMACs with a random key, so
/// that the time doesn't depend on where the texts differ.
pub fn equal(a: &[u8], b: &[u8]) -> Result<bool, Failure> {
    let key = RandomState::new().hash_one(0).to_be_bytes();
    let b = begun::<Hmac<sha2::Sha256>>(&key, b)?
        .finalize()
        .into_bytes();
    Ok(begun::<Hmac<sha2::Sha256>>(&key, a)?
        .verify_slice(&b)
        .is_ok())
}
