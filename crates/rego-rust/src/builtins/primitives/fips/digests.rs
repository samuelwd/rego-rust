//! Digests and MACs.

use super::super::{Digest, Sum};
use super::{digested, fetched, stopped, unguessable};
use crate::builtins::Failure;
use crate::builtins::crypto::unable;
use openssl::md::MdRef;
use openssl::md_ctx::MdCtx;
use openssl::pkey::{KeyType, PKey};

fn name(kind: Digest) -> &'static str {
    match kind {
        Digest::Sha1 => "SHA1",
        Digest::Sha256 => "SHA256",
        Digest::Sha512 => "SHA512",
    }
}

pub fn digest(kind: Digest, message: &[u8]) -> Result<Sum, Failure> {
    let digest = fetched(name(kind), &[])?;
    let mut bytes = [0; 64];
    let length = digested(&digest, message, &mut bytes).map_err(stopped)?;
    Ok(Sum { bytes, length })
}

/// The shortest HMAC key that the module accepts: 112 bits (SP 800-131A).
const SHORTEST: usize = 14;

/// Returns the HMAC of a message. A key that's too short ends the evaluation.
/// If the call were undefined instead, `not` would turn the refusal into
/// `true`.
pub(super) fn mac_by(digest: &MdRef, key: &[u8], message: &[u8]) -> Result<Sum, Failure> {
    if key.len() < SHORTEST {
        return unable("use an HMAC key of less than 14 bytes, which FIPS mode refuses");
    }
    let made = || {
        let key = PKey::hmac(key)?;
        let mut context = MdCtx::new()?;
        context.digest_sign_init(Some(digest), &key)?;
        context.digest_sign_update(message)?;
        let mut bytes = [0; 64];
        let length = context.digest_sign_final(Some(&mut bytes))?;
        Ok(Sum { bytes, length })
    };
    made().map_err(stopped)
}

pub fn mac(kind: Digest, key: &[u8], message: &[u8]) -> Result<Sum, Failure> {
    mac_by(&*fetched(name(kind), &[KeyType::HMAC])?, key, message)
}

pub(super) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}

/// Whether two texts are equal. This compares their HMACs with a random key, so
/// that the time doesn't depend on where the texts differ.
pub fn equal(a: &[u8], b: &[u8]) -> Result<bool, Failure> {
    let digest = fetched("SHA256", &[KeyType::HMAC])?;
    let key = unguessable()?;
    let (a, b) = (mac_by(&digest, &key, a)?, mac_by(&digest, &key, b)?);
    Ok(same(&a, &b))
}
