//! The cryptography of the `fips-aws-lc` feature. All of it comes from AWS-LC's
//! FIPS module, through `aws-lc-rs`. The module is linked into the program, and
//! tests itself. A failed self-test ends the process.
//!
//! `aws-lc-rs` doesn't report whether the module approves an operation. The
//! functions here therefore refuse operations that the module would perform
//! without approving them.

use super::Work;
use crate::builtins::Failure;

/// Returns the steps that this build adds to an operation. There are none,
/// because the module is as fast as AWS-LC in the other builds.
pub fn extra(_: Work) -> u64 {
    0
}

/// Checks that the linked AWS-LC is a FIPS build.
pub fn ready() -> Result<(), String> {
    aws_lc_rs::try_fips_mode().map_err(str::to_owned)
}

/// Returns 128 random bits from the module for a UUID.
pub fn random() -> Result<u128, Failure> {
    let mut bytes = [0; 16];
    match aws_lc_rs::rand::fill(&mut bytes) {
        Ok(()) => Ok(u128::from_be_bytes(bytes)),
        Err(_) => super::super::crypto::unable("generate a random number"),
    }
}

pub mod digests {
    //! Digests and MACs.

    use crate::builtins::Failure;
    use crate::builtins::crypto::unable;
    use crate::builtins::primitives::{Digest, Sum};
    use aws_lc_rs::constant_time::verify_slices_are_equal;
    use aws_lc_rs::{digest as lc, hmac};

    pub fn digest(kind: Digest, message: &[u8]) -> Result<Sum, Failure> {
        let by = match kind {
            Digest::Sha1 => &lc::SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => &lc::SHA256,
            Digest::Sha512 => &lc::SHA512,
        };
        Ok(Sum::of(lc::digest(by, message).as_ref()))
    }

    /// The shortest HMAC key that the module's policy approves: 112 bits. The
    /// module itself accepts shorter keys.
    const SHORTEST: usize = 14;

    /// Refuses a key that is too short with an error that ends the evaluation.
    /// If the call were undefined instead, `not` would turn the refusal into
    /// `true`.
    pub fn check(key: &[u8]) -> Result<(), Failure> {
        match key.len() < SHORTEST {
            true => unable("use an HMAC key of less than 14 bytes, which FIPS mode refuses"),
            false => Ok(()),
        }
    }

    pub fn mac(kind: Digest, key: &[u8], message: &[u8]) -> Result<Sum, Failure> {
        check(key)?;
        let by = match kind {
            Digest::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => hmac::HMAC_SHA256,
            Digest::Sha512 => hmac::HMAC_SHA512,
        };
        Ok(Sum::of(
            hmac::sign(&hmac::Key::new(by, key), message).as_ref(),
        ))
    }

    /// Whether two texts are equal. The time doesn't depend on where they
    /// differ.
    pub fn equal(a: &[u8], b: &[u8]) -> Result<bool, Failure> {
        Ok(verify_slices_are_equal(a, b).is_ok())
    }
}

pub mod signatures {
    //! Signatures, the MACs of tokens, and keys. The functions below replace
    //! those of the same name in `aws_lc.rs`.

    use super::super::{Hash, aws_lc};
    use super::digests;
    use crate::builtins::Failure;
    use crate::builtins::crypto::unable;
    pub use aws_lc::*;

    pub fn mac(hash: Hash, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Failure> {
        digests::check(secret)?;
        aws_lc::mac(hash, secret, message)
    }

    pub fn verify_mac(
        hash: Hash,
        secret: &[u8],
        message: &[u8],
        tag: &[u8],
    ) -> Result<bool, Failure> {
        digests::check(secret)?;
        aws_lc::verify_mac(hash, secret, message, tag)
    }

    /// Returns an error that ends the evaluation, because X25519 isn't an
    /// approved algorithm.
    pub fn x25519_public(_: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        unable("use a kind of key that the FIPS module has no approved algorithm for")
    }
}
