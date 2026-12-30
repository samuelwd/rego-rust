//! All cryptography that this library uses from other crates: digests, MACs,
//! signatures, keys, and random numbers. No other file calls such a crate,
//! except for the TLS of `http.send`.
//!
//! The rules for their use are in `sign.rs` and `keys.rs`: which key can be
//! used with which algorithm, and what a call costs.

#[cfg(all(feature = "digests", not(feature = "fips")))]
pub mod digests;
#[cfg(feature = "fips")]
mod fips;
#[cfg(all(feature = "crypto", not(feature = "fips")))]
pub mod signatures;

#[cfg(feature = "fips")]
pub use fips::{digests, extra, random, ready, signatures};

/// An operation that takes much longer in the FIPS module than in the other
/// builds. [`extra`] returns the steps that it costs in addition to those for
/// its bytes.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "fips"), allow(dead_code))]
pub enum Work {
    Digest,
    Mac,
    Random,
    #[cfg(any(feature = "crypto", feature = "fips"))]
    Aws,
    #[cfg(any(feature = "crypto", feature = "fips"))]
    EcRead(Curve),
    #[cfg(any(feature = "crypto", feature = "fips"))]
    EcSign(Curve),
    #[cfg(any(feature = "crypto", feature = "fips"))]
    EcVerify(Curve),
    #[cfg(any(feature = "crypto", feature = "fips"))]
    MlDsaRead(Level),
}

/// Returns the steps that the FIPS build adds to an operation. In this build
/// there are none.
#[cfg(not(feature = "fips"))]
pub fn extra(_: Work) -> u64 {
    0
}

/// Returns 128 random bits for a UUID. They come from the standard library and
/// aren't suitable for a secret.
#[cfg(not(feature = "fips"))]
pub fn random() -> Result<u128, super::Failure> {
    use std::hash::{BuildHasher, RandomState};
    let half = |salt: u8| u128::from(RandomState::new().hash_one(salt));
    Ok(half(0) << 64 | half(1))
}

/// The digests that a policy can request by name.
#[cfg(any(feature = "digests", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// Not in the FIPS build, because the module doesn't have it.
    #[cfg(all(feature = "digests", not(feature = "fips")))]
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// A digest or a MAC of at most 64 bytes.
#[cfg(any(feature = "digests", feature = "fips"))]
pub struct Sum {
    bytes: [u8; 64],
    length: usize,
}

#[cfg(all(feature = "digests", not(feature = "fips")))]
impl Sum {
    fn of(from: &[u8]) -> Sum {
        let mut bytes = [0; 64];
        let length = from.len().min(bytes.len());
        bytes[..length].copy_from_slice(&from[..length]);
        Sum { bytes, length }
    }
}

#[cfg(any(feature = "digests", feature = "fips"))]
impl std::ops::Deref for Sum {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// The digest that a signature or the MAC of a token uses.
#[cfg(any(feature = "crypto", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[cfg(any(feature = "crypto", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    Pkcs1,
    Pss,
}

#[cfg(any(feature = "crypto", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// Every build can read and display P-224 public keys. No build signs
    /// or verifies with them. `aws-lc-rs` doesn't support this curve.
    P224,
    P256,
    P384,
    P521,
}

/// The three sizes of ML-DSA.
#[cfg(any(feature = "crypto", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    L44,
    L65,
    L87,
}

/// The numbers of an RSA key, each without leading zeros. `qinv` is the inverse
/// of `q` modulo `p`.
#[cfg(any(feature = "crypto", feature = "fips"))]
pub struct RsaParts<'a> {
    pub n: &'a [u8],
    pub e: &'a [u8],
    pub d: &'a [u8],
    pub p: &'a [u8],
    pub q: &'a [u8],
    pub dp: &'a [u8],
    pub dq: &'a [u8],
    pub qinv: &'a [u8],
}
