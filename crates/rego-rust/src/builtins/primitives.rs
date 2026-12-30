//! Everything cryptographic that this library asks of others: digests, MACs,
//! signatures, keys and random numbers. No other file of it calls such a
//! library, but for the TLS of `http.send`.
//!
//! The rules about them are not here. `sign.rs` and `keys.rs` say which key may
//! be used with which algorithm, and what a call costs.

#[cfg(all(feature = "digests", not(feature = "fips")))]
pub mod digests;
#[cfg(feature = "fips")]
mod fips;
#[cfg(all(feature = "crypto", not(feature = "fips")))]
pub mod signatures;

#[cfg(feature = "fips")]
pub use fips::{digests, extra, random, ready, signatures};

/// What an evaluation is charged for here beyond its bytes, where the FIPS module
/// takes much longer than the other builds.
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

/// The steps that the FIPS build adds to a call. This is not that build.
#[cfg(not(feature = "fips"))]
pub fn extra(_: Work) -> u64 {
    0
}

/// 128 bits by chance, for a name and not for a secret.
#[cfg(not(feature = "fips"))]
pub fn random() -> Result<u128, super::Failure> {
    use std::hash::{BuildHasher, RandomState};
    let half = |salt: u8| u128::from(RandomState::new().hash_one(salt));
    Ok(half(0) << 64 | half(1))
}

/// The digests that a policy may ask for by name.
#[cfg(any(feature = "digests", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// Which the FIPS module does not have.
    #[cfg(all(feature = "digests", not(feature = "fips")))]
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// A digest or a MAC: at most 64 bytes.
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

/// The digest within a signature, or within a token's MAC.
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
    /// Its public keys are read and shown, and used for nothing in any build:
    /// `aws-lc-rs` does not have it.
    P224,
    P256,
    P384,
    P521,
}

/// ML-DSA's three sizes.
#[cfg(any(feature = "crypto", feature = "fips"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    L44,
    L65,
    L87,
}

/// An RSA key's numbers, each without zeros before it. `qinv` undoes `q`.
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
