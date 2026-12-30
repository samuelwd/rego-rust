//! All cryptography that this library uses from other crates: digests, MACs,
//! signatures, keys, and random numbers. No other file calls such a crate,
//! except for the TLS of `http.send`.
//!
//! The rules for their use are in `sign.rs` and `keys.rs`: which key can be
//! used with which algorithm, and what a call costs.

#[cfg(any(feature = "crypto", feature = "fips-aws-lc"))]
pub mod aws_lc;
#[cfg(all(
    feature = "digests",
    not(any(feature = "fips", feature = "fips-aws-lc"))
))]
pub mod digests;
#[cfg(feature = "fips")]
mod fips;
#[cfg(feature = "fips-aws-lc")]
mod fips_aws_lc;

#[cfg(all(
    feature = "crypto",
    not(any(feature = "fips", feature = "fips-aws-lc"))
))]
pub use aws_lc as signatures;
#[cfg(feature = "fips")]
pub use fips::{digests, extra, random, ready, signatures};
#[cfg(feature = "fips-aws-lc")]
pub use fips_aws_lc::{digests, extra, random, ready, signatures};

/// Whether this build uses a FIPS module.
pub const FIPS: bool = cfg!(any(feature = "fips", feature = "fips-aws-lc"));

/// The name of the library whose FIPS module this build uses, for error
/// messages.
#[cfg(any(feature = "fips", feature = "fips-aws-lc"))]
pub const MODULE: &str = if cfg!(feature = "fips") {
    "OpenSSL"
} else {
    "AWS-LC"
};

/// An operation that takes much longer in OpenSSL's FIPS module than in the other
/// builds. [`extra`] returns the steps that it costs in addition to those for
/// its bytes.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "fips"), allow(dead_code))]
pub enum Work {
    Digest,
    Mac,
    Random,
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    Aws,
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    EcRead(Curve),
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    EcSign(Curve),
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    EcVerify(Curve),
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    MlDsaRead(Level),
}

/// Returns the steps that a FIPS build adds to an operation. In this build
/// there are none.
#[cfg(not(any(feature = "fips", feature = "fips-aws-lc")))]
pub fn extra(_: Work) -> u64 {
    0
}

/// Returns 128 random bits for a UUID. They come from the standard library and
/// aren't suitable for a secret.
#[cfg(not(any(feature = "fips", feature = "fips-aws-lc")))]
pub fn random() -> Result<u128, super::Failure> {
    use std::hash::{BuildHasher, RandomState};
    let half = |salt: u8| u128::from(RandomState::new().hash_one(salt));
    Ok(half(0) << 64 | half(1))
}

/// The digests that a policy can request by name.
#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// Not in a FIPS build, because it isn't approved.
    #[cfg(all(
        feature = "digests",
        not(any(feature = "fips", feature = "fips-aws-lc"))
    ))]
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// A digest or a MAC of at most 64 bytes.
#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
pub struct Sum {
    bytes: [u8; 64],
    length: usize,
}

#[cfg(any(feature = "digests", feature = "fips-aws-lc"))]
impl Sum {
    fn of(from: &[u8]) -> Sum {
        let mut bytes = [0; 64];
        let length = from.len().min(bytes.len());
        bytes[..length].copy_from_slice(&from[..length]);
        Sum { bytes, length }
    }
}

#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
impl std::ops::Deref for Sum {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// The digest that a signature or the MAC of a token uses.
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    Pkcs1,
    Pss,
}

#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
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
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    L44,
    L65,
    L87,
}

/// The numbers of an RSA key, each without leading zeros. `qinv` is the inverse
/// of `q` modulo `p`.
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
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
