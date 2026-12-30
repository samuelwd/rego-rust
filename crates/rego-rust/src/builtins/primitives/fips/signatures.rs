//! Signatures, the MACs of tokens, and keys.
//!
//! OpenSSL reads a key from ASN.1 outside the module and passes its numbers to
//! the module, which signs, verifies, and derives.

use super::super::{Curve, Digest, Hash, Level, Padding, RsaParts, Sum};
use super::points::{self, Shape, shape};
use super::{MODULE_C, check, digests, fetched, is_unsupported, stopped, works};
use crate::builtins::Failure;
use crate::builtins::crypto::unable;
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{HasPrivate, HasPublic, KeyType, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
use openssl::rsa;
use openssl::sign::RsaPssSaltlen;

fn digest(hash: Hash, kind: KeyType) -> Result<Md, Failure> {
    let name = match hash {
        Hash::Sha256 => "SHA256",
        Hash::Sha384 => "SHA384",
        Hash::Sha512 => "SHA512",
    };
    fetched(name, &[kind])
}

/// Returns the result of an operation, or `None` if the module refused the
/// input. Returns an error if the module no longer works.
fn given<T>(made: Result<T, ErrorStack>) -> Result<Option<T>, Failure> {
    match made {
        Ok(made) => Ok(Some(made)),
        Err(_) => works().map(|()| None),
    }
}

/// Like [`given`], for a key that was requested from the module itself. Ends
/// the evaluation if the module has no approved algorithm for this kind of key.
fn raw<T>(made: Result<PKey<T>, ErrorStack>) -> Result<Option<PKey<T>>, Failure> {
    match made {
        Err(errors) if is_unsupported(&errors) => {
            works()?;
            unable("use a kind of key that the FIPS module has no approved algorithm for")
        }
        made => given(made),
    }
}

/// Sets the RSA padding. For PSS, the salt is as long as the digest, as RFC
/// 7518 requires and as in the other builds.
fn pad<T>(context: &mut PkeyCtxRef<T>, padding: Option<Padding>) -> Result<(), ErrorStack> {
    match padding {
        None => Ok(()),
        Some(Padding::Pkcs1) => context.set_rsa_padding(rsa::Padding::PKCS1),
        Some(Padding::Pss) => {
            context.set_rsa_padding(rsa::Padding::PKCS1_PSS)?;
            context.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        }
    }
}

/// Verifies a signature. A key that the module refuses ends the evaluation. A
/// signature that the module refuses is invalid.
fn verify<T: HasPublic>(
    digest: Option<&MdRef>,
    key: &PKeyRef<T>,
    padding: Option<Padding>,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    let mut context = MdCtx::new().map_err(stopped)?;
    let begun = context.digest_verify_init(digest, key);
    if begun.and_then(|settings| pad(settings, padding)).is_err() {
        works()?;
        return unable("check a signature by a key that the FIPS module refuses");
    }
    Ok(given(context.digest_verify(message, signature))?.unwrap_or(false))
}

fn sign<T: HasPrivate>(
    digest: Option<&MdRef>,
    key: &PKeyRef<T>,
    padding: Option<Padding>,
    message: &[u8],
) -> Result<Vec<u8>, Failure> {
    let made = || {
        let mut context = MdCtx::new()?;
        pad(context.digest_sign_init(digest, key)?, padding)?;
        let mut signature = Vec::new();
        context.digest_sign_to_vec(message, &mut signature)?;
        Ok(signature)
    };
    match given(made())? {
        Some(signature) => Ok(signature),
        None => unable("sign with a key that the FIPS module refuses"),
    }
}

fn point(shape: &Shape, point: &[u8]) -> Result<Option<PKey<Public>>, Failure> {
    given(PKey::public_key_from_der(&points::ec_public(shape, point)))
}

pub fn verify_ecdsa(
    curve: Curve,
    hash: Hash,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    let digest = digest(hash, KeyType::EC)?;
    let Some(shape) = shape(curve) else {
        return Ok(false);
    };
    match point(shape, key)? {
        Some(key) => verify(Some(&digest), &key, None, message, signature),
        None => Ok(false),
    }
}

/// Verifies a signature with a public key in raw bytes, requested from the
/// module itself.
fn verify_raw(
    kind: KeyType,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    check(&[], &[kind])?;
    let key = PKey::public_key_from_raw_bytes_ex(None, kind, Some(MODULE_C), key);
    match raw(key)? {
        Some(key) => verify(None, &key, None, message, signature),
        None => Ok(false),
    }
}

pub fn verify_ed25519(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, Failure> {
    verify_raw(KeyType::ED25519, key, message, signature)
}

fn ml_dsa(level: Level) -> KeyType {
    match level {
        Level::L44 => KeyType::ML_DSA_44,
        Level::L65 => KeyType::ML_DSA_65,
        Level::L87 => KeyType::ML_DSA_87,
    }
}

pub fn verify_ml_dsa(
    level: Level,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    verify_raw(ml_dsa(level), key, message, signature)
}

pub fn verify_rsa(
    [n, e]: [&[u8]; 2],
    padding: Padding,
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    let digest = digest(hash, KeyType::RSA)?;
    match given(PKey::public_key_from_der(&points::rsa_public(n, e)))? {
        Some(key) => verify(Some(&digest), &key, Some(padding), message, signature),
        None => Ok(false),
    }
}

fn tag(hash: Hash, secret: &[u8], message: &[u8]) -> Result<Sum, Failure> {
    digests::mac_by(&*digest(hash, KeyType::HMAC)?, secret, message)
}

pub fn mac(hash: Hash, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Failure> {
    Ok(tag(hash, secret, message)?.to_vec())
}

pub fn verify_mac(
    hash: Hash,
    secret: &[u8],
    message: &[u8],
    given: &[u8],
) -> Result<bool, Failure> {
    Ok(digests::same(&tag(hash, secret, message)?, given))
}

pub fn sha256(message: &[u8]) -> Result<Vec<u8>, Failure> {
    Ok(digests::digest(Digest::Sha256, message)?.to_vec())
}

pub fn is_on(curve: Curve, key: &[u8]) -> Result<bool, Failure> {
    check(&[], &[KeyType::EC])?;
    match shape(curve) {
        Some(shape) => Ok(point(shape, key)?.is_some()),
        None => Ok(false),
    }
}

pub fn is_ml_dsa(level: Level, key: &[u8]) -> Result<bool, Failure> {
    check(&[], &[ml_dsa(level)])?;
    let key = PKey::public_key_from_raw_bytes_ex(None, ml_dsa(level), Some(MODULE_C), key);
    Ok(raw(key)?.is_some())
}

/// The public key of a private key, or `None` if the private key is invalid.
type Derived = Result<Option<Vec<u8>>, Failure>;

fn ec_key(shape: &Shape, d: &[u8], point: &[u8]) -> Result<Option<PKey<Private>>, Failure> {
    if !shape.has(d) {
        return Ok(None);
    }
    let made = || {
        let group = EcGroup::from_curve_name(shape.nid)?;
        let point = EcPoint::from_bytes(&group, point, &mut *BigNumContext::new()?)?;
        // OpenSSL clears every copy of a number from `new_secure`. Reading the
        // key from ASN.1 instead leaves an uncleared copy in memory.
        let mut number = Hidden(BigNum::new_secure()?);
        number.0.copy_from_slice(d)?;
        PKey::from_ec_key(EcKey::from_private_components(&group, &number.0, &point)?)
    };
    given(made())
}

/// Derives the public key of `d` with ECDH, because the `openssl` crate has no
/// call that derives it in the module. The shared secret of `d` and the base
/// point `G` is the `x` of `d * G`. Two points have this `x`. The right one is
/// the one that verifies a signature made with `d`.
pub fn ec_public(curve: Curve, d: &[u8]) -> Derived {
    let digest = digest(Hash::Sha256, KeyType::EC)?;
    let Some(shape) = shape(curve) else {
        return Ok(None);
    };
    let base = shape.base();
    let (Some(key), Some(peer)) = (ec_key(shape, d, &base)?, point(shape, &base)?) else {
        return Ok(None);
    };
    let agreed = || {
        let mut context = PkeyCtx::new(&key)?;
        context.derive_init()?;
        context.derive_set_peer(&peer)?;
        let mut x = Vec::new();
        context.derive_to_vec(&mut x)?;
        Ok(x)
    };
    let x = agreed().map_err(stopped)?;
    const PROBE: &[u8] = b"which of two points";
    let signature = sign(Some(&digest), &key, None, PROBE)?;
    for candidate in shape.points(&x) {
        let Some(public) = point(shape, &candidate)? else {
            continue;
        };
        if verify(Some(&digest), &public, None, PROBE, &signature)? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Returns the public key of a private key that the module holds.
fn half(key: Option<PKey<Private>>) -> Derived {
    let public = key.map(|key| key.raw_public_key());
    public.transpose().map_err(stopped)
}

/// Reads a private key from its raw bytes, requested from the module itself.
fn private(kind: KeyType, bytes: &[u8]) -> Result<Option<PKey<Private>>, Failure> {
    check(&[], &[kind])?;
    let key = PKey::private_key_from_raw_bytes_ex(None, kind, Some(MODULE_C), bytes);
    raw(key)
}

/// Returns the public key of an X25519 private key. Ends the evaluation if the
/// module doesn't have X25519 as an approved algorithm, as is the case for
/// OpenSSL's module.
pub fn x25519_public(d: &[u8]) -> Derived {
    half(private(KeyType::X25519, d)?)
}

pub fn ed25519_public(seed: &[u8]) -> Derived {
    half(private(KeyType::ED25519, seed)?)
}

pub fn ml_dsa_public(level: Level, seed: &[u8]) -> Derived {
    check(&[], &[ml_dsa(level)])?;
    let key = PKey::private_key_from_seed(None, ml_dsa(level), Some(MODULE_C), seed);
    half(raw(key)?)
}

/// A signature, or `None` for an invalid or mismatched key. If the module
/// refuses the signing operation, the evaluation ends with an error.
type Signed = Result<Option<Vec<u8>>, Failure>;

/// Returns the two numbers of an ECDSA signature, `r` and `s`, one after the
/// other. Returns `None` if `public` isn't the public key of `d`, because the
/// signature then doesn't verify.
pub fn sign_ecdsa(curve: Curve, hash: Hash, d: &[u8], public: &[u8], message: &[u8]) -> Signed {
    let digest = digest(hash, KeyType::EC)?;
    let Some(shape) = shape(curve) else {
        return Ok(None);
    };
    let (Some(key), Some(public)) = (ec_key(shape, d, public)?, point(shape, public)?) else {
        return Ok(None);
    };
    let signature = sign(Some(&digest), &key, None, message)?;
    if !verify(Some(&digest), &public, None, message, &signature)? {
        return Ok(None);
    }
    let side_by_side = || {
        let both = EcdsaSig::from_der(&signature)?;
        let size = i32::try_from(d.len()).unwrap_or(0);
        Ok([both.r().to_vec_padded(size)?, both.s().to_vec_padded(size)?].concat())
    };
    side_by_side().map(Some).map_err(stopped)
}

pub fn sign_ed25519(seed: &[u8], public: &[u8], message: &[u8]) -> Signed {
    let Some(key) = private(KeyType::ED25519, seed)? else {
        return Ok(None);
    };
    if key.raw_public_key().map_err(stopped)? != public {
        return Ok(None);
    }
    sign(None, &key, None, message).map(Some)
}

pub fn sign_rsa(key: &RsaParts<'_>, padding: Padding, hash: Hash, message: &[u8]) -> Signed {
    let digest = digest(hash, KeyType::RSA)?;
    if !given(is_whole(key))?.unwrap_or(false) {
        return Ok(None);
    }
    let numbers = [key.n, key.e, key.d, key.p, key.q, key.dp, key.dq, key.qinv];
    match given(PKey::private_key_from_pkcs8(&points::rsa_private(numbers)))? {
        Some(key) => sign(Some(&digest), &key, Some(padding), message).map(Some),
        None => Ok(None),
    }
}

/// A secret number of a private key. It's cleared when it's dropped. OpenSSL
/// uses constant-time arithmetic for a number from [`Hidden::of`].
struct Hidden(BigNum);

impl Hidden {
    fn of(bytes: &[u8]) -> Result<Hidden, ErrorStack> {
        let mut number = BigNum::from_slice(bytes)?;
        number.set_const_time();
        Ok(Hidden(number))
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// Whether the numbers of an RSA key belong together, which the module doesn't
/// check: `n` is `p * q`; `d`, `dP`, and `dQ` are inverses of `e`; and `qInv`
/// is the inverse of `q`. OpenSSL does this arithmetic outside the module.
fn is_whole(key: &RsaParts<'_>) -> Result<bool, ErrorStack> {
    let mut context = BigNumContext::new()?;
    let one = BigNum::from_u32(1)?;
    let (n, e) = (BigNum::from_slice(key.n)?, BigNum::from_slice(key.e)?);
    let (p, q) = (Hidden::of(key.p)?, Hidden::of(key.q)?);
    let mut product = Hidden::of(&[])?;
    product.0.checked_mul(&p.0, &q.0, &mut context)?;
    if product.0 != n {
        return Ok(false);
    }
    let mut undoes = |a: &BigNumRef, b: &BigNumRef, by: &BigNumRef| {
        let mut left = Hidden::of(&[])?;
        left.0.mod_mul(a, b, by, &mut context)?;
        Ok::<bool, ErrorStack>(left.0 == one)
    };
    let d = Hidden::of(key.d)?;
    for (prime, part) in [(key.p, key.dp), (key.q, key.dq)] {
        let (mut before, part) = (Hidden::of(prime)?, Hidden::of(part)?);
        before.0.sub_word(1)?;
        if part.0 >= before.0 || !undoes(&part.0, &e, &before.0)? || !undoes(&d.0, &e, &before.0)? {
            return Ok(false);
        }
    }
    let qinv = Hidden::of(key.qinv)?;
    Ok(qinv.0 < p.0 && undoes(&qinv.0, &q.0, &p.0)?)
}
