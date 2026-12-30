//! The feature `fips`: everything cryptographic is asked of the OpenSSL FIPS
//! module that the host has made its process's default, through the `openssl`
//! crate. Nothing here falls back to another implementation, and nothing changes
//! the process's OpenSSL settings.
//!
//! Digests, the keys of Ed25519, X25519 and ML-DSA, and a new key are asked of the
//! module itself, with `MODULE`. The `openssl` crate has no such call for the keys
//! of RSA, EC and HMAC, or for any signature, MAC or shared secret: those go where
//! the process's default sends them. That is why `ready` asks, before each
//! operation, whether the default is the module and whether another provider could
//! answer for what the operation uses.
//!
//! One thing it cannot see: an OpenSSL engine (deprecated since 3.0) that the host
//! has made the default for an algorithm. OpenSSL then asks the engine, even for a
//! digest that was asked for with `MODULE`.

pub mod digests;
mod points;
pub mod signatures;

use super::{Curve, Level, Work};
use crate::builtins::Failure;
use crate::error::{EvalCode, Fault};
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{KeyType, PKey};
use openssl::pkey_ctx::PkeyCtx;
use std::ffi::CStr;
use zeroize::Zeroizing;

/// What an algorithm must have to be asked for by name.
const MODULE: &str = "provider=fips,fips=yes";
const MODULE_C: &CStr = c"provider=fips,fips=yes";

/// Every provider but the module.
const OTHERS: &str = "provider!=fips";
const OTHERS_C: &CStr = c"provider!=fips";

/// The digests and the kinds of keys that this library uses, by OpenSSL's names. An
/// X25519 key is asked of the module itself and used for nothing.
const DIGESTS: [&str; 4] = ["SHA1", "SHA256", "SHA384", "SHA512"];
const KEYS: [(KeyType, &str); 8] = [
    (KeyType::HMAC, "HMAC"),
    (KeyType::RSA, "RSA"),
    (KeyType::RSA_PSS, "RSA-PSS"),
    (KeyType::EC, "EC"),
    (KeyType::ED25519, "ED25519"),
    (KeyType::ML_DSA_44, "ML-DSA-44"),
    (KeyType::ML_DSA_65, "ML-DSA-65"),
    (KeyType::ML_DSA_87, "ML-DSA-87"),
];

/// Why the module cannot be used, for the host's operator.
pub type Unready = String;

/// The steps that a call here costs beyond those of the other builds, which are
/// about one for each tenth of a microsecond. Measured with OpenSSL's module.
pub fn extra(work: Work) -> u64 {
    match work {
        Work::Digest => 40,
        Work::Mac => 60,
        Work::Random => 1000,
        Work::Aws => 300,
        Work::EcRead(curve) => match curve {
            Curve::P224 => 0,
            Curve::P256 => 1000,
            Curve::P384 => 14_000,
            Curve::P521 => 44_000,
        },
        Work::EcSign(curve) => match curve {
            Curve::P224 | Curve::P256 => 200,
            Curve::P384 => 9000,
            Curve::P521 => 18_000,
        },
        Work::EcVerify(curve) => match curve {
            Curve::P224 => 0,
            Curve::P256 => 200,
            Curve::P384 => 2500,
            Curve::P521 => 6000,
        },
        Work::MlDsaRead(level) => match level {
            Level::L44 => 1500,
            Level::L65 => 11_500,
            Level::L87 => 13_000,
        },
    }
}

/// Whether what this process asks OpenSSL for by name alone comes from a FIPS
/// module, and only what is approved there:
///
/// - SHA-256 by name alone must be what the module gives when it is asked itself.
/// - MD5, which no module has, must be refused by name alone. So must X25519, which
///   OpenSSL's module has and does not approve. Both are when `fips=yes` is the
///   default property.
/// - No other provider may have a digest or a kind of key that this library uses
///   and call it approved. OpenSSL's own provider does not, so that one may be
///   loaded too.
pub fn ready() -> Result<(), Unready> {
    let keys = KEYS.map(|(key, _)| key);
    ready_for(&DIGESTS, &keys)
}

/// The same for what one operation uses.
///
/// The kinds of keys are asked for because signatures and MACs cannot be. That is
/// enough: OpenSSL signs, checks and agrees with a key only in a provider that has
/// the key's kind too. A key that the module holds does not keep them there.
fn ready_for(digests: &[&str], keys: &[KeyType]) -> Result<(), Unready> {
    // What failed earlier on this thread, in the host's own code, would be taken
    // for the reason of what fails here.
    drop(ErrorStack::get());
    let module = Md::fetch(None, "SHA256", Some(MODULE)).map_err(|errors| {
        let why = "no OpenSSL provider named `fips` is loaded and working";
        format!("{why} ({})", codes(&errors))
    })?;
    match Md::fetch(None, "SHA256", None) {
        Ok(default) if std::ptr::eq::<MdRef>(&*module, &*default) => {}
        _ => return Err("the OpenSSL default for SHA256 isn't the FIPS module's".into()),
    }
    if has_x25519(None) && !has_x25519(Some(MODULE_C)) || !is_refused("MD5", None) {
        let why = "`default_properties` isn't `fips=yes` in the OpenSSL configuration";
        return Err(why.into());
    }
    let others = digests.iter().find(|name| !is_refused(name, Some(OTHERS)));
    let kinds = || KEYS.iter().filter(|(key, _)| keys.contains(key));
    let others = others.copied().or_else(|| {
        kinds()
            .find(|(key, _)| !is_the_modules(*key))
            .map(|(_, name)| *name)
    });
    match others {
        Some(name) => Err(format!("another provider also has {name} with `fips=yes`")),
        None => Ok(()),
    }
}

/// Whether no other provider has this kind of key. What is asked for is no key of
/// any kind, so a provider that has the kind refuses it for a reason of its own.
fn is_the_modules(kind: KeyType) -> bool {
    let key = PKey::public_key_from_raw_bytes_ex(None, kind, Some(OTHERS_C), &[]);
    key.is_err_and(|errors| is_unsupported(&errors))
}

/// OpenSSL's codes and its own words for them, which hold nothing of a policy's.
fn codes(errors: &ErrorStack) -> String {
    let one = |error: &openssl::error::Error| {
        let reason = error.reason().unwrap_or("no reason");
        format!("{:08X} {reason}", error.code())
    };
    let all: Vec<String> = errors.errors().iter().take(4).map(one).collect();
    match all.is_empty() {
        true => "no OpenSSL error".into(),
        false => format!("OpenSSL error {}", all.join(", ")),
    }
}

/// Whether OpenSSL says that it has no such thing. That is then its first error: a
/// provider that has the thing and can't do what is asked fails for another reason.
fn is_unsupported(errors: &ErrorStack) -> bool {
    let first = errors.errors().first();
    first.is_some_and(|error| error.reason() == Some("unsupported"))
}

/// Ed25519's base point, which is a public key.
const BASE: [u8; 32] = {
    let mut base = [0x66; 32];
    base[0] = 0x58;
    base
};

fn has_x25519(properties: Option<&CStr>) -> bool {
    PKey::public_key_from_raw_bytes_ex(None, KeyType::X25519, properties, &[9; 32]).is_ok()
}

fn is_refused(name: &str, properties: Option<&str>) -> bool {
    Md::fetch(None, name, properties).is_err_and(|errors| is_unsupported(&errors))
}

/// Ends the evaluation, strict or not.
fn lost(why: &str) -> Failure {
    let message = format!("the OpenSSL FIPS module can't be used: {why}");
    Fault::new(EvalCode::Fips, message).into()
}

/// Before an operation with these digests and kinds of keys.
fn check(digests: &[&str], keys: &[KeyType]) -> Result<(), Failure> {
    ready_for(digests, keys).map_err(|why| lost(&why))
}

/// A step of the module's that nothing a policy gives can make fail.
fn stopped(errors: ErrorStack) -> Failure {
    lost(&format!("an operation failed ({})", codes(&errors)))
}

/// The module's digest of this name, to be used with these kinds of keys.
fn fetched(name: &str, keys: &[KeyType]) -> Result<Md, Failure> {
    check(&[name], keys)?;
    Md::fetch(None, name, Some(MODULE)).map_err(stopped)
}

fn digested(digest: &MdRef, message: &[u8], out: &mut [u8; 64]) -> Result<usize, ErrorStack> {
    let mut context = MdCtx::new()?;
    context.digest_init(digest)?;
    context.digest_update(message)?;
    context.digest_final(out)
}

/// Asked when the module refuses what it was given: that is an answer only while
/// the module still works. After a failed self-test it refuses everything.
fn works() -> Result<(), Failure> {
    let digest = fetched("SHA256", &[])?;
    digested(&digest, b"", &mut [0; 64]).map_err(stopped)?;
    Ok(())
}

/// 32 bytes that nobody can guess. They are the seed of a new Ed25519 key, which
/// the module draws from its own generator and which is used for nothing else.
///
/// `RAND_priv_bytes` would not do. `fips=yes` as the default property does not
/// choose who answers it: a host's own method does, or a generator that another
/// provider made before the property was set, and `ready` can see neither.
///
/// `PKey::generate_ed25519` would ask the default. What a key that the module
/// holds is the pattern of, the module makes.
fn unguessable() -> Result<Zeroizing<Vec<u8>>, Failure> {
    check(&[], &[KeyType::ED25519])?;
    let made = || {
        let kind = KeyType::ED25519;
        let pattern = PKey::public_key_from_raw_bytes_ex(None, kind, Some(MODULE_C), &BASE)?;
        let mut context = PkeyCtx::new(&pattern)?;
        context.keygen_init()?;
        context.keygen()?.raw_private_key()
    };
    let bytes = made();
    let bytes = Zeroizing::new(bytes.map_err(stopped)?);
    match bytes.len() {
        32 => Ok(bytes),
        _ => Err(lost("a new key has the wrong length")),
    }
}

pub fn random() -> Result<u128, Failure> {
    let bytes = unguessable()?;
    let Some(first) = bytes.first_chunk() else {
        return Err(lost("a new key has the wrong length"));
    };
    Ok(u128::from_be_bytes(*first))
}
