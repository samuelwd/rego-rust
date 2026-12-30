//! The cryptography of the `fips` feature. All of it comes from the OpenSSL
//! FIPS module, through the `openssl` crate. The program has to configure the
//! module as the default provider of its process. Nothing here falls back to
//! another implementation or changes the OpenSSL settings of the process.
//!
//! Digests, Ed25519, X25519, and ML-DSA keys, and new keys are requested from
//! the module itself, with [`MODULE`]. The `openssl` crate can't do that for
//! RSA, EC, and HMAC keys, or for any signature, MAC, or shared secret: OpenSSL
//! selects their provider by the default properties of the process. That's why
//! [`ready_for`] checks before each operation that the module is the default,
//! and that no other provider has the algorithms that the operation uses.
//!
//! These checks don't detect an OpenSSL engine (deprecated since 3.0) that the
//! program made the default for an algorithm. OpenSSL then uses the engine,
//! even for a digest that was requested with [`MODULE`].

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

/// Requests an algorithm from the FIPS module itself.
const MODULE: &str = "provider=fips,fips=yes";
const MODULE_C: &CStr = c"provider=fips,fips=yes";

/// Matches every provider except the module. OpenSSL also applies the process's
/// default properties, so this finds a provider that could be selected instead
/// of the module.
const OTHERS: &str = "provider!=fips";
const OTHERS_C: &CStr = c"provider!=fips";

/// The digests and the kinds of keys that this library uses, with OpenSSL's
/// names. X25519 isn't listed, because its keys are requested from the module
/// itself and used for no operation.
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

/// Why the module can't be used, as a message for the operator of the program.
pub type Unready = String;

/// Returns the steps that an operation costs in addition to those in other
/// builds. One step is about a tenth of a microsecond. Measured with OpenSSL's
/// module.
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

/// Checks that OpenSSL uses a FIPS module, and only its approved algorithms,
/// when this process requests an algorithm by name only:
///
/// - SHA-256 requested by name only must be the same object as SHA-256
///   requested from the module itself.
/// - MD5 requested by name only must be refused, because no module has it.
///   X25519 must be refused too, because OpenSSL's module has it but not as an
///   approved algorithm, unless the module offers it as approved. OpenSSL
///   refuses both if `fips=yes` is the default property.
/// - No other provider can have a digest or a kind of key that this library
///   uses with the property `fips=yes`. OpenSSL's `default` provider has none
///   with this property, so the program can load it too.
pub fn ready() -> Result<(), Unready> {
    let keys = KEYS.map(|(key, _)| key);
    ready_for(&DIGESTS, &keys)
}

/// Does the checks of [`ready`] for the digests and the kinds of keys that one
/// operation uses.
///
/// The checks request keys because the `openssl` crate can't request signatures
/// and MACs by property. That's enough: OpenSSL signs, verifies, and derives
/// only in a provider that also has the kind of key. It isn't enough that the
/// module holds the key, because OpenSSL can pass the key to another provider
/// for the operation.
fn ready_for(digests: &[&str], keys: &[KeyType]) -> Result<(), Unready> {
    // Errors that the program left on this thread would be taken for the reason
    // of a failure here.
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

/// Whether no other provider has this kind of key. The requested key is empty
/// and therefore always invalid, so a provider that has this kind of key
/// returns another error than `unsupported`.
fn is_the_modules(kind: KeyType) -> bool {
    let key = PKey::public_key_from_raw_bytes_ex(None, kind, Some(OTHERS_C), &[]);
    key.is_err_and(|errors| is_unsupported(&errors))
}

/// Returns OpenSSL's error codes and reasons, which contain nothing from the
/// policy or its input.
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

/// Whether OpenSSL has no provider for the requested algorithm. Its first error
/// is then `unsupported`. A provider that has the algorithm and can't do the
/// operation returns another error first.
fn is_unsupported(errors: &ErrorStack) -> bool {
    let first = errors.errors().first();
    first.is_some_and(|error| error.reason() == Some("unsupported"))
}

/// The base point of Ed25519, which is a valid public key.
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

/// Returns an error that ends the evaluation, even without strict mode.
fn lost(why: &str) -> Failure {
    let message = format!("the OpenSSL FIPS module can't be used: {why}");
    Fault::new(EvalCode::Fips, message).into()
}

/// Checks the module before an operation with these digests and kinds of keys.
fn check(digests: &[&str], keys: &[KeyType]) -> Result<(), Failure> {
    ready_for(digests, keys).map_err(|why| lost(&why))
}

/// The error for a failed operation of the module that no input from a policy
/// can cause.
fn stopped(errors: ErrorStack) -> Failure {
    lost(&format!("an operation failed ({})", codes(&errors)))
}

/// Checks the module for an operation with this digest and these kinds of keys,
/// and returns the module's digest.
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

/// Checks that the module still works. Called after the module refused an
/// input: after a failed self-test it refuses everything, so the refusal would
/// say nothing about the input.
fn works() -> Result<(), Failure> {
    let digest = fetched("SHA256", &[])?;
    digested(&digest, b"", &mut [0; 64]).map_err(stopped)?;
    Ok(())
}

/// Returns 32 unpredictable bytes. They are the seed of a new Ed25519 key,
/// which the module generates with its own random number generator. The key
/// isn't used for anything else.
///
/// `RAND_priv_bytes` isn't used, because the default property `fips=yes`
/// doesn't select its generator. The program can replace the generator with
/// `RAND_set_rand_method`, and another provider can have created it before the
/// property was set. [`ready`] detects neither.
///
/// `PKey::generate_ed25519` isn't used either, because it selects a provider by
/// the default properties. With a context for a key that the module holds, the
/// module generates the new key.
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
