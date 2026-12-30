//! Reads JSON Web Keys like the library that OPA uses (`lestrrat-go/jwx` 3.3).
//! <https://www.rfc-editor.org/rfc/rfc7517>
//!
//! If one key of a set is invalid, the whole set is an error. The certificates
//! in `x5c` must be well formed, but they are never trusted.

use super::keys::{self, Curve, Private, Public, RsaPrivate, RsaPublic};
use super::secret::{self, First, Json};
use super::{
    Context, Failure, MAX_BITS, STANDARD, Secret, URL, cert, failed, from_base64, to_base64url,
    too_large, unable,
};
use crate::value::Value;

/// The maximum number of keys in one `keys` array, as in OPA's library.
const MAX_KEYS: usize = 1000;
/// The limit on the nesting of a set in OPA's library. The deepest value must
/// be inside fewer lists and objects than this.
const MAX_DEPTH: u16 = 300;
/// The maximum number of certificates with one key in OPA's library, and the
/// maximum size of each in bytes.
const MAX_CHAIN: usize = 10;
const MAX_CERTIFICATE: usize = 256 * 1024;

/// The content of a key.
pub enum Material {
    Public(Public),
    Private(Private),
    Mac(Secret),
}

pub struct Jwk {
    /// Empty if the key has no `alg`.
    pub alg: String,
    pub kid: String,
    pub material: Material,
}

/// Every algorithm that a key can name, including those that aren't for
/// signatures.
const ALGORITHMS: &str = " ES256 ES256K ES384 ES512 EdDSA Ed25519 HS256 HS384 HS512 none PS256 \
    PS384 PS512 RS256 RS384 RS512 RSA1_5 RSA-OAEP RSA-OAEP-256 RSA-OAEP-384 RSA-OAEP-512 A128KW \
    A192KW A256KW dir ECDH-ES ECDH-ES+A128KW ECDH-ES+A192KW ECDH-ES+A256KW A128GCMKW A192GCMKW \
    A256GCMKW PBES2-HS256+A128KW PBES2-HS384+A192KW PBES2-HS512+A256KW A128CBC-HS256 \
    A192CBC-HS384 A256CBC-HS512 A128GCM A192GCM A256GCM ";

/// Reads a single key, or the keys of a set.
pub fn parse(context: &mut Context, text: &str) -> Result<Vec<Jwk>, Failure> {
    let first = First::parse(context, text, "a key is neither PEM nor JSON")?;
    read(context, &first)
}

/// Like `parse`, for a document that was already read. Text after a single key
/// is ignored, but text after a set is an error.
pub fn read(context: &mut Context, first: &First) -> Result<Vec<Jwk>, Failure> {
    if first.huge {
        return failed("a key holds a number out of range");
    }
    let Json::Object(_) = first.json else {
        return failed("a JWK must be an object");
    };
    let mut out = Vec::new();
    // If the member `keys` is repeated, the keys of all of them are used.
    let sets = last(&first.json, "keys", |keys| {
        let Json::List(keys) = keys else {
            return failed("the keys of a JWK set must be an array");
        };
        if keys.len() > MAX_KEYS {
            return failed("too many keys in a JWK set");
        }
        out.extend(keys);
        Ok(())
    })?;
    if sets.is_none() {
        return Ok(vec![one(context, &first.json)?]);
    }
    if !first.alone {
        return failed("extra data after a JWK set");
    }
    if first.depth >= MAX_DEPTH {
        return failed("a JWK set nests too deep");
    }
    out.into_iter().map(|key| one(context, key)).collect()
}

/// Returns the last member with this name. OPA's library reads each member in
/// turn, so an invalid one makes the key an error even if a valid one follows.
fn last<'a, T>(
    key: &'a Json,
    name: &str,
    read: impl FnMut(&'a Json) -> Result<T, Failure>,
) -> Result<Option<T>, Failure> {
    let entries = key.entries().iter();
    let named = entries.filter(|(k, _)| k == name).map(|(_, v)| v);
    named.map(read).try_fold(None, |_, value| value.map(Some))
}

/// Returns a string member. As in Go, `null` is read as an empty string.
fn words<'a>(key: &'a Json, name: &str) -> Result<Option<&'a str>, Failure> {
    last(key, name, |value| text(value, name))
}

fn text<'a>(value: &'a Json, name: &str) -> Result<&'a str, Failure> {
    match value {
        Json::Null => Ok(""),
        Json::Text(text) => Ok(text),
        _ => failed(format!("a JWK's {name:?} must be a string")),
    }
}

/// Decodes a member from standard base64 or base64url, with or without padding.
fn bytes(key: &Json, name: &str) -> Result<Option<Secret>, Failure> {
    last(key, name, |value| decoded(text(value, name)?))
}

fn decoded(text: &str) -> Result<Secret, Failure> {
    if text.len() > MAX_BITS {
        return too_large("a part of a JWK");
    }
    let padded = text.ends_with('=');
    if !padded && text.contains('=') {
        return failed("a part of a JWK is not base64");
    }
    let mut text = secret::joined(text.as_bytes(), b"\r\n");
    if padded && !text.len().is_multiple_of(4) {
        return failed("a part of a JWK is not base64");
    }
    let decoded = if text.iter().any(|b| matches!(b, b'+' | b'/')) {
        if !padded {
            let missing = (4 - text.len() % 4) % 4 % 3;
            text.extend(&b"=="[..missing]);
        }
        secret::decode(&STANDARD, &text)
    } else {
        secret::decode(&URL, &text)
    };
    match decoded {
        Some(bytes) => Ok(bytes),
        None => failed("a part of a JWK is not base64"),
    }
}

fn need(key: &Json, name: &str) -> Result<Secret, Failure> {
    match bytes(key, name)? {
        Some(bytes) if !bytes.is_empty() => Ok(bytes),
        _ => failed(format!("a JWK lacks {name:?}")),
    }
}

fn one(context: &mut Context, key: &Json) -> Result<Jwk, Failure> {
    context.tick(5)?;
    // Go ignores the case of `kty` and `d`, but not of other names.
    let folded = |name: &'static str| {
        let entries = key.entries().iter();
        entries.filter(move |(k, _)| k.eq_ignore_ascii_case(name))
    };
    // OPA uses the last `kty` in any spelling, but ignores a `null` in a
    // different spelling. This engine reads the key only if all entries have
    // the same spelling and the same type.
    let mut types = folded("kty")
        .filter(|(k, v)| k == "kty" || !matches!(v, Json::Null))
        .map(|(k, v)| Some((k, v.as_text()?)));
    let first = types.next().flatten();
    let alike = types.all(|other| other == first);
    if !alike && folded("kty").any(|(k, _)| k != "kty") {
        return unable("read a key that names its type in two ways");
    }
    let Some((_, kty)) = first.filter(|_| alike) else {
        return failed("a JWK lacks \"kty\", or has two that differ");
    };
    let private = folded("d").next().is_some();
    let kid = words(key, "kid")?.unwrap_or_default().to_string();
    for name in ["use", "x5t", "x5t#S256", "x5u"] {
        words(key, name)?;
    }
    let alg = last(key, "alg", |value| match value {
        Json::Text(alg) if known(alg) => Ok(alg.to_string()),
        _ => failed("a JWK names an unknown algorithm"),
    })?;
    let alg = alg.unwrap_or_default();
    last(key, "key_ops", operations)?;
    last(key, "x5c", |value| chain(context, value))?;
    let material = match kty {
        "oct" => Material::Mac(need(key, "k")?),
        "RSA" => rsa(key, private)?,
        "EC" => ec(context, key, private)?,
        "OKP" => okp(context, key, private)?,
        _ => return failed("a JWK is of an unknown type"),
    };
    Ok(Jwk { alg, kid, material })
}

fn known(alg: &str) -> bool {
    ALGORITHMS
        .split_ascii_whitespace()
        .any(|known| known == alg)
}

fn operations(value: &Json) -> Result<(), Failure> {
    match value {
        Json::Null => Ok(()),
        Json::List(list) if list.iter().all(|op| op.as_text().is_some()) => Ok(()),
        _ => failed("a JWK's \"key_ops\" must be an array of strings"),
    }
}

fn chain(context: &mut Context, value: &Json) -> Result<(), Failure> {
    let Json::List(chain) = value else {
        return failed("a JWK's \"x5c\" must be an array of certificates");
    };
    if chain.len() > MAX_CHAIN {
        return failed("too many certificates in a JWK's \"x5c\"");
    }
    for one in chain {
        let Some(text) = one.as_text() else {
            return failed("a JWK's \"x5c\" must be an array of certificates");
        };
        let bytes = from_base64(text)?;
        if bytes.len() > MAX_CERTIFICATE {
            return failed("a certificate in a JWK's \"x5c\" is too long");
        }
        cert::parse(context, &bytes)?;
    }
    Ok(())
}

fn without_zeros(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn rsa(key: &Json, private: bool) -> Result<Material, Failure> {
    let n = without_zeros(&need(key, "n")?);
    let e = without_zeros(&need(key, "e")?);
    let number = e.iter().fold(0, |n: u64, b| n << 8 | u64::from(*b));
    let Some(e) = i64::try_from(number).ok().filter(|_| e.len() <= 8) else {
        return failed("a JWK's RSA exponent is too large");
    };
    if n.is_empty() || e & 1 == 0 {
        return failed("a JWK's RSA modulus or exponent is not sound");
    }
    if n.len() > MAX_BITS / 8 {
        return too_large("a JWK's RSA modulus");
    }
    let public = RsaPublic { n, e };
    if !private {
        return Ok(Material::Public(Public::Rsa(public)));
    }
    let d = need(key, "d")?;
    let prime = |name| match bytes(key, name)? {
        Some(prime) => Ok(prime),
        None => failed(format!("a JWK lacks {name:?}")),
    };
    Ok(Material::Private(Private::Rsa(RsaPrivate {
        public,
        d,
        primes: vec![prime("p")?, prime("q")?],
        given: [bytes(key, "dp")?, bytes(key, "dq")?, bytes(key, "qi")?],
    })))
}

/// The curves that OPA's library knows. If `crv` is repeated, every one of them
/// must be in this list.
const CURVES: [&str; 7] = [
    "P-256", "P-384", "P-521", "Ed25519", "Ed448", "X25519", "X448",
];

fn curve(key: &Json) -> Result<&str, Failure> {
    let curve = last(key, "crv", |value| match text(value, "crv")? {
        curve if CURVES.contains(&curve) => Ok(curve),
        _ => failed("a JWK's curve is unknown"),
    })?;
    Ok(curve.unwrap_or_default())
}

fn ec(context: &mut Context, key: &Json, private: bool) -> Result<Material, Failure> {
    let Some(curve) = Curve::named(curve(key)?) else {
        return failed("a JWK's curve is not one of P-256, P-384 and P-521");
    };
    let mut point = vec![4];
    point.extend(&*need(key, "x")?);
    let x = point.len() - 1;
    point.extend(&*need(key, "y")?);
    context.tick(100)?;
    if x != curve.size() || !curve.holds(&point)? {
        return failed("a JWK's point is not on its curve");
    }
    if !private {
        return Ok(Material::Public(Public::Ec { curve, point }));
    }
    let d = need(key, "d")?;
    if d.len() != curve.size() {
        return failed("a JWK's private key is not of its curve's length");
    }
    Ok(Material::Private(Private::Ec { curve, d, point }))
}

fn okp(context: &mut Context, key: &Json, private: bool) -> Result<Material, Failure> {
    let curve = curve(key)?;
    if !matches!(curve, "Ed25519" | "X25519") {
        return failed("a JWK's curve is not one of Ed25519 and X25519");
    }
    let x = need(key, "x")?;
    if x.len() != 32 {
        return failed("a JWK's public key is not of its curve's length");
    }
    if !private {
        return Ok(Material::Public(match curve {
            "Ed25519" => Public::Ed25519(x.to_vec()),
            _ => Public::X25519,
        }));
    }
    let d = need(key, "d")?;
    if d.len() != 32 {
        return failed("a JWK's private key is not of its curve's length");
    }
    if curve == "X25519" {
        let public = x.to_vec();
        return Ok(Material::Private(Private::X25519 { d, public }));
    }
    match keys::ed25519(context, &d)? {
        Some(pair) if pair.public() == Public::Ed25519(x.to_vec()) => Ok(Material::Private(pair)),
        _ => failed("a JWK's public key is not its private key's"),
    }
}

/// Returns a private key as a JWK. The result contains the key, because the
/// policy asked for it.
pub fn from_private(context: &mut Context, key: &Private) -> Result<Value, Failure> {
    let text = |bytes: &[u8]| Value::from(to_base64url(bytes));
    let parts: Vec<(&str, Value)> = match key {
        Private::Rsa(key) => {
            let [p, q] = &key.primes[..] else {
                return failed("a JWK holds an RSA key of two primes");
            };
            let crt = key.crt(context)?;
            let e = without_zeros(&key.public.e.to_be_bytes());
            vec![
                ("kty", "RSA".into()),
                ("n", text(&key.public.n)),
                ("e", text(&e)),
                ("d", text(&key.d)),
                ("p", text(p)),
                ("q", text(q)),
                ("dp", text(&crt.dp)),
                ("dq", text(&crt.dq)),
                ("qi", text(&crt.qinv)),
            ]
        }
        Private::Ec { curve, d, point } => {
            let (x, y) = point[1..].split_at(curve.size());
            vec![
                ("kty", "EC".into()),
                ("crv", curve.name().into()),
                ("x", text(x)),
                ("y", text(y)),
                ("d", text(d)),
            ]
        }
        Private::Ed25519 { seed, public } => vec![
            ("kty", "OKP".into()),
            ("crv", "Ed25519".into()),
            ("x", text(public)),
            ("d", text(seed)),
        ],
        Private::X25519 { d, public } => vec![
            ("kty", "OKP".into()),
            ("crv", "X25519".into()),
            ("x", text(public)),
            ("d", text(d)),
        ],
        Private::MlDsa(..) => return failed("a JWK holds no ML-DSA key"),
    };
    let entries = parts.into_iter().map(|(k, v)| (k.into(), v));
    Ok(Value::object(entries.collect()))
}
