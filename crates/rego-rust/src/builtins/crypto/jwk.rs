//! JSON Web Keys, read as OPA's library (`lestrrat-go/jwx` 3.3) reads them.
//! <https://www.rfc-editor.org/rfc/rfc7517>
//!
//! One key that cannot be read makes its whole set an error. A certificate in
//! `x5c` must be well formed, and nothing in it is ever trusted.

use super::keys::{self, Curve, Private, Public, RsaPrivate, RsaPublic};
use super::secret::{self, First, Json};
use super::{
    Context, Failure, MAX_BITS, STANDARD, Secret, URL, cert, failed, from_base64, to_base64url,
    too_large, unable,
};
use crate::value::Value;

/// As many keys as OPA's library reads from one set.
const MAX_KEYS: usize = 1000;
/// As deep as it reads a set, whose deepest value lies in fewer lists and
/// objects than this.
const MAX_DEPTH: u16 = 300;
/// As many certificates as it reads with one key, and the bytes of one.
const MAX_CHAIN: usize = 10;
const MAX_CERTIFICATE: usize = 256 * 1024;

/// What a key holds.
pub enum Material {
    Public(Public),
    Private(Private),
    Mac(Secret),
}

pub struct Jwk {
    /// Empty when the key names none.
    pub alg: String,
    pub kid: String,
    pub material: Material,
}

/// Every algorithm a key may name, those that sign nothing among them.
const ALGORITHMS: &str = " ES256 ES256K ES384 ES512 EdDSA Ed25519 HS256 HS384 HS512 none PS256 \
    PS384 PS512 RS256 RS384 RS512 RSA1_5 RSA-OAEP RSA-OAEP-256 RSA-OAEP-384 RSA-OAEP-512 A128KW \
    A192KW A256KW dir ECDH-ES ECDH-ES+A128KW ECDH-ES+A192KW ECDH-ES+A256KW A128GCMKW A192GCMKW \
    A256GCMKW PBES2-HS256+A128KW PBES2-HS384+A192KW PBES2-HS512+A256KW A128CBC-HS256 \
    A192CBC-HS384 A256CBC-HS512 A128GCM A192GCM A256GCM ";

/// Reads a key, or the keys of a set.
pub fn parse(context: &mut Context, text: &str) -> Result<Vec<Jwk>, Failure> {
    let first = First::parse(context, text, "a key is neither PEM nor JSON")?;
    read(context, &first)
}

/// The same of a document already read. What follows the first key is passed
/// over, but not what follows a set.
pub fn read(context: &mut Context, first: &First) -> Result<Vec<Jwk>, Failure> {
    if first.huge {
        return failed("a key holds a number out of range");
    }
    let Json::Object(_) = first.json else {
        return failed("a JWK must be an object");
    };
    let mut out = Vec::new();
    // One of a name given twice adds its keys to the other's.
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

/// The last entry of a name. OPA's library reads each as it comes, so one that
/// cannot be read makes the key an error even when a good one follows.
fn last<'a, T>(
    key: &'a Json,
    name: &str,
    read: impl FnMut(&'a Json) -> Result<T, Failure>,
) -> Result<Option<T>, Failure> {
    let entries = key.entries().iter();
    let named = entries.filter(|(k, _)| k == name).map(|(_, v)| v);
    named.map(read).try_fold(None, |_, value| value.map(Some))
}

/// Text, or `null` for none, as Go reads a string.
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

/// Bytes in either alphabet of base64, padded or not.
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
    // Go looks for `kty` and `d` with no regard to case, and for nothing else.
    let folded = |name: &'static str| {
        let entries = key.entries().iter();
        entries.filter(move |(k, _)| k.eq_ignore_ascii_case(name))
    };
    // OPA takes the last of two spellings, but for a `null`. Every
    // entry has to name the same type.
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

/// The curves OPA's library knows, all of which a key may name on the way.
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

/// A private key as a JWK: the policy asked for what is in it.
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
