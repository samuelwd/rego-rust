//! Decodes, verifies, and signs JSON Web Tokens like OPA 1.22.2.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/tokens>
//! Follows `v1/topdown/tokens.go`, with the same order of steps.
//!
//! A token can't choose freely how it's verified. In `io.jwt.verify_*`, the
//! function determines the algorithm. In `io.jwt.decode_verify`, the header
//! names the algorithm, but the algorithm is used only with a key of the
//! matching kind: a public key is never used as a secret, and `none` isn't
//! supported. Keys come only from the policy: `jwk`, `jku`, `x5u`, and `x5c` in
//! a header are ignored.

use super::jwk::{self, Jwk, Material};
use super::keys::{self, Public};
use super::secret::{First, Json};
use super::sign::{self, Hash, Padding, Scheme};
use super::to_base64url;
use super::{
    Context, Failure, Out, bounded, cert, failed, from_base64url, hex, is_unable, object, pem,
    text, unable,
};
use crate::builtins::primitives::{Work, extra, signatures};
use crate::builtins::{jsons, time};
use crate::number::Number;
use crate::runes;
use crate::value::{Repr, Value};
use std::cmp::Ordering;

struct Token<'a> {
    header: &'a str,
    payload: &'a str,
    signature: &'a str,
    /// `header.payload`, which is the signed text.
    signed: &'a str,
}

fn split(token: &str) -> Result<Token<'_>, Failure> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(header), Some(payload), Some(signature), None) => Ok(Token {
            header,
            payload,
            signature,
            signed: &token[..header.len() + 1 + payload.len()],
        }),
        _ => failed("encoded JWT must have 3 sections"),
    }
}

/// Parses a part's text, which must be a JSON object. As in Go, the last of
/// several members with the same name is used.
fn parsed(context: &mut Context, part: &Value) -> Out {
    match jsons::read_json(context, part.as_str().unwrap_or_default())? {
        Ok(value @ Value(Repr::Object(_))) => Ok(value),
        Err(why) => Err(Failure::Failed(why)),
        Ok(_) => failed("decoded JSON type was not an Object"),
    }
}

/// Decodes a part to text. As in Go, each byte that isn't UTF-8 becomes U+FFFD.
fn part(encoded: &str) -> Out {
    Ok((&*runes::shown(&from_base64url(encoded)?)).into())
}

impl Token<'_> {
    fn header(&self, context: &mut Context) -> Out {
        let header = parsed(context, &part(self.header)?)?;
        if header.get_str("enc").is_some() {
            return failed("JWT is a JWE object, which is not supported");
        }
        Ok(header)
    }
}

pub fn decode(context: &mut Context, args: &[Value]) -> Out {
    let mut own: String;
    let mut token = split(bounded(args, 0)?)?;
    loop {
        let header = token.header(context)?;
        let payload = part(token.payload)?;
        match header.get_str("cty") {
            // The payload is itself a token, which may be in quotes.
            Some(Value(Repr::String(cty, _))) if &**cty == "JWT" => {
                context.tick(1 + token.payload.len() as u64 / 16)?;
                let inner = payload.as_str().unwrap_or_default();
                own = inner.trim_matches(['"', '\'']).to_string();
                token = split(&own)?;
                continue;
            }
            None | Some(Value(Repr::String(_, _))) => {}
            Some(_) => return failed("cty: must be a string"),
        }
        let payload = parsed(context, &payload)?;
        let signature = hex(&from_base64url(token.signature)?).into();
        return Ok(Value::array(vec![header, payload, signature]));
    }
}

/// The members of a header that OPA uses.
#[derive(Default)]
struct Header<'a> {
    alg: &'a str,
    kid: &'a str,
    cty: &'a str,
    /// Whether `crit` names a member that the header has but OPA doesn't
    /// support.
    unknown: bool,
}

fn read_header(header: &Value) -> Result<Header<'_>, Failure> {
    let mut out = Header::default();
    let entries = header.pairs().unwrap_or_default();
    for (key, value) in entries {
        let name = key.as_str().unwrap_or_default();
        let place = match name {
            "alg" => &mut out.alg,
            "kid" => &mut out.kid,
            "cty" => &mut out.cty,
            "typ" => &mut "",
            "crit" => {
                let Value(Repr::Array(_)) = value else {
                    return failed("crit: must be a list");
                };
                let list = value.items().unwrap_or_default();
                // OPA stops at the first name that isn't a string.
                let named: Vec<&str> = list.iter().map_while(Value::as_str).collect();
                if named.is_empty() {
                    return failed("crit: must be a nonempty list");
                }
                out.unknown = named.iter().any(|name| {
                    !matches!(*name, "alg" | "kid" | "typ" | "cty" | "crit")
                        && header.get_str(name).is_some()
                });
                continue;
            }
            _ => continue,
        };
        match value.as_str() {
            Some(text) => *place = text,
            None => return failed(format!("{name}: must be a string")),
        }
    }
    Ok(out)
}

/// A key for verifying a token.
struct Key {
    /// Empty for a certificate, a public key in PEM, or a JWK without `alg`.
    alg: String,
    kid: String,
    material: Material,
}

/// The algorithms that OPA documents.
const SIGNING: [&str; 13] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "HS256",
    "HS384", "HS512", "EdDSA",
];

/// Reads the keys from a certificate, a public key, a JWK, or a JWK set. A JWK
/// whose `alg` is known but isn't in `SIGNING` is ignored. An unknown `alg` is
/// an error.
fn read_keys(context: &mut Context, text: &str) -> Result<Vec<Key>, Failure> {
    if let Some((block, rest)) = pem::decode(context, text.as_bytes())? {
        if !rest.is_empty() {
            return failed("extra data after a PEM certificate block");
        }
        let key = match block.kind {
            b"CERTIFICATE" => cert::parse(context, &block.bytes)?.public_key,
            b"PUBLIC KEY" => Some(keys::pkix(context, &block.bytes)?),
            _ => return failed("failed to extract a Key from the PEM certificate"),
        };
        // If Go doesn't support the kind of key, the key verifies nothing.
        // X25519 keys have the same effect, so one stands in for it.
        return Ok(vec![Key {
            alg: String::new(),
            kid: String::new(),
            material: Material::Public(key.unwrap_or(Public::X25519)),
        }]);
    }
    let keys = jwk::parse(context, text)?.into_iter();
    let signing = keys.filter(|key| key.alg.is_empty() || SIGNING.contains(&&*key.alg));
    let kept = signing.map(|key| Key {
        alg: key.alg,
        kid: key.kid,
        material: key.material,
    });
    Ok(kept.collect())
}

/// Tries only the key that the token names by `kid`, whatever the key's `alg`
/// is. If there's no such key, tries each key in turn that has the token's
/// `alg` or none. In that case, a key that this engine can't use ends the
/// evaluation only if no other key verifies the token.
fn any_key(
    keys: &[Key],
    header: &Header<'_>,
    mut check: impl FnMut(&Key) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    if !header.kid.is_empty()
        && let Some(key) = keys.iter().find(|key| key.kid == header.kid)
    {
        return check(key);
    }
    let mut unsure = None;
    for key in keys {
        if !key.alg.is_empty() && key.alg != header.alg {
            continue;
        }
        match check(key) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(failure) if is_unable(&failure) => unsure = Some(failure),
            Err(failure) => return Err(failure),
        }
    }
    unsure.map_or(Ok(false), Err)
}

fn verify(context: &mut Context, args: &[Value], scheme: Scheme) -> Out {
    let token = split(bounded(args, 0)?)?;
    let keys = read_keys(context, bounded(args, 1)?)?;
    let signature = from_base64url(token.signature)?;
    let header = token.header(context)?;
    let header = read_header(&header)?;
    let signed = token.signed.as_bytes();
    let valid = any_key(&keys, &header, |key| match &key.material {
        Material::Public(key) => sign::verify(context, key, scheme, signed, &signature),
        // These functions accept only public keys.
        Material::Private(_) | Material::Mac(_) => Ok(false),
    })?;
    Ok(valid.into())
}

fn verify_mac(context: &mut Context, args: &[Value], hash: Hash) -> Out {
    let (token, secret) = (bounded(args, 0)?, text(args, 1)?);
    let token = split(token)?;
    let tag = from_base64url(token.signature)?;
    let signed = token.signed.as_bytes();
    let valid = sign::verify_mac(context, secret.as_bytes(), hash, signed, &tag)?;
    Ok(valid.into())
}

macro_rules! verifiers {
    ($($name:ident $by:ident $how:expr;)*) => {
        $(pub fn $name(context: &mut Context, args: &[Value]) -> Out {
            $by(context, args, $how)
        })*
    };
}

verifiers! {
    verify_hs256 verify_mac Hash::Sha256;
    verify_hs384 verify_mac Hash::Sha384;
    verify_hs512 verify_mac Hash::Sha512;
    verify_rs256 verify Scheme::Rsa(Padding::Pkcs1, Hash::Sha256);
    verify_rs384 verify Scheme::Rsa(Padding::Pkcs1, Hash::Sha384);
    verify_rs512 verify Scheme::Rsa(Padding::Pkcs1, Hash::Sha512);
    verify_ps256 verify Scheme::Rsa(Padding::Pss, Hash::Sha256);
    verify_ps384 verify Scheme::Rsa(Padding::Pss, Hash::Sha384);
    verify_ps512 verify Scheme::Rsa(Padding::Pss, Hash::Sha512);
    verify_es256 verify Scheme::Ecdsa(Hash::Sha256);
    verify_es384 verify Scheme::Ecdsa(Hash::Sha384);
    verify_es512 verify Scheme::Ecdsa(Hash::Sha512);
    verify_eddsa verify Scheme::Ed25519;
}

/// Returns the scheme for the name of an algorithm. OPA's library also accepts
/// a longer name for each, which a token may use. `none` isn't supported.
/// Neither is `EDDSA`: the library accepts this name, but then finds no key for
/// it.
fn scheme_of(alg: &str) -> Option<Scheme> {
    use Hash::{Sha256, Sha384, Sha512};
    Some(match alg {
        "HS256" | "HMAC_WITH_SHA256" => Scheme::Mac(Sha256),
        "HS384" | "HMAC_WITH_SHA384" => Scheme::Mac(Sha384),
        "HS512" | "HMAC_WITH_SHA512" => Scheme::Mac(Sha512),
        "RS256" | "RSA_PKCS1v15_WITH_SHA256" => Scheme::Rsa(Padding::Pkcs1, Sha256),
        "RS384" | "RSA_PKCS1v15_WITH_SHA384" => Scheme::Rsa(Padding::Pkcs1, Sha384),
        "RS512" | "RSA_PKCS1v15_WITH_SHA512" => Scheme::Rsa(Padding::Pkcs1, Sha512),
        "PS256" | "RSA_PSS_WITH_SHA256" => Scheme::Rsa(Padding::Pss, Sha256),
        "PS384" | "RSA_PSS_WITH_SHA384" => Scheme::Rsa(Padding::Pss, Sha384),
        "PS512" | "RSA_PSS_WITH_SHA512" => Scheme::Rsa(Padding::Pss, Sha512),
        "ES256" | "ECDSA_WITH_P256_AND_SHA256" => Scheme::Ecdsa(Sha256),
        "ES384" | "ECDSA_WITH_P384_AND_SHA384" => Scheme::Ecdsa(Sha384),
        "ES512" | "ECDSA_WITH_P521_AND_SHA512" => Scheme::Ecdsa(Sha512),
        "EdDSA" | "Ed25519" => Scheme::Ed25519,
        _ => return None,
    })
}

/// The second argument of `io.jwt.decode_verify`.
#[derive(Default)]
struct Constraints<'a> {
    keys: Option<Vec<Key>>,
    secret: &'a str,
    alg: &'a str,
    iss: &'a str,
    aud: &'a str,
    /// Nanoseconds since 1970.
    time: Option<f64>,
}

fn constraints<'a>(context: &mut Context, args: &'a [Value]) -> Result<Constraints<'a>, Failure> {
    let mut out = Constraints::default();
    for (key, value) in object(args, 1)? {
        let Some(name) = key.as_str() else {
            return failed("a token validation constraint must be named by a string");
        };
        if name == "time" {
            let Value(Repr::Number(time)) = value else {
                return failed("token time constraint: must be a number");
            };
            let time = time.to_f64();
            if !time.is_finite() || time < 0.0 {
                return failed("token time constraint: must not be negative");
            }
            out.time = Some(time);
            continue;
        }
        if !matches!(name, "cert" | "secret" | "alg" | "iss" | "aud") {
            context.tick(name.len() as u64 / 16)?;
            return failed(format!("unknown token validation constraint: {name}"));
        }
        let Some(text) = value.as_str() else {
            return failed(format!("{name} constraint: must be a string"));
        };
        match name {
            "cert" if text.len() > super::MAX_TEXT => {
                return super::too_large("the cert constraint");
            }
            "cert" => out.keys = Some(read_keys(context, text)?),
            "secret" => out.secret = text,
            "alg" => out.alg = text,
            "iss" => out.iss = text,
            _ => out.aud = text,
        }
    }
    match (&out.keys, out.secret) {
        (Some(_), "") | (None, _) if out.keys.is_some() || !out.secret.is_empty() => Ok(out),
        (None, _) => failed("no key constraint"),
        _ => failed("duplicate key constraints"),
    }
}

/// Verifies a signature with the algorithm that the header names. Returns false
/// if the key is of a different kind than the algorithm needs.
fn signed_by(
    context: &mut Context,
    key: &Material,
    scheme: Scheme,
    signed: &[u8],
    signature: &[u8],
) -> Result<bool, Failure> {
    let own;
    let key = match (key, scheme) {
        (Material::Mac(secret), Scheme::Mac(hash)) => {
            return sign::verify_mac(context, secret, hash, signed, signature);
        }
        (Material::Mac(_), _) | (_, Scheme::Mac(_)) => return Ok(false),
        (Material::Public(key), _) => key,
        (Material::Private(key), _) => {
            own = key.public();
            &own
        }
    };
    // Here, the signature must have exactly the length for the curve.
    if let Public::Ec { curve, .. } = key
        && signature.len() != 2 * curve.size()
    {
        return Ok(false);
    }
    sign::verify(context, key, scheme, signed, signature)
}

pub fn decode_verify(context: &mut Context, args: &[Value]) -> Out {
    let constraints = constraints(context, args)?;
    let now = match constraints.time {
        Some(time) => time,
        None => match time::now_ns(context, &[])? {
            Value(Repr::Number(now)) => now.to_f64(),
            _ => return failed("no time"),
        },
    };
    let none = || Value::object(Vec::new());
    let unverified = || Ok(Value::array(vec![false.into(), none(), none()]));
    let mut own: Value;
    let mut token = split(bounded(args, 0)?)?;
    let (header, payload) = loop {
        let decoded = token.header(context)?;
        let header = read_header(&decoded)?;
        if header.alg.is_empty() || header.unknown {
            return unverified();
        }
        if !constraints.alg.is_empty() && constraints.alg != header.alg {
            return unverified();
        }
        let signature = from_base64url(token.signature)?;
        let Some(scheme) = scheme_of(header.alg) else {
            return unverified();
        };
        let signed = token.signed.as_bytes();
        let valid = match (&constraints.keys, scheme) {
            (Some(keys), _) => any_key(keys, &header, |key| {
                signed_by(context, &key.material, scheme, signed, &signature)
            })?,
            (None, Scheme::Mac(hash)) => {
                let secret = constraints.secret.as_bytes();
                sign::verify_mac(context, secret, hash, signed, &signature)?
            }
            (None, _) => false,
        };
        if !valid {
            return unverified();
        }
        let payload = part(token.payload)?;
        if header.cty.eq_ignore_ascii_case("JWT") {
            own = payload;
            token = split(own.as_str().unwrap_or_default())?;
            continue;
        }
        break (decoded, parsed(context, &payload)?);
    };
    if holds(&constraints, now, &payload)? {
        Ok(Value::array(vec![true.into(), header, payload]))
    } else {
        unverified()
    }
}

/// Returns whether the claims meet the constraints at the time `now`.
fn holds(constraints: &Constraints<'_>, now: f64, payload: &Value) -> Result<bool, Failure> {
    if !constraints.iss.is_empty() {
        match payload.get_str("iss") {
            None => return Ok(false),
            Some(Value(Repr::String(iss, _))) if &**iss == constraints.iss => {}
            Some(Value(Repr::String(_, _))) => return Ok(false),
            Some(_) => return failed("iss value must be a string"),
        }
    }
    let meant = |aud: &Value| aud.as_str() == Some(constraints.aud);
    let aud = match payload.get_str("aud") {
        // Without a constraint, `constraints.aud` is empty, so a token with an
        // audience is refused unless the audience is the empty string.
        Some(aud @ Value(Repr::Array(_))) => aud.items().unwrap_or_default().iter().any(meant),
        Some(aud) => meant(aud),
        None => constraints.aud.is_empty(),
    };
    if !aud {
        return Ok(false);
    }
    // As in OPA, the time is converted to seconds, and then to the shortest
    // decimal number that represents this `f64`.
    let Some(now) = Number::parse(&(now / 1e9).to_string()) else {
        return failed("token time constraint: out of range");
    };
    let claim = |name: &str| match payload.get_str(name) {
        None => Ok(None),
        Some(Value(Repr::Number(time))) => Ok(Some(now.cmp(time))),
        Some(_) => failed(format!("{name} value must be a number")),
    };
    // A token is no longer valid at the time `exp`, and is already valid at the
    // time `nbf`.
    if claim("exp")?.is_some_and(|order| order != Ordering::Less) {
        return Ok(false);
    }
    Ok(claim("nbf")? != Some(Ordering::Less))
}

pub fn encode_sign(context: &mut Context, args: &[Value]) -> Out {
    let mut parts = Vec::with_capacity(2);
    for arg in &args[..2] {
        let part = jsons::marshal(context, std::slice::from_ref(arg))?;
        context.grow(part.size())?;
        parts.push(part);
    }
    let (header, payload) = (bounded(&parts, 0)?, bounded(&parts, 1)?);
    // The key isn't converted to JSON text, because that text couldn't be
    // cleared from memory.
    let key = First::of(context, &args[2])?;
    let keys = jwk::read(context, &key)?;
    signed(context, &keys, header, payload)
}

pub fn encode_sign_raw(context: &mut Context, args: &[Value]) -> Out {
    let (key, header, payload) = (bounded(args, 2)?, bounded(args, 0)?, bounded(args, 1)?);
    let keys = jwk::parse(context, key)?;
    signed(context, &keys, header, payload)
}

/// The limit on the nesting of the header of `io.jwt.encode_sign_raw` in OPA's
/// library. The deepest value must be inside fewer lists and objects than this.
const MAX_HEADER_DEPTH: u16 = 300;

/// Replaces the numbers and escapes in a header with valid ones. OPA's library
/// skips over them without checking them.
fn loosely(header: &str) -> String {
    let words = ["nan", "NaN", "NAN", "inf", "Inf", "INF"];
    let header = words
        .iter()
        .fold(header.to_owned(), |h, word| h.replace(word, "0"));
    let mut out = String::with_capacity(header.len());
    let (mut quoted, mut number) = (false, false);
    let mut chars = header.chars();
    while let Some(c) = chars.next() {
        let digit = c.is_ascii_digit() || "+-.".contains(c) || number && "eE".contains(c);
        if quoted && (c == '\\' || c.is_control()) {
            out.push('a');
            if c == '\\' {
                chars.next();
            }
        } else if quoted || !digit {
            out.push(c);
            quoted ^= c == '"';
        } else if !number {
            out.push('0');
        }
        number = digit && !quoted;
    }
    out
}

fn signed(context: &mut Context, keys: &[Jwk], header: &str, payload: &str) -> Out {
    let Some(key) = keys.first() else {
        return failed("no keys found in JWK set");
    };
    const HEADER: &str = "the header is not a JSON object";
    let read = match First::parse(context, header, HEADER) {
        Err(Failure::Failed(_)) if jsons::is_json(context, &loosely(header))? => {
            return unable("sign a header with a wrong number or a wrong escape");
        }
        read => read?,
    };
    if !matches!(read.json, Json::Object(_)) || !read.alone || read.depth >= MAX_HEADER_DEPTH {
        return failed(HEADER);
    }
    // If a member is repeated, OPA uses the first one here.
    let first = |name: &str| {
        let mut entries = read.json.entries().iter();
        entries.find(|(k, _)| k == name)?.1.as_text()
    };
    let alg = first("alg");
    let Some(alg) = alg.filter(|alg| SIGNING.contains(alg)) else {
        return failed("missing, invalid or unknown 'alg' header");
    };
    if first("typ").is_none_or(|typ| typ == "JWT") && !jsons::is_json(context, payload)? {
        return failed("type is JWT but payload is not JSON");
    }
    let mut token = to_base64url(header.as_bytes());
    token.push('.');
    token.push_str(&to_base64url(payload.as_bytes()));
    let message = token.as_bytes();
    let signature = match (scheme_of(alg), &key.material) {
        (Some(Scheme::Mac(hash)), Material::Mac(secret)) => {
            context.tick(10 + extra(Work::Mac) + message.len() as u64 / 16)?;
            signatures::mac(hash, secret, message)?
        }
        (Some(Scheme::Mac(_)), Material::Public(Public::Ed25519(_))) => {
            return unable(sign::ED25519_SECRET);
        }
        (Some(scheme), Material::Private(key)) => sign::sign(context, key, scheme, message)?,
        _ => return failed("the key is not of the kind the algorithm needs"),
    };
    token.push('.');
    token.push_str(&to_base64url(&signature));
    context.room(token.len())?;
    Ok(token.into())
}
