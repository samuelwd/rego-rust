//! Reads certificates and certificate requests like Go 1.27's `crypto/x509`.
//! Follows `parser.go` and `x509.go`: this module refuses what Go refuses, and
//! ignores what Go ignores.

use super::der::{self, context as tagged};
use super::der::{
    BOOLEAN, Der, INTEGER, NULL, OCTETS, OID, Oid, SEQUENCE, SET, Time, inside, malformed,
};
use super::extensions::{self, Extensions, Names};
use super::keys::{self, Algorithm, Level, Public};
use super::sign::{self, Hash, Padding, Scheme};
use super::{Context, Failure, failed, to_base64};
use crate::value::{Repr, Value};
use num_bigint::{BigInt, Sign};
use std::collections::HashSet;

/// The maximum number of extensions in a list, and of attributes in a
/// certificate request.
const MANY: usize = 1000;

pub struct Attribute {
    pub oid: Oid,
    pub value: Value,
    /// Whether the value is text, as opposed to a time, for example.
    pub text: bool,
}

pub struct Extension<'a> {
    pub oid: Oid,
    pub critical: bool,
    pub value: &'a [u8],
}

pub struct Cert<'a> {
    pub raw: &'a [u8],
    pub tbs: &'a [u8],
    pub raw_algorithm: &'a [u8],
    pub raw_issuer: &'a [u8],
    pub raw_subject: &'a [u8],
    pub raw_key: &'a [u8],
    pub signature: Vec<u8>,
    /// Go's number for the algorithm, or 0 if Go doesn't support it.
    pub algorithm: i64,
    pub key_algorithm: i64,
    pub public_key: Option<Public>,
    pub version: i64,
    pub serial: BigInt,
    pub issuer: Vec<Attribute>,
    pub subject: Vec<Attribute>,
    pub not_before: Time,
    pub not_after: Time,
    pub list: Vec<Extension<'a>>,
    pub extensions: Extensions<'a>,
}

/// Go's `ParseCertificates`: reads consecutive certificates.
pub fn parse_all<'a>(context: &mut Context, mut bytes: &'a [u8]) -> Result<Vec<Cert<'a>>, Failure> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let cert = one(context, bytes)?;
        bytes = &bytes[cert.raw.len()..];
        out.push(cert);
    }
    Ok(out)
}

/// Go's `ParseCertificate`: reads a single certificate, with nothing after it.
pub fn parse<'a>(context: &mut Context, bytes: &'a [u8]) -> Result<Cert<'a>, Failure> {
    let cert = one(context, bytes)?;
    if cert.raw.len() != bytes.len() {
        return failed("trailing data after a certificate");
    }
    Ok(cert)
}

fn one<'a>(context: &mut Context, bytes: &'a [u8]) -> Result<Cert<'a>, Failure> {
    let whole = Der(bytes).element(SEQUENCE, "certificate")?;
    context.tick(50 + whole.full.len() as u64 / 4)?;
    let mut outer = whole.inner();
    let tbs = outer.element(SEQUENCE, "certificate")?;
    let mut inner = tbs.inner();
    let version = match inner.optional(inside(0), "version")? {
        None => 0,
        Some(mut version) => {
            let number = version.small("version")?;
            if !version.is_empty() {
                return malformed("version");
            }
            number
        }
    };
    if !(0..=2).contains(&version) {
        return failed("invalid certificate version");
    }
    let serial = inner.integer("serial number")?;
    if serial.sign() == Sign::Minus {
        return failed("negative serial number");
    }
    let algorithm = inner.element(SEQUENCE, "signature algorithm")?;
    if outer.element(SEQUENCE, "signature algorithm")?.body != algorithm.body {
        return failed("inner and outer signature algorithm identifiers don't match");
    }
    let raw_algorithm = algorithm.full;
    let algorithm = signature_algorithm(&keys::algorithm(algorithm.inner())?);
    let raw_issuer = inner.element(SEQUENCE, "issuer")?.full;
    let issuer = name(raw_issuer)?;
    let mut validity = inner.read(SEQUENCE, "validity")?;
    let (not_before, not_after) = (validity.time()?, validity.time()?);
    let raw_subject = inner.element(SEQUENCE, "subject")?.full;
    let subject = name(raw_subject)?;
    let key = inner.element(SEQUENCE, "public key")?;
    let (key_algorithm, public_key) = public_key(context, key.inner(), keys::algorithm)?;
    if version > 0 {
        inner.optional(tagged(1), "issuer unique identifier")?;
        inner.optional(tagged(2), "subject unique identifier")?;
    }
    let mut list = Vec::new();
    if version == 2
        && let Some(mut wrapped) = inner.optional(inside(3), "extensions")?
    {
        list = extension_list(wrapped.read(SEQUENCE, "extensions")?)?;
        let mut seen = HashSet::new();
        if !list.iter().all(|extension| seen.insert(&extension.oid)) {
            return failed("certificate contains a duplicate extension");
        }
    }
    let extensions = extensions::read(&list)?;
    let signature = outer.bits("signature")?.aligned();
    Ok(Cert {
        raw: whole.full,
        tbs: tbs.full,
        raw_algorithm,
        raw_issuer,
        raw_subject,
        raw_key: key.full,
        signature,
        algorithm,
        key_algorithm,
        public_key,
        version: version + 1,
        serial,
        issuer,
        subject,
        not_before,
        not_after,
        list,
        extensions,
    })
}

fn extension_list<'a>(mut from: Der<'a>) -> Result<Vec<Extension<'a>>, Failure> {
    const WHAT: &str = "extension";
    let mut out = Vec::new();
    while !from.is_empty() {
        let mut inner = from.read(SEQUENCE, WHAT)?;
        let oid = inner.oid(WHAT)?;
        let critical = inner.peek(BOOLEAN) && inner.boolean(WHAT)?;
        let value = inner.element(OCTETS, WHAT)?.body;
        out.push(Extension {
            oid,
            critical,
            value,
        });
        if out.len() > MANY {
            return super::too_large("a certificate's list of extensions");
        }
    }
    Ok(out)
}

/// Returns Go's number for the kind of key, and the key. For X25519, Go has no
/// number and returns no key here.
fn public_key<'a>(
    context: &mut Context,
    mut from: Der<'a>,
    algorithm: fn(Der<'a>) -> Result<Algorithm<'a>, Failure>,
) -> Result<(i64, Option<Public>), Failure> {
    let algorithm = algorithm(from.read(SEQUENCE, "public key")?)?;
    let bits = from.bits("public key")?;
    let kind = keys::kind(&algorithm.oid);
    if kind == 0 {
        return Ok((0, None));
    }
    Ok((kind, keys::public(context, &algorithm, bits)?))
}

/// Returns the attributes of a name in order, without their grouping into sets.
fn name(raw: &[u8]) -> Result<Vec<Attribute>, Failure> {
    const WHAT: &str = "name";
    let mut out = Vec::new();
    let mut sets = Der(raw).read(SEQUENCE, WHAT)?;
    while !sets.is_empty() {
        let mut set = sets.read(SET, WHAT)?;
        while !set.is_empty() {
            let mut pair = set.read(SEQUENCE, WHAT)?;
            let oid = pair.oid(WHAT)?;
            let (value, text) = any(&mut pair)?;
            out.push(Attribute { oid, value, text });
        }
    }
    Ok(out)
}

/// Returns the text of a string type that Go supports, or `Some(None)` if the
/// text is invalid. Returns `None` for any other type.
fn string(tag: u8, body: &[u8]) -> Option<Option<String>> {
    let kept = |valid: fn(u8) -> bool| {
        let sound = body.iter().all(|b| valid(*b));
        Some(sound.then(|| body.iter().map(|b| char::from(*b)).collect()))
    };
    match tag {
        12 => Some(String::from_utf8(body.to_vec()).ok()),
        18 => kept(|b| b.is_ascii_digit() || b == b' '),
        19 => kept(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?*&".contains(&b)),
        20 => kept(|_| true),
        22 => kept(|b| b.is_ascii()),
        30 => {
            let body = body.strip_suffix(&[0, 0]).unwrap_or(body);
            let (pairs, []) = body.as_chunks::<2>() else {
                return Some(None);
            };
            let read = |pair: &[u8; 2]| {
                let point = u32::from(u16::from_be_bytes(*pair));
                let odd = matches!(point, 0xfffe | 0xffff | 0xfdd0..=0xfdef);
                char::from_u32(point).filter(|_| !odd)
            };
            Some(pairs.iter().map(read).collect())
        }
        _ => None,
    }
}

/// Returns the value of an attribute as in Go's JSON, and whether it was text.
fn any(from: &mut Der<'_>) -> Result<(Value, bool), Failure> {
    const WHAT: &str = "name's value";
    let mut again = *from;
    let Some(element) = from.any() else {
        return malformed(WHAT);
    };
    if let Some(text) = string(element.tag, element.body) {
        return match text {
            Some(text) => Ok((text.into(), true)),
            None => malformed(WHAT),
        };
    }
    let value = match element.tag {
        INTEGER => Value::int(again.small(WHAT)?),
        der::BITS => {
            let bits = again.bits(WHAT)?;
            let length = bits.bytes.len() * 8 - usize::from(bits.unused);
            record([
                ("Bytes", to_base64(bits.bytes)),
                (
                    "BitLength",
                    Value::int(i64::try_from(length).unwrap_or(i64::MAX)),
                ),
            ])
        }
        OCTETS => to_base64(element.body),
        OID => numbers(&again.oid(WHAT)?),
        der::UTC_TIME | der::GENERAL_TIME => again.time()?.text.into(),
        BOOLEAN => again.boolean(WHAT)?.into(),
        NULL => Value(Repr::Null),
        tag => record([
            ("Class", Value::int(i64::from(tag >> 6))),
            ("Tag", Value::int(i64::from(tag & 0x1f))),
            ("IsCompound", (tag & 0x20 != 0).into()),
            ("Bytes", to_base64(element.body)),
            ("FullBytes", to_base64(element.full)),
        ]),
    };
    Ok((value, false))
}

pub fn record<const N: usize>(parts: [(&str, Value); N]) -> Value {
    Value::object(parts.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

pub fn numbers(oid: &[u32]) -> Value {
    Value::array(oid.iter().map(|n| Value::int(i64::from(*n))).collect())
}

/// The last byte of the OID of a hash, the length of the salt, and Go's number
/// for the PSS algorithm with both.
const PSS: [(u32, i64, i64); 3] = [(1, 32, 13), (2, 48, 14), (3, 64, 15)];

fn signature_algorithm(algorithm: &Algorithm<'_>) -> i64 {
    let bare = algorithm.parameters.is_empty();
    match &algorithm.oid[..] {
        [1, 2, 840, 113_549, 1, 1, 4] => 2,
        [1, 2, 840, 113_549, 1, 1, 5] | [1, 3, 14, 3, 2, 29] => 3,
        [1, 2, 840, 113_549, 1, 1, 11] => 4,
        [1, 2, 840, 113_549, 1, 1, 12] => 5,
        [1, 2, 840, 113_549, 1, 1, 13] => 6,
        [1, 2, 840, 113_549, 1, 1, 10] => pss(algorithm.parameters).unwrap_or(0),
        [1, 2, 840, 10040, 4, 3] => 7,
        [2, 16, 840, 1, 101, 3, 4, 3, 2] => 8,
        [1, 2, 840, 10045, 4, 1] => 9,
        [1, 2, 840, 10045, 4, 3, 2] => 10,
        [1, 2, 840, 10045, 4, 3, 3] => 11,
        [1, 2, 840, 10045, 4, 3, 4] => 12,
        [1, 3, 101, 112] if bare => 16,
        oid => match keys::ml_dsa_level(oid) {
            Some(Level::L44) if bare => 17,
            Some(Level::L65) if bare => 18,
            Some(Level::L87) if bare => 19,
            _ => 0,
        },
    }
}

/// Returns Go's number for a PSS algorithm. Its parameters name the hashes and
/// the length of the salt. Go requires the same hash for both uses, and a salt
/// of the hash's length. Go ignores elements after the parameters, but refuses
/// an empty element at the end of the list.
fn pss(parameters: &[u8]) -> Option<i64> {
    let mut all = Der(parameters).read(SEQUENCE, "").ok()?;
    let mut part = |n: u8, tag: u8| all.wrapped(inside(n), tag, "").ok();
    let hash = keys::algorithm(part(0, SEQUENCE)??.inner()).ok()?;
    let mask = keys::algorithm(part(1, SEQUENCE)??.inner()).ok()?;
    let salt = Der(part(2, INTEGER)??.full).small("").ok()?;
    let trailer = match part(3, INTEGER)? {
        Some(trailer) => Der(trailer.full).small("").ok()?,
        None => 1,
    };
    let own = keys::algorithm(Der(mask.parameters).read(SEQUENCE, "").ok()?).ok()?;
    let empty = |algorithm: &Algorithm<'_>| matches!(algorithm.parameters, [] | [NULL, 0]);
    if !empty(&hash)
        || !empty(&own)
        || own.oid != hash.oid
        || mask.oid != [1, 2, 840, 113_549, 1, 1, 8]
        || trailer != 1
    {
        return None;
    }
    let [2, 16, 840, 1, 101, 3, 4, 2, which] = &hash.oid[..] else {
        return None;
    };
    let (_, _, number) = PSS
        .iter()
        .find(|(n, length, _)| n == which && *length == salt)?;
    Some(*number)
}

/// Returns whether the key of `parent` made the certificate's signature. As in
/// Go, signatures with MD5, SHA-1, or DSA are never valid here.
pub fn signed_by(
    context: &mut Context,
    cert: &Cert<'_>,
    parent: &Cert<'_>,
) -> Result<bool, Failure> {
    let Some(key) = &parent.public_key else {
        return Ok(false);
    };
    let level = match cert.algorithm {
        17 => Level::L44,
        18 => Level::L65,
        19 => Level::L87,
        number => {
            let scheme = match number {
                4 => Scheme::Rsa(Padding::Pkcs1, Hash::Sha256),
                5 => Scheme::Rsa(Padding::Pkcs1, Hash::Sha384),
                6 => Scheme::Rsa(Padding::Pkcs1, Hash::Sha512),
                10 => Scheme::Ecdsa(Hash::Sha256),
                11 => Scheme::Ecdsa(Hash::Sha384),
                12 => Scheme::Ecdsa(Hash::Sha512),
                13 => Scheme::Rsa(Padding::Pss, Hash::Sha256),
                14 => Scheme::Rsa(Padding::Pss, Hash::Sha384),
                15 => Scheme::Rsa(Padding::Pss, Hash::Sha512),
                16 => Scheme::Ed25519,
                _ => return Ok(false),
            };
            return sign::verify_asn1(context, key, scheme, cert.tbs, &cert.signature);
        }
    };
    sign::verify_ml_dsa(context, level, key, cert.tbs, &cert.signature)
}

/// A certificate request.
pub struct Request<'a> {
    pub raw: &'a [u8],
    pub tbs: &'a [u8],
    pub raw_algorithm: &'a [u8],
    pub raw_subject: &'a [u8],
    pub raw_key: &'a [u8],
    pub signature: Vec<u8>,
    pub algorithm: i64,
    pub key_algorithm: i64,
    pub public_key: Option<Public>,
    pub version: i64,
    pub subject: Vec<Attribute>,
    /// The attributes that Go can read, as in Go's JSON.
    pub attributes: Vec<Value>,
    pub list: Vec<Extension<'a>>,
    pub names: Names,
}

/// Go's `ParseCertificateRequest`.
pub fn request<'a>(context: &mut Context, bytes: &'a [u8]) -> Result<Request<'a>, Failure> {
    const WHAT: &str = "certificate request";
    let mut all = Der(bytes);
    let whole = all.element(SEQUENCE, WHAT)?;
    context.tick(50 + whole.full.len() as u64 / 4)?;
    if !all.is_empty() {
        return failed("trailing data after a certificate request");
    }
    let mut outer = whole.inner();
    let tbs = outer.element(SEQUENCE, WHAT)?;
    let raw_algorithm = outer.element(SEQUENCE, WHAT)?;
    let algorithm = signature_algorithm(&keys::algorithm_field(raw_algorithm.inner())?);
    let signature = outer.bits(WHAT)?.aligned();
    let mut inner = tbs.inner();
    let version = inner.small(WHAT)?;
    let Some(raw_subject) = inner.any_field() else {
        return malformed(WHAT);
    };
    let key = inner.element(SEQUENCE, WHAT)?;
    let mut raw_attributes = inner.read(inside(0), WHAT)?;
    let (key_algorithm, public_key) = public_key(context, key.inner(), keys::algorithm_field)?;
    let subject = name(raw_subject.full)?;
    let mut attributes = Vec::new();
    let mut list: Vec<Extension<'a>> = Vec::new();
    let mut known = HashSet::new();
    let mut seen = 0;
    while !raw_attributes.is_empty() {
        seen += 1;
        if seen > MANY {
            return super::too_large("a certificate request's list of attributes");
        }
        let Some(attribute) = raw_attributes.any_field() else {
            return malformed(WHAT);
        };
        if attribute.tag != SEQUENCE {
            continue;
        }
        let mut pair = attribute.inner();
        let Ok(oid) = pair.oid(WHAT) else { continue };
        let Ok(values) = pair.read(SET, WHAT) else {
            continue;
        };
        if let Some(value) = pairs(values) {
            attributes.push(record([("Type", numbers(&oid)), ("Value", value)]));
        }
        // 1.2.840.113549.1.9.14 is the attribute with the requested extensions.
        if oid != [1, 2, 840, 113_549, 1, 9, 14] || values.is_empty() || !elements(values) {
            continue;
        }
        let mut values = values;
        for extension in extension_list(values.read(SEQUENCE, "requested extensions")?)? {
            if !known.insert(extension.oid.clone()) {
                return failed("certificate request contains duplicate requested extensions");
            }
            list.push(extension);
        }
    }
    let mut names = Names::default();
    for extension in &list {
        if extension.oid == [2, 5, 29, 17] {
            names = extensions::names(extension.value)?;
        }
    }
    Ok(Request {
        raw: whole.full,
        tbs: tbs.full,
        raw_algorithm: raw_algorithm.full,
        raw_subject: raw_subject.full,
        raw_key: key.full,
        signature,
        algorithm,
        key_algorithm,
        public_key,
        version,
        subject,
        attributes,
        list,
        names,
    })
}

fn elements(mut from: Der<'_>) -> bool {
    while !from.is_empty() {
        if from.any_field().is_none() {
            return false;
        }
    }
    true
}

/// Returns the values of an attribute if each is a list of names and values. Go
/// ignores attributes of any other form, such as a password.
fn pairs(mut sets: Der<'_>) -> Option<Value> {
    let mut out = Vec::new();
    while !sets.is_empty() {
        let mut set = sets.read(SEQUENCE, "").ok()?;
        let mut inner = Vec::new();
        while !set.is_empty() {
            let mut pair = set.read(SEQUENCE, "").ok()?;
            let oid = pair.oid("").ok()?;
            // As in Go's JSON, a value of an unsupported type is `null`. Its
            // `Type` is still included.
            let known = matches!(pair.0.first()?, 1..=6 | 12 | 18..=20 | 22..=24 | 30);
            let value = if known {
                any(&mut pair).ok()?.0
            } else {
                pair.any_field()?;
                Value(Repr::Null)
            };
            inner.push(record([("Type", numbers(&oid)), ("Value", value)]));
        }
        out.push(Value::array(inner));
    }
    Some(Value::array(out))
}
