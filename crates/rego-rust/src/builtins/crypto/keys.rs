//! Public and private keys: how they are read, and how JSON writes them.
//! After Go 1.27's `crypto/x509`: `parsePublicKey`, `ParsePKCS8PrivateKey`,
//! `ParsePKCS1PrivateKey` and `ParseECPrivateKey`.
//!
//! No private key has a `Debug`, no error holds a part of one, and the buffers
//! they are read into are cleared when they go.

use super::der::{
    Bits, Der, Element, INTEGER, NULL, OCTETS, OID, Oid, SEQUENCE, inside, malformed,
};
use super::{Context, Failure, MAX_BITS, Secret, failed, sign, to_base64, too_large, unable};
use crate::number::Number;
use crate::value::{Repr, Value};
use aws_lc_rs::agreement;
use aws_lc_rs::signature as lc;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// Its public keys are read and shown, and used for nothing: `aws-lc-rs`
    /// does not have it.
    P224,
    P256,
    P384,
    P521,
}

impl Curve {
    /// A coordinate's length in bytes.
    pub fn size(self) -> usize {
        match self {
            Curve::P224 => 28,
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Curve::P224 => "P-224",
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    /// The curve a JWK names, which is never P-224.
    pub fn named(name: &str) -> Option<Curve> {
        [Curve::P256, Curve::P384, Curve::P521]
            .into_iter()
            .find(|curve| curve.name() == name)
    }

    fn of(oid: &[u32]) -> Result<Curve, Failure> {
        match oid {
            [1, 2, 840, 10045, 3, 1, 7] => Ok(Curve::P256),
            [1, 3, 132, 0, 34] => Ok(Curve::P384),
            [1, 3, 132, 0, 35] => Ok(Curve::P521),
            [1, 3, 132, 0, 33] => Ok(Curve::P224),
            _ => failed("unsupported elliptic curve"),
        }
    }

    /// Whether the point is on this curve.
    pub fn holds(self, point: &[u8]) -> bool {
        let algorithm = match self {
            Curve::P224 => return on_p224(point),
            Curve::P256 => &lc::ECDSA_P256_SHA256_ASN1,
            Curve::P384 => &lc::ECDSA_P384_SHA384_ASN1,
            Curve::P521 => &lc::ECDSA_P521_SHA512_ASN1,
        };
        point.len() == 1 + 2 * self.size()
            && point[0] == 4
            && lc::ParsedPublicKey::new(algorithm, point).is_ok()
    }

    /// The public key of a private one, or nothing when it is out of range.
    fn point(self, d: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let algorithm = match self {
            Curve::P224 => return unable("read a private key on the curve P-224"),
            Curve::P256 => &agreement::ECDH_P256,
            Curve::P384 => &agreement::ECDH_P384,
            Curve::P521 => &agreement::ECDH_P521,
        };
        Ok(public_of(algorithm, d))
    }
}

/// Whether this is `04 || x || y` with `y^2 = x^3 - 3x + b` (SP 800-186,
/// 3.2.1.2). A certificate whose key is no point makes its whole list one that
/// cannot be read, so it is not enough that nothing uses the key.
fn on_p224(point: &[u8]) -> bool {
    const B: [u8; 28] = [
        0xb4, 0x05, 0x0a, 0x85, 0x0c, 0x04, 0xb3, 0xab, 0xf5, 0x41, 0x32, 0x56, 0x50, 0x44, 0xb0,
        0xb7, 0xd7, 0xbf, 0xd8, 0xba, 0x27, 0x0b, 0x39, 0x43, 0x23, 0x55, 0xff, 0xb4,
    ];
    let [4, both @ ..] = point else {
        return false;
    };
    let Some((x, y)) = both.split_at_checked(28).filter(|(_, y)| y.len() == 28) else {
        return false;
    };
    let (x, y, one) = (number(x), number(y), BigUint::one());
    let prime = (&one << 224u32) - (&one << 96u32) + &one;
    if x >= prime || y >= prime {
        return false;
    }
    // Three times the prime keeps what is taken away from passing zero.
    let right = &x * &x * &x + &prime * 3u32 - &x * 3u32 + number(&B);
    &y * &y % &prime == right % &prime
}

fn public_of(algorithm: &'static agreement::Algorithm, d: &[u8]) -> Option<Vec<u8>> {
    let key = agreement::PrivateKey::from_private_key(algorithm, d).ok()?;
    Some(key.compute_public_key().ok()?.as_ref().to_vec())
}

/// ML-DSA's three sizes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    L44,
    L65,
    L87,
}

pub fn ml_dsa_level(oid: &[u32]) -> Option<Level> {
    match oid {
        [2, 16, 840, 1, 101, 3, 4, 3, 17] => Some(Level::L44),
        [2, 16, 840, 1, 101, 3, 4, 3, 18] => Some(Level::L65),
        [2, 16, 840, 1, 101, 3, 4, 3, 19] => Some(Level::L87),
        _ => None,
    }
}

const RSA: &[u32] = &[1, 2, 840, 113_549, 1, 1, 1];
const DSA: &[u32] = &[1, 2, 840, 10040, 4, 1];
const EC: &[u32] = &[1, 2, 840, 10045, 2, 1];
const X25519: &[u32] = &[1, 3, 101, 110];
const ED25519: &[u32] = &[1, 3, 101, 112];

/// Go's number for a kind of key in a certificate, 0 for one it does not know:
/// it has no number for X25519.
pub fn kind(oid: &[u32]) -> i64 {
    match oid {
        RSA => 1,
        DSA => 2,
        EC => 3,
        ED25519 => 4,
        _ if ml_dsa_level(oid).is_some() => 5,
        _ => 0,
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RsaPublic {
    /// The modulus, with no zeros before it.
    pub n: Vec<u8>,
    pub e: i64,
}

impl RsaPublic {
    pub fn bits(&self) -> usize {
        let first = self.n.first().map_or(0, |b| b.leading_zeros() as usize);
        self.n.len() * 8 - first
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Public {
    Rsa(RsaPublic),
    /// A point as `04 || x || y`.
    Ec {
        curve: Curve,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    X25519,
    MlDsa(Level, Vec<u8>),
    /// `P`, `Q`, `G` and `Y`: read, and used for nothing.
    Dsa([BigInt; 4]),
}

pub struct RsaPrivate {
    pub public: RsaPublic,
    pub d: Secret,
    pub primes: Vec<Secret>,
    /// `dP`, `dQ` and `qInv` where the key names them.
    pub given: [Option<Secret>; 3],
}

/// What makes the use of an RSA key fast.
pub struct Crt {
    pub dp: Secret,
    pub dq: Secret,
    pub qinv: Secret,
}

pub enum Private {
    Rsa(RsaPrivate),
    Ec {
        curve: Curve,
        d: Secret,
        point: Vec<u8>,
    },
    Ed25519 {
        seed: Secret,
        public: Vec<u8>,
    },
    X25519 {
        d: Secret,
        public: Vec<u8>,
    },
    MlDsa(Level, Vec<u8>),
}

impl Private {
    pub fn public(&self) -> Public {
        match self {
            Private::Rsa(key) => Public::Rsa(key.public.clone()),
            Private::Ec { curve, point, .. } => Public::Ec {
                curve: *curve,
                point: point.clone(),
            },
            Private::Ed25519 { public, .. } => Public::Ed25519(public.clone()),
            Private::X25519 { .. } => Public::X25519,
            Private::MlDsa(level, public) => Public::MlDsa(*level, public.clone()),
        }
    }
}

/// `AlgorithmIdentifier`: its name, and the element after it as it stands.
pub struct Algorithm<'a> {
    pub oid: Oid,
    pub parameters: &'a [u8],
}

/// The same where Go reads it with `cryptobyte`, as in a certificate.
pub fn algorithm(der: Der<'_>) -> Result<Algorithm<'_>, Failure> {
    algorithm_by(der, Der::any)
}

/// And where it does with `encoding/asn1`.
pub fn algorithm_field(der: Der<'_>) -> Result<Algorithm<'_>, Failure> {
    algorithm_by(der, Der::any_field)
}

fn algorithm_by<'a>(
    mut der: Der<'a>,
    any: fn(&mut Der<'a>) -> Option<Element<'a>>,
) -> Result<Algorithm<'a>, Failure> {
    let oid = der.oid("algorithm identifier")?;
    let parameters = if der.is_empty() {
        &der.0[..0]
    } else {
        match any(&mut der) {
            Some(element) => element.full,
            None => return malformed("algorithm parameters"),
        }
    };
    Ok(Algorithm { oid, parameters })
}

fn positive(number: &BigInt) -> bool {
    number.sign() == Sign::Plus
}

fn bytes_of(number: &BigInt) -> Vec<u8> {
    number.magnitude().to_bytes_be()
}

/// Go's `parsePublicKey`. `None` is a kind of key Go does not know.
pub fn public(
    context: &mut Context,
    algorithm: &Algorithm<'_>,
    key: Bits<'_>,
) -> Result<Option<Public>, Failure> {
    let data = key.aligned();
    let plain = algorithm.parameters.is_empty();
    Ok(Some(match &algorithm.oid[..] {
        RSA => {
            const WHAT: &str = "RSA public key";
            if algorithm.parameters != [NULL, 0] {
                return malformed(WHAT);
            }
            let mut inner = Der(&data).read(SEQUENCE, WHAT)?;
            let (n, e) = (inner.integer(WHAT)?, inner.small(WHAT)?);
            if !positive(&n) || e <= 0 {
                return malformed(WHAT);
            }
            Public::Rsa(RsaPublic { n: bytes_of(&n), e })
        }
        EC => {
            let curve = Curve::of(&Der(algorithm.parameters).oid("elliptic curve")?)?;
            context.tick(100)?;
            if !curve.holds(&data) {
                return malformed("elliptic curve point");
            }
            Public::Ec { curve, point: data }
        }
        ED25519 if plain && data.len() == 32 => Public::Ed25519(data),
        X25519 if plain && data.len() == 32 => Public::X25519,
        ED25519 | X25519 => return malformed("Curve25519 public key"),
        DSA => {
            const WHAT: &str = "DSA public key";
            let y = Der(&data).integer(WHAT)?;
            let mut rest = Der(algorithm.parameters).read(SEQUENCE, WHAT)?;
            let all = [
                rest.integer(WHAT)?,
                rest.integer(WHAT)?,
                rest.integer(WHAT)?,
                y,
            ];
            if !all.iter().all(positive) {
                return malformed(WHAT);
            }
            Public::Dsa(all)
        }
        oid => match ml_dsa_level(oid) {
            None => return Ok(None),
            Some(level) => {
                context.tick(300)?;
                if !plain || lc::ParsedPublicKey::new(sign::ml_dsa(level), &data).is_err() {
                    return malformed("ML-DSA public key");
                }
                Public::MlDsa(level, data)
            }
        },
    }))
}

/// Go's `ParsePKIXPublicKey`.
pub fn pkix(context: &mut Context, bytes: &[u8]) -> Result<Public, Failure> {
    const WHAT: &str = "public key";
    let mut all = Der(bytes);
    let mut inner = all.read(SEQUENCE, WHAT)?;
    let algorithm = algorithm_field(inner.read(SEQUENCE, WHAT)?)?;
    let bits = inner.bits(WHAT)?;
    if !all.is_empty() {
        return malformed(WHAT);
    }
    match public(context, &algorithm, bits)? {
        Some(key) => Ok(key),
        None => failed("unknown public key algorithm"),
    }
}

/// Go's `ParsePKCS8PrivateKey`.
pub fn pkcs8(context: &mut Context, bytes: &[u8]) -> Result<Private, Failure> {
    const WHAT: &str = "PKCS#8 private key";
    let mut inner = Der(bytes).read(SEQUENCE, WHAT)?;
    inner.small(WHAT)?;
    let algorithm = algorithm_field(inner.read(SEQUENCE, WHAT)?)?;
    let key = inner.element(OCTETS, WHAT)?.body;
    let plain = algorithm.parameters.is_empty();
    match &algorithm.oid[..] {
        RSA => pkcs1(context, key),
        EC => {
            let curve = Der(algorithm.parameters);
            let named = curve.clone_oid();
            sec1(context, key, named)
        }
        ED25519 if plain => {
            let seed = Der(key).element(OCTETS, WHAT)?.body;
            match ed25519(context, seed)? {
                Some(key) => Ok(key),
                None => malformed("Ed25519 private key"),
            }
        }
        X25519 if plain => {
            let d = Der(key).element(OCTETS, WHAT)?.body;
            context.tick(500)?;
            match public_of(&agreement::X25519, d) {
                Some(public) => Ok(Private::X25519 {
                    d: Zeroizing::new(d.to_vec()),
                    public,
                }),
                None => malformed("X25519 private key"),
            }
        }
        oid => {
            let Some(level) = ml_dsa_level(oid) else {
                return failed("PKCS#8 wrapping contained private key with unknown algorithm");
            };
            // Go reads the form that holds the seed alone, as we do.
            let ([0x80, 32, seed @ ..], true) = (key, plain && key.len() == 34) else {
                return failed("ML-DSA private keys are read as a seed only");
            };
            context.tick(1500)?;
            let algorithm = match level {
                Level::L44 => &lc::ML_DSA_44_SIGNING,
                Level::L65 => &lc::ML_DSA_65_SIGNING,
                Level::L87 => &lc::ML_DSA_87_SIGNING,
            };
            match lc::PqdsaKeyPair::from_seed(algorithm, seed) {
                Ok(pair) => {
                    use lc::KeyPair as _;
                    Ok(Private::MlDsa(level, pair.public_key().as_ref().to_vec()))
                }
                Err(_) => malformed("ML-DSA private key"),
            }
        }
    }
}

impl Der<'_> {
    /// The identifier here, if there is one: Go passes over any other element.
    fn clone_oid(mut self) -> Option<Oid> {
        self.peek(OID).then(|| self.oid("curve").ok()).flatten()
    }
}

/// An Ed25519 key from its seed. `None` when the seed is not 32 bytes.
pub fn ed25519(context: &mut Context, seed: &[u8]) -> Result<Option<Private>, Failure> {
    use lc::KeyPair as _;
    context.tick(500)?;
    let Ok(pair) = lc::Ed25519KeyPair::from_seed_unchecked(seed) else {
        return Ok(None);
    };
    Ok(Some(Private::Ed25519 {
        seed: Zeroizing::new(seed.to_vec()),
        public: pair.public_key().as_ref().to_vec(),
    }))
}

/// Go's `ParseECPrivateKey`.
pub fn sec1(context: &mut Context, bytes: &[u8], named: Option<Oid>) -> Result<Private, Failure> {
    const WHAT: &str = "elliptic curve private key";
    let mut inner = Der(bytes).read(SEQUENCE, WHAT)?;
    if inner.small(WHAT)? != 1 {
        return malformed(WHAT);
    }
    let mut key = inner.element(OCTETS, WHAT)?.body;
    let own = match inner.wrapped(inside(0), OID, WHAT)? {
        Some(oid) => Some(Der(oid.full).oid(WHAT)?),
        None => None,
    };
    // The public key is read, and derived again all the same.
    if let Some(public) = inner.wrapped(inside(1), super::der::BITS, WHAT)? {
        Der(public.full).bits(WHAT)?;
    }
    let curve = Curve::of(&named.or(own).unwrap_or_default())?;
    let size = curve.size();
    // Some programs write zeros before the number, and some take them away.
    while key.len() > size {
        let [0, rest @ ..] = key else {
            return malformed(WHAT);
        };
        key = rest;
    }
    let mut d = Zeroizing::new(vec![0; size]);
    d[size - key.len()..].copy_from_slice(key);
    context.tick(1000)?;
    match curve.point(&d)? {
        Some(point) => Ok(Private::Ec { curve, d, point }),
        None => malformed(WHAT),
    }
}

/// Go's `ParsePKCS1PrivateKey`.
pub fn pkcs1(context: &mut Context, bytes: &[u8]) -> Result<Private, Failure> {
    const WHAT: &str = "RSA private key";
    let mut all = Der(bytes);
    let mut inner = all.read(SEQUENCE, WHAT)?;
    if !all.is_empty() || inner.small(WHAT)? > 1 {
        return malformed(WHAT);
    }
    // A number of none or one above nothing is no part of a key.
    let part = |inner: &mut Der<'_>| -> Result<Secret, Failure> {
        let body = inner.element(INTEGER, WHAT)?.body;
        match body {
            [] | [0, 0..=0x7f, ..] | [0x80..=0xff, ..] | [0] => malformed(WHAT),
            _ if body.len() > MAX_BITS / 8 + 1 => too_large(WHAT),
            [0, rest @ ..] => Ok(Zeroizing::new(rest.to_vec())),
            _ => Ok(Zeroizing::new(body.to_vec())),
        }
    };
    let n = part(&mut inner)?.to_vec();
    let e = inner.small(WHAT)?;
    let d = part(&mut inner)?;
    let mut primes = vec![part(&mut inner)?, part(&mut inner)?];
    let mut given = [None, None, None];
    for one in &mut given {
        if inner.has_field(INTEGER, WHAT)? {
            *one = Some(part(&mut inner)?);
        }
    }
    if inner.has_field(SEQUENCE, WHAT)? {
        let mut more = inner.read(SEQUENCE, WHAT)?;
        while !more.is_empty() {
            let mut one = more.read(SEQUENCE, WHAT)?;
            primes.push(part(&mut one)?);
            // Go works the other two out again.
            one.integer(WHAT)?;
            one.integer(WHAT)?;
            if primes.len() > 16 {
                return too_large(WHAT);
            }
        }
    }
    let key = RsaPrivate {
        public: RsaPublic { n, e },
        d,
        primes,
        given,
    };
    let words = key.public.n.len() as u64 / 8;
    context.tick(2000 + words * words)?;
    key.check(context)?;
    Ok(Private::Rsa(key))
}

/// What it costs to invert a number by another of this many bytes, which takes
/// time by the square of its length.
fn inverting(length: usize) -> u64 {
    let words = length as u64 / 8;
    100 + 40 * words * words
}

fn number(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_be(bytes)
}

fn secret(number: &BigUint) -> Secret {
    Zeroizing::new(number.to_bytes_be())
}

/// `a - b`, and whether `b` was the larger. It reads every byte of both.
fn less(a: &[u8], b: &[u8]) -> (Secret, bool) {
    let mut out = Zeroizing::new(vec![0; a.len().max(b.len())]);
    let mut borrow = 0;
    for place in 1..=out.len() {
        let at = |n: &[u8]| n.len().checked_sub(place).map_or(0, |at| i32::from(n[at]));
        let digit = at(a) - at(b) - borrow;
        borrow = i32::from(digit < 0);
        let end = out.len() - place;
        out[end] = digit.to_le_bytes()[0];
    }
    (out, borrow == 1)
}

fn bits(number: &[u8]) -> usize {
    let first = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let top = number.get(first).map_or(0, |b| b.leading_zeros() as usize);
    (number.len() - first) * 8 - top
}

impl RsaPrivate {
    /// `dP`, `dQ` and `qInv`. Ordinary whole-number arithmetic: these say
    /// nothing the key does not, and `aws-lc-rs` checks them before use.
    ///
    /// The two primes may be far longer than a modulus that nobody has held them
    /// against, so they are what this is charged for.
    pub fn crt(&self, context: &mut Context) -> Result<Crt, Failure> {
        context.tick(inverting(self.primes[0].len().max(self.primes[1].len())))?;
        let (p, q, d) = (
            number(&self.primes[0]),
            number(&self.primes[1]),
            number(&self.d),
        );
        let one = BigUint::one();
        if p <= one || q <= one {
            return malformed("RSA private key");
        }
        let Some(qinv) = q.modinv(&p) else {
            return failed("the RSA key's prime factors are not relatively prime");
        };
        Ok(Crt {
            dp: secret(&(&d % (&p - &one))),
            dq: secret(&(&d % (&q - &one))),
            qinv: secret(&qinv),
        })
    }

    /// What Go's `checkPrivateKey` asks and `aws-lc-rs` does not. The library
    /// checks the rest when it takes a key of two primes with all its numbers:
    /// that `n` is `pq`, that `d`, `dP` and `dQ` undo `e`, and that `qInv` undoes
    /// `q`. It does so in constant time, and clears what it used; so does this.
    pub fn near(&self) -> bool {
        let half = self.public.bits() / 2;
        let [p, q] = &self.primes[..] else {
            return false;
        };
        let (far, below) = less(p, q);
        let far = if below { less(q, p).0 } else { far };
        less(&self.d, &self.public.n).1
            && bits(&self.d) > half
            && bits(&far) > half.saturating_sub(100)
    }

    /// Go's `checkPrivateKey`: that the parts belong together.
    pub fn check(&self, context: &mut Context) -> Result<(), Failure> {
        const WHAT: &str = "RSA private key";
        let (n, d) = (number(&self.public.n), number(&self.d));
        let e = self.public.e;
        if !n.bit(0) || n.is_one() || d >= n || e < 3 || e & 1 == 0 || i32::try_from(e).is_err() {
            return malformed(WHAT);
        }
        let crt = self.crt(context)?;
        if self.primes.len() > 2 {
            return Ok(());
        }
        let (p, q) = (number(&self.primes[0]), number(&self.primes[1]));
        let e = BigUint::from(e.unsigned_abs());
        let one = BigUint::one();
        let inverse =
            |part: &Secret, prime: &BigUint| (number(part) * &e % (prime - &one)).is_one();
        let far = if p > q { &p - &q } else { &q - &p };
        let half = n.bits() / 2;
        let whole = &p * &q == n
            && inverse(&crt.dp, &p)
            && inverse(&crt.dq, &q)
            && far.bits() > half.saturating_sub(100)
            && d.bits() > half
            && !far.is_zero();
        // The key's own numbers count only when it has all three.
        let same = match &self.given {
            [Some(dp), Some(dq), Some(qinv)] => {
                number(dp) == number(&crt.dp)
                    && number(dq) == number(&crt.dq)
                    && number(qinv) == number(&crt.qinv)
            }
            _ => true,
        };
        if whole && same {
            Ok(())
        } else {
            malformed(WHAT)
        }
    }
}

pub fn big(number: &BigInt) -> Value {
    Value(Repr::Number(Number::from_bigint(number.clone())))
}

fn big_bytes(bytes: &[u8]) -> Value {
    big(&BigInt::from_bytes_be(Sign::Plus, bytes))
}

fn record<const N: usize>(parts: [(&str, Value); N]) -> Value {
    Value::object(parts.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// Go's JSON of a public key.
pub fn public_json(key: &Public) -> Value {
    match key {
        Public::Rsa(key) => record([("N", big_bytes(&key.n)), ("E", Value::int(key.e))]),
        Public::Ec { curve, point } => {
            let (x, y) = point[1..].split_at(curve.size());
            let curve = Value::object(Vec::new());
            record([("Curve", curve), ("X", big_bytes(x)), ("Y", big_bytes(y))])
        }
        Public::Ed25519(key) => to_base64(key),
        Public::X25519 | Public::MlDsa(..) => Value::object(Vec::new()),
        Public::Dsa([p, q, g, y]) => {
            record([("P", big(p)), ("Q", big(q)), ("G", big(g)), ("Y", big(y))])
        }
    }
}

/// Go's JSON of a private key: the policy asked for what is in it.
pub fn private_json(context: &mut Context, key: &Private) -> Result<Value, Failure> {
    Ok(match key {
        Private::Rsa(key) => {
            let crt = key.crt(context)?;
            let one = BigUint::one();
            let d = number(&key.d);
            let mut before = number(&key.primes[0]) * number(&key.primes[1]);
            let mut more = Vec::new();
            for prime in &key.primes[2..] {
                let whole = before.bits() / 64 * (prime.len() as u64 / 8);
                context.tick(inverting(prime.len()) + whole)?;
                let prime = number(prime);
                if prime <= one {
                    return malformed("RSA private key");
                }
                let Some(inverse) = before.modinv(&prime) else {
                    return failed("the RSA key's prime factors are not relatively prime");
                };
                more.push(record([
                    ("Exp", big(&(&d % (&prime - &one)).into())),
                    ("Coeff", big(&inverse.into())),
                    ("R", big(&before.clone().into())),
                ]));
                before *= prime;
            }
            let primes = key.primes.iter().map(|p| big_bytes(p)).collect();
            record([
                ("N", big_bytes(&key.public.n)),
                ("E", Value::int(key.public.e)),
                ("D", big_bytes(&key.d)),
                ("Primes", Value::array(primes)),
                (
                    "Precomputed",
                    record([
                        ("Dp", big_bytes(&crt.dp)),
                        ("Dq", big_bytes(&crt.dq)),
                        ("Qinv", big_bytes(&crt.qinv)),
                        ("CRTValues", Value::array(more)),
                    ]),
                ),
            ])
        }
        Private::Ec { curve, d, point } => {
            let (x, y) = point[1..].split_at(curve.size());
            record([
                ("Curve", Value::object(Vec::new())),
                ("X", big_bytes(x)),
                ("Y", big_bytes(y)),
                ("D", big_bytes(d)),
            ])
        }
        Private::Ed25519 { seed, public } => {
            let mut all = Zeroizing::new(seed.to_vec());
            all.extend(public);
            to_base64(&all)
        }
        Private::X25519 { .. } | Private::MlDsa(..) => Value::object(Vec::new()),
    })
}
