//! Compares the cryptography of each build with published examples and with
//! `aws-lc-rs`, which the tests can always use. `signatures.rs` has the
//! signatures with many kinds of keys.

use super::certificates::{seq, tlv};
use super::empty;
use aws_lc_rs::encoding::{AsBigEndian as _, AsDer as _, EcPrivateKeyBin, Pkcs8V1Der};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self as lc, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use aws_lc_rs::{digest, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use num_bigint::BigUint;
use rego_rust::{Engine, EvalCode, Options, Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Returns the value of an expression, or `None` if it's undefined. `input` is
/// a string.
fn value(expression: &str, input: &str) -> Option<Value> {
    let policy = format!("package t\np := {expression}");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let input = Value::from(input);
    let results = engine.eval(&query, &empty(), Some(&input), &Options::default());
    let results = results.expect("the policy evaluates");
    results.first().map(|row| row["x"].clone())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a string takes text");
        out
    })
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
}

/// The example of FIPS 180-4, test 1 of RFC 2202, and tests 1 and 6 of RFC
/// 4231.
#[test]
fn digests_and_macs_are_the_published_ones() {
    let short = format!("hex.decode(\"{}\")", "0b".repeat(20));
    let long = format!("hex.decode(\"{}\")", "aa".repeat(131));
    let text = "\"Test Using Larger Than Block-Size Key - Hash Key First\"";
    for (call, expected) in [
        (
            "crypto.sha1(\"abc\")".into(),
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            "crypto.sha256(\"abc\")".into(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            format!("crypto.hmac.sha1(\"Hi There\", {short})"),
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            format!("crypto.hmac.sha256(\"Hi There\", {short})"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            format!("crypto.hmac.sha512(\"Hi There\", {short})"),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            format!("crypto.hmac.sha256({text}, {long})"),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            format!("crypto.hmac.sha512({text}, {long})"),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
    ] {
        assert_eq!(value(&call, ""), Some(Value::from(expected)), "{call}");
    }
}

#[test]
fn digests_and_macs_of_every_length_are_the_same() {
    let bytes: Vec<u8> = (0..300_u32)
        .map(|n| (n * 7 % 251).to_le_bytes()[0])
        .collect();
    for length in (0..150).chain([255, 256, 300]) {
        let message = &bytes[..length];
        let secret = &bytes[..14 + length.min(200)];
        let given = |value: &[u8]| format!("hex.decode(\"{}\")", hex(value));
        let mac = |by| hex(hmac::sign(&hmac::Key::new(by, secret), message).as_ref());
        let sum = |by| hex(digest::digest(by, message).as_ref());
        let calls = [
            ("sha1", sum(&digest::SHA1_FOR_LEGACY_USE_ONLY)),
            ("sha256", sum(&digest::SHA256)),
            ("hmac.sha1", mac(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY)),
            ("hmac.sha256", mac(hmac::HMAC_SHA256)),
            ("hmac.sha512", mac(hmac::HMAC_SHA512)),
        ];
        for (name, expected) in calls {
            let key = match name.starts_with("hmac") {
                true => format!(", {}", given(secret)),
                false => String::new(),
            };
            let call = format!("crypto.{name}({}{key})", given(message));
            assert_eq!(value(&call, ""), Some(expected.into()), "{name}, {length}");
        }
    }
}

#[test]
fn texts_are_the_same_only_when_every_byte_is() {
    for (a, b, same) in [
        ("", "", true),
        ("a", "a", true),
        ("a", "b", false),
        ("a", "", false),
        ("ab", "a", false),
        ("a\u{0}", "a", false),
    ] {
        let [a, b] = [a, b].map(|text| json::to_json(&text.into()));
        let call = format!("crypto.hmac.equal({a}, {b})");
        assert_eq!(value(&call, ""), Some(same.into()), "{a} {b}");
    }
}

#[test]
fn a_uuid_is_drawn_anew_for_each_name_and_each_evaluation() {
    let policy =
        "package t\np := concat(\" \", [uuid.rfc4122(name) | some name in [\"a\", \"b\", \"a\"]])";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let mut seen = BTreeSet::new();
    for _ in 0..50 {
        let results = engine.eval(&query, &empty(), None, &Options::default());
        let text = results.expect("the policy evaluates")[0]["x"].clone();
        let ids: Vec<&str> = text.as_str().expect("a text").split(' ').collect();
        assert_eq!(ids[0], ids[2]);
        for id in &ids[..2] {
            assert!(id.len() == 36 && &id[14..15] == "4", "{id}");
            assert!("89ab".contains(&id[19..20]), "{id}");
            assert!(seen.insert((*id).to_owned()), "{id} came twice");
        }
    }
}

/// Signs with a JSON Web Key, and returns the signed text and the signature.
fn signed(alg: &str, jwk: &str) -> (String, Vec<u8>) {
    let call = format!("io.jwt.encode_sign_raw(`{{\"alg\": \"{alg}\"}}`, `{{\"a\": 1}}`, `{jwk}`)");
    let token = value(&call, "").expect("the key signs");
    let token = token.as_str().expect("a token");
    let (message, signature) = token.rsplit_once('.').expect("three parts");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64");
    (message.to_owned(), signature)
}

fn url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn what_an_ec_or_ed25519_key_signs_is_a_signature_of_its_own() {
    type Curve<'a> = (
        &'a str,
        &'a str,
        usize,
        &'static lc::EcdsaSigningAlgorithm,
        &'static lc::EcdsaVerificationAlgorithm,
    );
    let curves: [Curve; 3] = [
        (
            "ES256",
            "P-256",
            32,
            &lc::ECDSA_P256_SHA256_FIXED_SIGNING,
            &lc::ECDSA_P256_SHA256_FIXED,
        ),
        (
            "ES384",
            "P-384",
            48,
            &lc::ECDSA_P384_SHA384_FIXED_SIGNING,
            &lc::ECDSA_P384_SHA384_FIXED,
        ),
        (
            "ES512",
            "P-521",
            66,
            &lc::ECDSA_P521_SHA512_FIXED_SIGNING,
            &lc::ECDSA_P521_SHA512_FIXED,
        ),
    ];
    for (alg, name, size, by, check) in curves {
        // A half of a signature starts with a zero byte once in about 256
        // times, and with P-521 about every second time. Signing several times
        // makes it likelier that the test covers this.
        for _ in 0..20 {
            let pair = EcdsaKeyPair::generate(by).expect("a key is made");
            let d: EcPrivateKeyBin<'_> = pair.private_key().as_be_bytes().expect("a number");
            let point = pair.public_key().as_ref();
            let jwk = format!(
                r#"{{"kty": "EC", "crv": "{name}", "x": "{}", "y": "{}", "d": "{}"}}"#,
                url(&point[1..=size]),
                url(&point[size + 1..]),
                url(d.as_ref())
            );
            let (message, signature) = signed(alg, &jwk);
            let key = lc::UnparsedPublicKey::new(check, point);
            assert_eq!(signature.len(), 2 * size);
            key.verify(message.as_bytes(), &signature).expect(alg);
        }
    }
    for seed in 0..20 {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key is made");
        let public = pair.public_key().as_ref();
        let jwk = format!(
            r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{}", "d": "{}"}}"#,
            url(public),
            url(&[seed; 32])
        );
        let (message, signature) = signed("EdDSA", &jwk);
        // Ed25519 is deterministic: a key has one signature for each text.
        assert_eq!(signature, pair.sign(message.as_bytes()).as_ref());
    }
}

#[test]
fn what_an_rsa_key_signs_is_a_signature_of_its_own() {
    let algorithms: [(&str, &'static lc::RsaParameters); 6] = [
        ("RS256", &lc::RSA_PKCS1_2048_8192_SHA256),
        ("RS384", &lc::RSA_PKCS1_2048_8192_SHA384),
        ("RS512", &lc::RSA_PKCS1_2048_8192_SHA512),
        ("PS256", &lc::RSA_PSS_2048_8192_SHA256),
        ("PS384", &lc::RSA_PSS_2048_8192_SHA384),
        ("PS512", &lc::RSA_PSS_2048_8192_SHA512),
    ];
    for size in [KeySize::Rsa2048, KeySize::Rsa3072] {
        let pair = RsaKeyPair::generate(size).expect("a key is made");
        let der: Pkcs8V1Der<'_> = pair.as_der().expect("the key is written");
        let text = STANDARD.encode(pem("PRIVATE KEY", der.as_ref()));
        let read = "crypto.x509.parse_rsa_private_key(input)";
        let jwk = value(read, &text).expect("the key is read");
        for (alg, by) in algorithms {
            let (message, signature) = signed(alg, &json::to_json(&jwk));
            let key = lc::UnparsedPublicKey::new(by, pair.public_key().as_ref());
            key.verify(message.as_bytes(), &signature).expect(alg);
        }
    }
}

/// Encodes a private key as in SEC 1, with `point` as its public key.
fn sec1(curve: &[u8], d: &[u8], point: &[u8]) -> String {
    let parts: [&[u8]; 4] = [
        &[2, 1, 1],
        &tlv(4, &[d]),
        &tlv(0xa0, &[&tlv(6, &[curve])]),
        &tlv(0xa1, &[&tlv(3, &[&[0], point])]),
    ];
    STANDARD.encode(pem("EC PRIVATE KEY", &seq(&parts)))
}

/// Returns `X` and `Y` of the key in this text, or `None` if the key is
/// invalid.
fn point_of(text: &str) -> Option<Value> {
    let call = "[key.X, key.Y] if key := crypto.parse_private_keys(input)[0]";
    value(call, text)
}

fn numbers(point: &[u8]) -> Option<Value> {
    let (x, y) = point[1..].split_at(point.len() / 2);
    let [x, y] = [x, y].map(BigUint::from_bytes_be);
    Some(json::parse(&format!("[{x}, {y}]")).expect("numbers"))
}

type EcCurve = (
    &'static [u8],
    &'static lc::EcdsaSigningAlgorithm,
    &'static str,
);

/// The object identifier, the signing algorithm, and the order of each curve.
const CURVES: [EcCurve; 3] = [
    (
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
        &lc::ECDSA_P256_SHA256_FIXED_SIGNING,
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ),
    (
        &[0x2b, 0x81, 4, 0, 34],
        &lc::ECDSA_P384_SHA384_FIXED_SIGNING,
        "ffffffffffffffffffffffffffffffffffffffffffffffff\
         c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    ),
    (
        &[0x2b, 0x81, 4, 0, 35],
        &lc::ECDSA_P521_SHA512_FIXED_SIGNING,
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
         fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    ),
];

/// The public key is derived from the private number, even if the file contains
/// another point.
#[test]
fn the_public_half_of_a_private_key_is_derived() {
    for (curve, by, _) in CURVES {
        let other = EcdsaKeyPair::generate(by).expect("a key is made");
        for _ in 0..12 {
            let pair = EcdsaKeyPair::generate(by).expect("a key is made");
            let d: EcPrivateKeyBin<'_> = pair.private_key().as_be_bytes().expect("a number");
            let text = sec1(curve, d.as_ref(), other.public_key().as_ref());
            let point = pair.public_key().as_ref();
            assert_eq!(point_of(&text), numbers(point));
        }
    }
}

#[test]
fn a_private_number_out_of_range_is_no_key() {
    for (curve, by, order) in CURVES {
        let order = BigUint::parse_bytes(order.as_bytes(), 16).expect("a number");
        let size = order.to_bytes_be().len();
        let point = EcdsaKeyPair::generate(by).expect("a key is made");
        let read = |d: &BigUint| {
            let d = d.to_bytes_be();
            let d = [vec![0; size - d.len()], d].concat();
            point_of(&sec1(curve, &d, point.public_key().as_ref()))
        };
        let one = BigUint::from(1_u32);
        for none in [BigUint::ZERO, order.clone(), &order + &one] {
            assert_eq!(read(&none), None, "{none}");
        }
        // The keys 1 and `order - 1` have the base point and its negative, with
        // the same `x`.
        let (first, last) = (
            read(&one).expect("a key"),
            read(&(&order - &one)).expect("a key"),
        );
        assert!(first != last, "{first}");
        let x = |point: &Value| point.to_string().split(',').next().map(str::to_owned);
        assert_eq!(x(&first), x(&last));
    }
}

/// An RSA modulus with an odd number of bits isn't approved (FIPS 186-5, 5.1).
#[test]
fn an_rsa_key_with_an_odd_number_of_bits_ends_the_evaluation_in_fips_mode_alone() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // 2,049 bits. No signature is valid with this made-up key.
    let modulus = [&[1][..], &[0xab; 256]].concat();
    let key = format!(
        r#"{{"kty": "RSA", "e": "AQAB", "n": "{}"}}"#,
        URL_SAFE_NO_PAD.encode(modulus)
    );
    let token = format!("e30.e30.{}", URL_SAFE_NO_PAD.encode([1; 257]));
    let policy = format!("package t\np if not io.jwt.verify_rs256(`{token}`, `{key}`)");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let results = engine.eval(&query, &empty(), None, &Options::default());
    match cfg!(any(feature = "fips", feature = "fips-aws-lc")) {
        true => assert_eq!(results.expect_err("FIPS").code, EvalCode::Internal),
        false => assert_eq!(results.expect("the signature is invalid").len(), 1),
    }
}

/// OPA reads an X25519 key, and FIPS mode refuses it.
#[test]
fn an_x25519_key_ends_the_evaluation_in_fips_mode_alone() {
    let der = seq(&[
        &[2, 1, 0],
        &seq(&[&[6, 3, 0x2b, 0x65, 0x6e]]),
        &tlv(4, &[&tlv(4, &[&[7; 32]])]),
    ]);
    let text = Value::from(STANDARD.encode(pem("PRIVATE KEY", &der)));
    let policy = "package t\np if not crypto.parse_private_keys(input)";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let results = engine.eval(&query, &empty(), Some(&text), &Options::default());
    match cfg!(any(feature = "fips", feature = "fips-aws-lc")) {
        true => assert_eq!(results.expect_err("FIPS").code, EvalCode::Internal),
        false => assert!(results.expect("the key is read").is_empty()),
    }
}
