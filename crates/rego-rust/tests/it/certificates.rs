//! Tests of certificate chains, for rules and step counts that are easy to get
//! wrong. OPA 1.22.2 gives the same result in each case, unless the test says
//! otherwise.
//!
//! The certificates are written byte by byte, so that a test can break any
//! rule, and are signed with keys made for these tests. `docs/testing.md`
//! describes the comparison with OPA on randomly generated chains.

use crate::empty;
use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self as lc, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rego_rust::{Engine, EvalCode, EvalError, Limits, Options, Value};
use std::time::{Duration, Instant};

pub type Bytes = Vec<u8>;

pub fn tlv(tag: u8, parts: &[&[u8]]) -> Bytes {
    let body = parts.concat();
    let length = body.len().to_be_bytes();
    let short = &length[length
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(length.len() - 1)..];
    let mut out = vec![tag];
    if body.len() > 127 {
        out.push(0x80 | u8::try_from(short.len()).expect("a short length"));
    }
    out.extend(short);
    out.extend(body);
    out
}

pub fn seq(parts: &[&[u8]]) -> Bytes {
    tlv(0x30, parts)
}

const ED25519: &[u8] = &[0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
const TRUE: &[u8] = &[1, 1, 0xff];

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a seed makes a key")
}

fn public(seed: u8) -> Bytes {
    let bits = tlv(3, &[&[0], key(seed).public_key().as_ref()]);
    seq(&[ED25519, &bits])
}

fn signed(seed: u8, bytes: &[u8]) -> Bytes {
    key(seed).sign(bytes).as_ref().to_vec()
}

fn name(of: &str) -> Bytes {
    let part = seq(&[&[6, 3, 0x55, 4, 3], &tlv(12, &[of.as_bytes()])]);
    seq(&[&tlv(0x31, &[&part])])
}

/// A certificate for the key of `subject`, issued by `issuer`, and valid from
/// 2020 to 2030.
struct Cert<'a> {
    subject: &'a str,
    issuer: &'a str,
    key: Bytes,
    extensions: &'a [Bytes],
    algorithm: &'a [u8],
}

impl Cert<'_> {
    fn signed(&self, sign: impl Fn(&[u8]) -> Bytes) -> Bytes {
        let extensions = self.extensions.concat();
        let tbs = seq(&[
            &[0xa0, 3, 2, 1, 2],
            &[2, 1, 1],
            self.algorithm,
            &name(self.issuer),
            &seq(&[b"\x17\x0d200101000000Z", b"\x17\x0d300101000000Z"]),
            &name(self.subject),
            &self.key,
            &tlv(0xa3, &[&seq(&[&extensions])]),
        ]);
        let signature = tlv(3, &[&[0], &sign(&tbs)]);
        seq(&[&tbs, self.algorithm, &signature])
    }
}

/// Returns a certificate that is signed with the key made from the seed
/// `signer`.
fn cert(subject: &str, key: Bytes, issuer: &str, signer: u8, extensions: &[Bytes]) -> Bytes {
    let cert = Cert {
        subject,
        issuer,
        key,
        extensions,
        algorithm: ED25519,
    };
    cert.signed(|bytes| signed(signer, bytes))
}

/// Returns one of X.509's own extensions, by the last part of its object
/// identifier.
fn extension(number: u8, value: &[u8]) -> Bytes {
    seq(&[&[6, 3, 0x55, 0x1d, number], &tlv(4, &[value])])
}

fn authority() -> Bytes {
    extension(19, &seq(&[TRUE]))
}

const MAIL: u8 = 0x81;
const DNS: u8 = 0x82;
const URI: u8 = 0x86;

fn names(all: &[(u8, String)]) -> Bytes {
    let all: Vec<Bytes> = all.iter().map(|(t, n)| tlv(*t, &[n.as_bytes()])).collect();
    extension(17, &seq(&[&all.concat()]))
}

/// Returns the name constraints of an authority: names that it permits (`0xa0`)
/// or excludes (`0xa1`).
fn constraints(how: u8, all: &[(u8, String)]) -> Bytes {
    let rule = |(t, n): &(u8, String)| seq(&[&tlv(*t, &[n.as_bytes()])]);
    let all: Vec<Bytes> = all.iter().map(rule).collect();
    extension(30, &seq(&[&tlv(how, &[&all.concat()])]))
}

fn root() -> Bytes {
    cert("root", public(1), "root", 1, &[authority()])
}

/// Returns a chain of a root, an authority with these name constraints, and a
/// leaf with these names.
fn constrained(how: u8, rules: &[(u8, String)], leaf: &[(u8, String)]) -> Bytes {
    let below = [authority(), constraints(how, rules)];
    let below = cert("mid", public(2), "root", 1, &below);
    let leaf = cert("leaf", public(3), "mid", 2, &[names(leaf)]);
    [root(), below, leaf].concat()
}

fn call(body: &str, bytes: &[u8], steps: u64) -> Result<Value, EvalError> {
    let policy = format!("package t\np := {body}");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let text = Value::from(STANDARD.encode(bytes));
    let options = Options::default()
        .with_strict(true)
        .with_limits(Limits::default().with_steps(steps));
    let results = engine.eval(&query, &empty(), Some(&text), &options)?;
    Ok(results.first().map_or(Value::null(), |r| r["x"].clone()))
}

/// Returns whether the chain is valid in 2027, or the error that ends the
/// evaluation.
fn holds(chain: &[u8], steps: u64) -> Result<bool, EvalError> {
    let body = "crypto.x509.parse_and_verify_certificates_with_options(input, \
                {\"CurrentTime\": 1800000000000000000})[0]";
    call(body, chain, steps).map(|value| value == Value::from(true))
}

const STEPS: u64 = 100_000_000;

/// Checks that the time grows about in proportion to the size, and not to its
/// square: one run with ten times the size may take at most four times as long
/// as ten runs. Tries up to three times, because the machine can be busy.
#[track_caller]
pub fn grows_with_its_size(run: impl Fn(usize)) {
    let time = |size, runs| {
        let begun = Instant::now();
        (0..runs).for_each(|_| run(size));
        begun.elapsed()
    };
    let slow = |_: &i32| time(10, 1) > time(1, 10) * 4;
    assert!((0..3).take_while(slow).count() < 3, "it grows too fast");
}

/// A constraint must not be parsed again for every name, and the steps must
/// cover more than the number of pairs. Otherwise, the first of these chains
/// takes half a minute.
#[test]
fn a_long_name_constraint_is_read_once() {
    let long = "a".repeat(380_000);
    let mail = |text: &str| (MAIL, text.to_string());
    let dns = |text: &str| (DNS, text.to_string());
    let many = |name| vec![name; 45_000];
    let begun = crate::Clock::start();
    for (how, rules, names, valid) in [
        (
            0xa0,
            vec![mail(&format!("{long}@x")), mail("b")],
            many(mail("a@b")),
            true,
        ),
        (
            0xa1,
            vec![dns(&format!("{long}.x"))],
            many(dns("*.a")),
            true,
        ),
        // The reverse: one name with a wildcard, and many constraints.
        (
            0xa1,
            many(dns("b.x")),
            vec![dns(&format!("*{long}.x"))],
            false,
        ),
    ] {
        let chain = constrained(how, &rules, &names);
        assert_eq!(holds(&chain, 3_000_000).ok(), Some(valid));
    }
    let taken = begun.elapsed();
    assert!(taken < Duration::from_secs(20), "it took {taken:?}");
}

/// Both chains have the same number of constraints and names, but the second
/// has longer ones. The length of the compared names counts too.
#[test]
fn long_names_cost_more_than_short_ones() {
    let chain = |length| {
        let text = |end| (DNS, format!("{}{end}", "a".repeat(length)));
        constrained(0xa1, &vec![text('b'); 400], &vec![text('c'); 400])
    };
    assert_eq!(holds(&chain(10), 3_000_000).ok(), Some(true));
    let error = holds(&chain(900), 3_000_000).expect_err("it takes too many steps");
    assert_eq!(error.code, EvalCode::Budget);
}

/// Go compares a certificate with those of the chain that have its subject and key,
/// and stops at the first of them where only one of the two has alternative names. The
/// certificate can then be in the chain again, until the limit on signature checks
/// ends the search before it reaches the last certificate, which leads to the root.
#[test]
fn a_certificate_can_be_in_a_chain_twice_as_in_go() {
    let named = |name: &str| names(&[(DNS, name.to_owned())]);
    let own = |more: &[Bytes]| {
        let extensions = [&[authority()], more].concat();
        cert("mid", public(2), "mid", 2, &extensions)
    };
    let (plain, first, second) = (own(&[]), own(&[named("a")]), own(&[named("b")]));
    let last = cert("mid", public(2), "root", 1, &[authority(), named("c")]);
    let leaf = cert("leaf", public(3), "mid", 2, &[]);
    for (between, valid) in [
        ([&plain, &first, &last], false),
        ([&first, &plain, &last], false),
        ([&first, &second, &last], true),
        ([&last, &plain, &first], true),
        ([&plain, &plain, &last], true),
    ] {
        let [one, two, three] = between;
        let chain = [&root(), one, two, three, &leaf]
            .map(Vec::as_slice)
            .concat();
        assert_eq!(holds(&chain, STEPS).ok(), Some(valid));
    }
}

/// Go's `net.SplitHostPort` only accepts brackets around the whole host.
#[test]
fn a_host_with_a_stray_bracket_is_not_held_to_be_below_a_domain() {
    let rules = [(URI, "example.com".to_string())];
    // The URI, whether the chain is valid if the domain is permitted, and
    // whether it is valid if the domain is excluded.
    for (uri, permitted, excluded) in [
        ("https://a.example.com:80/", true, false),
        ("https://a.example.com/", true, false),
        ("https://b.test:80/", false, true),
        ("https://b.test]a.example.com:80/", false, false),
        ("x://b.test]a.example.com:80/", false, false),
        ("x://b.test]:80,a.example.com:80/", false, false),
        ("x://[::1]:80/", false, false),
    ] {
        for (how, valid) in [(0xa0, permitted), (0xa1, excluded)] {
            let chain = constrained(how, &rules, &[(URI, uri.to_string())]);
            assert_eq!(holds(&chain, STEPS).ok(), Some(valid), "{how:x} {uri}");
        }
    }
}

const SHA256: &[u8] = &[0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0];

/// The expected results also match those of Go's own parser.
#[test]
fn pss_parameters_are_read_as_go_reads_them() {
    let rsa = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key is made");
    let mask = seq(&[&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8], SHA256]);
    let (hash, mask) = (tlv(0xa0, &[SHA256]), tlv(0xa1, &[&mask]));
    let salt: &[u8] = &[0xa2, 3, 2, 1, 32];
    let whole = [&hash[..], &mask, salt].concat();
    let and = |more: &[u8]| [&whole[..], more].concat();
    let bits = tlv(3, &[&[0], rsa.public_key().as_ref()]);
    let rsa_id = [
        0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0,
    ];
    let rsa_key = seq(&[&rsa_id, &bits]);
    for (what, parameters, valid) in [
        ("as they should be", whole.clone(), true),
        ("with the trailer", and(&[0xa3, 3, 2, 1, 1]), true),
        ("with another trailer", and(&[0xa3, 3, 2, 1, 2]), false),
        // Go ignores additional elements, but not an element without content.
        ("a number more", and(&[2, 1, 1]), true),
        ("a null more", and(&[5, 0]), false),
        ("an empty trailer", and(&[0xa3, 0]), false),
        (
            "an empty trailer, and more",
            and(&[0x83, 0, 2, 1, 1]),
            false,
        ),
        ("half an element more", and(&[5]), false),
        (
            "a null in the first field",
            [&tlv(0xa0, &[SHA256, &[5, 0]])[..], &mask, salt].concat(),
            false,
        ),
        ("no salt", [&hash[..], &mask].concat(), false),
    ] {
        let id = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10];
        let leaf = Cert {
            subject: "leaf",
            issuer: "root",
            key: public(3),
            extensions: &[names(&[(DNS, "a.example.com".into())])],
            algorithm: &seq(&[&id, &seq(&[&parameters])]),
        };
        let leaf = leaf.signed(|bytes| {
            let mut out = vec![0; rsa.public_modulus_len()];
            rsa.sign(&lc::RSA_PSS_SHA256, &SystemRandom::new(), bytes, &mut out)
                .expect("the key signs");
            out
        });
        let root = cert("root", rsa_key.clone(), "root", 1, &[authority()]);
        let answer = holds(&[root, leaf].concat(), STEPS);
        assert_eq!(answer.ok(), Some(valid), "{what}");
    }
}

/// The generator point of P-224, which is the public key of the private key 1.
const G224: [u8; 57] = [
    4, 0xb7, 0x0e, 0x0c, 0xbd, 0x6b, 0xb4, 0xbf, 0x7f, 0x32, 0x13, 0x90, 0xb9, 0x4a, 0x03, 0xc1,
    0xd3, 0x56, 0xc2, 0x11, 0x22, 0x34, 0x32, 0x80, 0xd6, 0x11, 0x5c, 0x1d, 0x21, 0xbd, 0x37, 0x63,
    0x88, 0xb5, 0xf7, 0x23, 0xfb, 0x4c, 0x22, 0xdf, 0xe6, 0xcd, 0x43, 0x75, 0xa0, 0x5a, 0x07, 0x47,
    0x64, 0x44, 0xd5, 0x81, 0x99, 0x85, 0x00, 0x7e, 0x34,
];

fn p224(point: &[u8]) -> Bytes {
    let id = [
        6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b, 0x81, 4, 0, 0x21,
    ];
    seq(&[&seq(&[&id]), &tlv(3, &[&[0], point])])
}

/// `aws-lc-rs` doesn't support P-224. A valid P-224 key can still be in a
/// chain. The evaluation ends with an error only if a signature has to be
/// checked with that key.
#[test]
fn a_key_that_cannot_be_used_matters_only_when_it_is() {
    const ECDSA: &[u8] = &[0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    let mid = |key| cert("mid", key, "root", 1, &[authority()]);
    let good = mid(public(2));
    let odd = mid(p224(&G224));
    let leaf = cert("leaf", public(3), "mid", 2, &[]);
    let by_odd = |r: &[u8]| {
        let cert = Cert {
            subject: "leaf",
            issuer: "mid",
            key: public(3),
            extensions: &[],
            algorithm: ECDSA,
        };
        cert.signed(|_| seq(&[&tlv(2, &[r]), &[2, 1, 1]]))
    };
    let chain = |all: &[&Bytes]| {
        let all: Vec<&[u8]> = all.iter().map(|one| &one[..]).collect();
        holds(&all.concat(), STEPS)
    };
    let elsewhere = cert("other", p224(&G224), "other", 5, &[authority()]);
    let root = root();
    assert_eq!(chain(&[&root, &elsewhere, &good, &leaf]).ok(), Some(true));
    assert_eq!(chain(&[&root, &odd, &good, &leaf]).ok(), Some(true));
    assert_eq!(chain(&[&root, &odd, &leaf]).ok(), Some(false));
    let own = cert("leaf", p224(&G224), "root", 1, &[]);
    assert_eq!(chain(&[&root, &own]).ok(), Some(true));
    // This `r` has 32 bytes, more than P-224 allows. The signature is therefore
    // invalid, and the engine doesn't need the key to tell.
    let foreign = by_odd(&[1; 32]);
    assert_eq!(chain(&[&root, &odd, &good, &foreign]).ok(), Some(false));
    // This signature may be valid. This engine can't check it, so the
    // evaluation ends with an error.
    let own = by_odd(&[1; 28]);
    let error = chain(&[&root, &odd, &good, &own]).expect_err("it cannot be told");
    assert_eq!(error.code, EvalCode::Internal);
    // A key that isn't a point on the curve makes the whole list unreadable.
    let mut off = G224;
    off[56] ^= 1;
    let off = cert("other", p224(&off), "other", 5, &[authority()]);
    assert_eq!(chain(&[&root, &off, &good, &leaf]).ok(), Some(false));
}

#[test]
fn a_key_on_p224_is_shown() {
    let cert = cert("a", p224(&G224), "a", 1, &[]);
    let body = "[[k.X, k.Y] | k := crypto.x509.parse_certificates(input)[0].PublicKey][0]";
    let shown = call(body, &cert, STEPS).map(|value| value.to_string());
    let want = "[19277929113566293071110308034699488026831934219452440156649784352033, \
                19926808758034470970197974370888749184205991990603949537637343198772]";
    assert_eq!(shown.ok().as_deref(), Some(want));
}

/// The time for writing a number in decimal grows with the square of its
/// length.
#[test]
fn a_huge_number_in_a_policys_name_is_charged_for() {
    let policy = |length| {
        let oid = tlv(6, &[&[0x2a], &vec![0xff; length], &[0x7f]]);
        let policies = extension(32, &seq(&[&seq(&[&oid])]));
        cert("a", public(1), "a", 1, &[policies])
    };
    let read = |length| {
        let body = "count(crypto.x509.parse_certificates(input)[0].Policies)";
        call(body, &policy(length), 2_000_000)
    };
    assert_eq!(read(50_000).ok(), Some(Value::from(1)));
    let error = read(700_000).expect_err("it takes too many steps");
    assert_eq!(error.code, EvalCode::Budget);
}

/// OPA's library accepts the name `EDDSA`, but then finds no key that matches
/// it.
#[test]
fn a_token_that_names_eddsa_in_capitals_is_refused() {
    let url = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let jwk = format!(
        r#"{{\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"{}\"}}"#,
        url(key(3).public_key().as_ref())
    );
    for (alg, valid) in [("EdDSA", true), ("Ed25519", true), ("EDDSA", false)] {
        let header = url(format!(r#"{{"alg": "{alg}"}}"#).as_bytes());
        let message = format!("{header}.{}", url(b"{}"));
        let token = format!("{message}.{}", url(&signed(3, message.as_bytes())));
        let body = format!("io.jwt.decode_verify(\"{token}\", {{\"cert\": \"{jwk}\"}})[0]");
        let answer = call(&body, &[], STEPS);
        assert_eq!(answer.ok(), Some(Value::from(valid)), "{alg}");
    }
}

/// A key of 2,047 bits, which this engine can't use here, comes before a key of
/// 2,048 bits. Signatures of both keys have the same length.
#[test]
fn a_key_that_cannot_be_used_does_not_hide_the_next() {
    let rsa = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key is made");
    let url = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let header = url(br#"{"alg": "RS384"}"#);
    let message = format!("{header}.{}", url(b"{}"));
    let mut signature = vec![0; rsa.public_modulus_len()];
    rsa.sign(
        &lc::RSA_PKCS1_SHA384,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .expect("the key signs");
    // The modulus is the first number of the public key, after two headers.
    let good = &rsa.public_key().as_ref()[9..265];
    let mut odd = good.to_vec();
    odd[0] = 0x7f;
    let set = |keys: &[&[u8]]| {
        let key = |n: &&[u8]| format!(r#"{{"kty": "RSA", "e": "AQAB", "n": "{}"}}"#, url(n));
        let keys: Vec<String> = keys.iter().map(key).collect();
        let token = format!("{message}.{}", url(&signature));
        let set = format!(r#"{{"keys": [{}]}}"#, keys.join(", "));
        call(
            &format!("io.jwt.verify_rs384(`{token}`, `{set}`)"),
            &[],
            STEPS,
        )
    };
    assert_eq!(set(&[&odd, good]).ok(), Some(Value::from(true)));
    let error = set(&[&odd]).expect_err("it cannot be told");
    assert_eq!(error.code, EvalCode::Internal);
}

/// Go parses every number in a key as a `float64`, and rejects the key if a
/// number is too large for that.
#[test]
fn a_key_with_a_number_past_go_s_range_is_refused() {
    for (number, valid) in [("1e308", true), ("1e309", false), ("-1e400", false)] {
        let key =
            format!("{{\"kty\": \"oct\", \"k\": \"AAAAAAAAAAAAAAAAAAAA\", \"zz\": {number}}}");
        let body = format!("io.jwt.encode_sign_raw(`{{\"alg\": \"HS256\"}}`, `{{}}`, `{key}`)");
        assert_eq!(call(&body, &[], STEPS).is_ok(), valid, "{number}");
    }
}

/// Before a key signs, its numbers are checked against each other, as in Go's
/// `checkPrivateKey`. If the key has `dp`, `dq`, and `qi`, the library checks
/// the modulus and how the exponents and `qi` follow from the primes. This
/// engine checks the rest: the size of `d`, and the distance between the
/// primes.
#[test]
fn an_rsa_key_signs_only_when_its_parts_belong_together() {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key is made");
    let der: Pkcs8V1Der<'_> = pair.as_der().expect("the key is written");
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der.as_ref())
    );
    let sign = |change: &str| {
        let body = format!(
            "io.jwt.encode_sign({{\"alg\": \"RS256\"}}, {{}}, object.union(k, {change}))
            k := crypto.x509.parse_rsa_private_key(base64.decode(input))"
        );
        call(&body, pem.as_bytes(), STEPS).is_ok()
    };
    assert!(sign("{}"));
    // The two primes are swapped, so `qi` would have to be a different number.
    assert!(!sign("{\"p\": k.q, \"q\": k.p}"));
    for name in ["n", "d", "p", "q", "dp", "dq", "qi"] {
        assert!(!sign(&format!("{{\"{name}\": \"AQAB\"}}")), "{name}");
    }
    assert!(!sign("{\"d\": k.n}"));
}

/// Go ignores unknown elements at the end of a key, but still reads their tags
/// and lengths.
#[test]
fn an_rsa_key_ends_with_whole_elements() {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key is made");
    let der: Pkcs8V1Der<'_> = pair.as_der().expect("the key is written");
    // The end of the PKCS#1 key, after the header of PKCS#8 and the first bytes
    // of the key.
    let own = &der.as_ref()[30..];
    let ends: [(&[u8], bool); 7] = [
        (&[], true),
        (&[5, 0], true),
        (&[0xff, 0x44, 0], true),
        (&[0x30, 0], true),
        (&[0x9f, 0x1e, 0], false),
        (&[5], false),
        (&[2], false),
    ];
    for (end, valid) in ends {
        let text = STANDARD.encode(seq(&[own, end]));
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{text}\n-----END RSA PRIVATE KEY-----\n");
        let body = "crypto.x509.parse_rsa_private_key(base64.decode(input)).kty";
        let read = call(body, pem.as_bytes(), STEPS);
        assert_eq!(read.is_ok(), valid, "{end:?}");
    }
}

/// OPA's library accepts at most 10 certificates with a key.
#[test]
fn a_key_comes_with_ten_certificates_at_most() {
    let certificate = STANDARD.encode(root());
    for (count, valid) in [(10, true), (11, false)] {
        let all = vec![format!("\"{certificate}\""); count].join(", ");
        let key =
            format!("{{\"kty\": \"oct\", \"k\": \"AAAAAAAAAAAAAAAAAAAA\", \"x5c\": [{all}]}}");
        let body = format!("io.jwt.encode_sign_raw(`{{\"alg\": \"HS256\"}}`, `{{}}`, `{key}`)");
        assert_eq!(call(&body, &[], STEPS).is_ok(), valid, "{count}");
    }
}

/// Returns a certificate request with these attributes.
fn request(attributes: &[u8]) -> Bytes {
    let inner = seq(&[
        &[2, 1, 0],
        &name("someone"),
        &public(3),
        &tlv(0xa0, &[attributes]),
    ]);
    let signature = signed(3, &inner);
    seq(&[&inner, ED25519, &tlv(3, &[&[0], &signature])])
}

/// A request with more attributes than the limit ends the evaluation. If it
/// were undefined instead, it would look like a malformed request.
#[test]
fn a_request_with_too_many_attributes_is_not_called_malformed() {
    let attribute = seq(&[&[6, 3, 0x2a, 3, 4], &tlv(0x31, &[])]);
    let read = |count| {
        let body = "crypto.x509.parse_certificate_request(input).Version";
        call(body, &request(&attribute.repeat(count)), STEPS).map_err(|error| error.code)
    };
    assert_eq!(read(1000), Ok(Value::from(0)));
    assert_eq!(read(1001), Err(EvalCode::Size));
}

/// Returns an attribute that requests extensions, by the last part of their
/// object identifiers.
fn asking(numbers: impl Iterator<Item = u32>) -> Bytes {
    let low = |n: u32| u8::try_from(n % 128).expect("seven bits");
    let one = |n: u32| {
        let part = [0x80 | low(n / 16384 + 1), 0x80 | low(n / 128), low(n)];
        seq(&[&[6, 4, 0x2a], &part, &[4, 0]])
    };
    let all: Vec<Bytes> = numbers.map(one).collect();
    let name = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14];
    seq(&[&name, &tlv(0x31, &[&seq(&[&all.concat()])])])
}

/// The limit on extensions applies to each attribute, so one request can have
/// very many. An extension must not be compared with all earlier ones.
#[test]
fn a_request_with_very_many_extensions_is_read_at_once() {
    let read = |attributes: &[u8]| {
        let body = "count(crypto.x509.parse_certificate_request(input).Extensions)";
        call(body, &request(attributes), STEPS)
    };
    grows_with_its_size(|size| {
        let of = |part| asking(part * 1000..(part + 1) * 1000);
        let many: Vec<Bytes> = (0..7 * size as u32).map(of).collect();
        let count = i64::try_from(7000 * size).expect("a small number");
        assert_eq!(read(&many.concat()).ok(), Some(Value::from(count)));
    });
    // Two extensions with the same identifier are refused, in one attribute or
    // in two.
    let in_two = [asking(0..5), asking(4..6)].concat();
    for twice in [asking([1, 1].into_iter()), in_two] {
        assert_eq!(read(&twice).map_err(|e| e.code), Err(EvalCode::Builtin));
    }
}

/// The requested name can be long, and a leaf can have very many names with a
/// wildcard. The end of the requested name's first label must not be searched
/// for again for each of them.
#[test]
fn a_long_name_is_held_against_many_wildcards_at_once() {
    let holds = |wildcards: usize, length: usize, end: &str| {
        let names = names(&vec![(DNS, "*.a".to_string()); wildcards]);
        let chain = [root(), cert("leaf", public(3), "root", 1, &[names])].concat();
        let body = format!(
            "crypto.x509.parse_and_verify_certificates_with_options(input, {{\
             \"CurrentTime\": 1800000000000000000, \"DNSName\": \
             concat(\"\", [replace(sprintf(\"%{length}s\", [\"b\"]), \" \", \"b\"), \"{end}\"])}})[0]"
        );
        call(&body, &chain, STEPS).ok()
    };
    grows_with_its_size(|size| {
        let answer = holds(10_000 * size, 400_000 * size, "");
        assert_eq!(answer, Some(Value::from(false)));
    });
    assert_eq!(holds(2, 20, ".b"), Some(Value::from(false)));
    assert_eq!(holds(2, 20, ".a"), Some(Value::from(true)));
    assert_eq!(holds(2, 20, ".a."), Some(Value::from(true)));
    assert_eq!(holds(2, 20, ".b.a"), Some(Value::from(false)));
}

/// A requested usage is only looked for once, even if it is listed many times.
#[test]
fn a_use_named_many_times_is_asked_for_once() {
    let server: &[u8] = &[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];
    grows_with_its_size(|size| {
        let uses = extension(37, &seq(&[&server.repeat(7000 * size)]));
        let chain = [root(), cert("leaf", public(3), "root", 1, &[uses])].concat();
        let body = format!(
            "crypto.x509.parse_and_verify_certificates_with_options(input, {{\
             \"CurrentTime\": 1800000000000000000, \"KeyUsages\": \
             [\"KeyUsageClientAuth\" | some i in numbers.range(1, {})]}})[0]",
            10_000 * size
        );
        let answer = call(&body, &chain, STEPS).ok();
        assert_eq!(answer, Some(Value::from(false)));
    });
}

/// The primes of a key can be far longer than its modulus. The time to compute
/// the missing values of a key with three primes depends on the length of the
/// primes, so the steps must too. Go's rules for such a key don't compare the
/// primes with the modulus.
#[test]
fn an_rsa_key_is_charged_for_its_primes() {
    let number = |last: u8| tlv(2, &[&[1], &[0; 2040], &[last]]);
    let (p, q) = (number(1), number(3));
    let small: &[u8] = &[2, 1, 1];
    let key = seq(&[
        small,
        &[2, 1, 101],
        &[2, 1, 3],
        &[2, 1, 5],
        &p,
        &q,
        &small.repeat(3),
        &seq(&[&seq(&[&[2, 1, 11], small, small])]),
    ]);
    let text = STANDARD.encode(key);
    let body = format!(
        "count(crypto.parse_private_keys(\"-----BEGIN RSA PRIVATE KEY-----\\n{text}\\n-----END RSA PRIVATE KEY-----\\n\"))"
    );
    assert_eq!(call(&body, &[], STEPS).ok(), Some(Value::from(1)));
    let error = call(&body, &[], 1_000_000).expect_err("it takes too many steps");
    assert_eq!(error.code, EvalCode::Budget);
}
