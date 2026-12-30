//! Tests that no additional copy of a private key stays in memory after a
//! policy has signed with the key or parsed it. The test counts pieces of the
//! keys before and after the evaluation, in all writable memory of its process,
//! including freed blocks. No other test may therefore run in the same process.
#![cfg(all(
    any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"),
    target_os = "linux"
))]

use aws_lc_rs::encoding::{AsBigEndian as _, AsDer as _, EcPrivateKeyBin, Pkcs8V1Der};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self as lc, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rego_rust::{Engine, Options, Value};
use std::os::unix::fs::FileExt as _;
use std::sync::Mutex;

/// The bytes to search for. They are masked, so that the search doesn't find
/// its own copy.
struct Needle(&'static str, Vec<u8>);

const MASK: u8 = 0xa5;
const LENGTH: usize = 24;

/// Takes the bytes from the middle of the secret, because the allocator
/// overwrites the first bytes of a freed block.
fn needle(what: &'static str, secret: &[u8]) -> Needle {
    let from = (secret.len() - LENGTH) / 2;
    let masked = secret[from..from + LENGTH].iter().map(|b| b ^ MASK);
    Needle(what, masked.collect())
}

/// Returns the needle for a number in the byte order in which `num-bigint`
/// stores it.
fn turned(what: &'static str, number: &[u8]) -> Needle {
    let mut needle = needle(what, number);
    needle.1.reverse();
    needle
}

const CHUNK: usize = 1 << 20;
/// This buffer isn't on the heap, because the search would otherwise find its
/// own copies of the heap's content.
static BUFFER: Mutex<[u8; CHUNK + LENGTH - 1]> = Mutex::new([0; CHUNK + LENGTH - 1]);

/// Returns how often each needle is in the writable memory of this process.
fn found(needles: &[Needle]) -> Vec<usize> {
    let memory = std::fs::File::open("/proc/self/mem").expect("the memory opens");
    let maps = std::fs::read_to_string("/proc/self/maps").expect("the map is read");
    let mut counts = vec![0; needles.len()];
    let mut chunk = BUFFER.lock().expect("one search at a time");
    for line in maps.lines() {
        let mut words = line.split_ascii_whitespace();
        let (range, rights) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let Some((from, to)) = range.split_once('-').filter(|_| rights.starts_with("rw")) else {
            continue;
        };
        let [mut at, to] = [from, to].map(|n| u64::from_str_radix(n, 16).expect("an address"));
        while at < to {
            let size = usize::try_from(to - at).map_or(chunk.len(), |n| n.min(chunk.len()));
            // Pages that are only reserved can't be read.
            let read = memory.read_at(&mut chunk[..size], at).unwrap_or(0);
            for byte in &mut chunk[..read] {
                *byte ^= MASK;
            }
            for (count, Needle(_, needle)) in counts.iter_mut().zip(needles) {
                let mut rest = &chunk[..read];
                while let Some(next) = rest.iter().position(|b| *b == needle[0]) {
                    *count += usize::from(rest[next..].starts_with(needle));
                    rest = &rest[next + 1..];
                }
            }
            // The search also covers this buffer, so it must be empty by then.
            chunk.fill(0);
            at += CHUNK as u64;
        }
    }
    counts
}

/// Returns the numbers of an RSA key. The key is in PKCS#8, which contains
/// PKCS#1.
fn numbers(mut der: &[u8]) -> Vec<&[u8]> {
    fn next<'a>(der: &mut &'a [u8]) -> (u8, &'a [u8]) {
        let (mut length, mut start) = (usize::from(der[1]), 2);
        if length > 127 {
            start += length & 127;
            length = der[2..start]
                .iter()
                .fold(0, |n, b| n << 8 | usize::from(*b));
        }
        let (tag, body) = (der[0], &der[start..start + length]);
        *der = &der[start + length..];
        (tag, body)
    }
    der = next(&mut der).1;
    let mut inner = der;
    while !der.is_empty() {
        let (tag, body) = next(&mut der);
        if tag == 4 {
            inner = body;
        }
    }
    inner = next(&mut inner).1;
    let mut out = Vec::new();
    while !inner.is_empty() {
        let number = next(&mut inner).1;
        out.push(number.strip_prefix(&[0]).unwrap_or(number));
    }
    out
}

fn object(parts: &[(&str, &str)]) -> Value {
    let part = |(name, text): &(&str, &str)| (Value::from(*name), Value::from(*text));
    Value::object(parts.iter().map(part).collect())
}

#[test]
fn a_private_key_is_cleared_once_it_was_used() {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key is made");
    let der: Pkcs8V1Der<'_> = pair.as_der().expect("the key is written");
    let numbers = numbers(der.as_ref());
    let texts: Vec<String> = numbers.iter().map(|n| URL_SAFE_NO_PAD.encode(n)).collect();
    let names = ["n", "e", "d", "p", "q", "dp", "dq", "qi"];
    let mut parts = vec![("kty", "RSA")];
    parts.extend(names.into_iter().zip(texts[1..].iter().map(String::as_str)));
    let rsa = object(&parts);
    let (d, p) = (numbers[3], numbers[4]);

    let secret: Vec<u8> = d[..60].iter().map(|b| b ^ 0x3c).collect();
    let mac = URL_SAFE_NO_PAD.encode(&secret);
    let oct = object(&[("kty", "oct"), ("k", &mac)]);
    // Neither of these two is a usable key. The first isn't valid Base64 at its
    // end, and the second is valid PEM whose bytes aren't a private key.
    let broken: Vec<u8> = d[60..120].iter().map(|b| b ^ 0x3c).collect();
    let broken_text = format!("{}*", URL_SAFE_NO_PAD.encode(&broken));
    let bad = object(&[("kty", "oct"), ("k", &broken_text)]);
    let other: Vec<u8> = d[120..240].iter().map(|b| b ^ 0x3c).collect();
    let lines = STANDARD.encode(&other);
    let (first, second) = lines.split_at(lines.len() / 2);
    let pem =
        format!("-----BEGIN PRIVATE KEY-----\n{first}\n{second}\n-----END PRIVATE KEY-----\n");

    let mut needles = vec![
        needle("d", d),
        needle("p", p),
        turned("d as words", d),
        turned("p as words", p),
        needle("d as text", texts[3].as_bytes()),
        needle("a secret", &secret),
        needle("a secret as text", mac.as_bytes()),
        needle("a secret that is cut off", &broken),
        needle("a secret from PEM", &other),
        needle("PEM without its line ends", lines.as_bytes()),
    ];
    let mut others = Vec::new();
    for (alg, curve, by) in [
        ("ES256", "P-256", &lc::ECDSA_P256_SHA256_FIXED_SIGNING),
        ("ES384", "P-384", &lc::ECDSA_P384_SHA384_FIXED_SIGNING),
        ("ES512", "P-521", &lc::ECDSA_P521_SHA512_FIXED_SIGNING),
    ] {
        let pair = EcdsaKeyPair::generate(by).expect("a key is made");
        let d: EcPrivateKeyBin<'_> = pair.private_key().as_be_bytes().expect("a number");
        let point = &pair.public_key().as_ref()[1..];
        let (x, y) = point.split_at(point.len() / 2);
        let [x, y, text] = [x, y, d.as_ref()].map(|part| URL_SAFE_NO_PAD.encode(part));
        let parts = [
            ("kty", "EC"),
            ("crv", curve),
            ("x", &x),
            ("y", &y),
            ("d", &text),
        ];
        others.push(Value::array(vec![alg.into(), object(&parts)]));
        needles.push(needle(curve, d.as_ref()));
        needles.push(turned(curve, d.as_ref()));
    }
    let seed: Vec<u8> = d[60..92].iter().map(|b| b ^ 0x5a).collect();
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("a key is made");
    let [x, text] = [pair.public_key().as_ref(), &seed].map(|part| URL_SAFE_NO_PAD.encode(part));
    let parts = [("kty", "OKP"), ("crv", "Ed25519"), ("x", &x), ("d", &text)];
    others.push(Value::array(vec!["EdDSA".into(), object(&parts)]));
    needles.push(needle("Ed25519", &seed));

    let policy = "package t
rsa := io.jwt.encode_sign({\"alg\": \"RS256\"}, {}, input.rsa)
mac := io.jwt.encode_sign({\"alg\": \"HS256\"}, {}, input.oct)
bad := io.jwt.encode_sign({\"alg\": \"HS256\"}, {}, input.bad)
pem := crypto.parse_private_keys(input.pem)
others := [1 | some [alg, key] in input.others; io.jwt.encode_sign({\"alg\": alg}, {}, key)]
all := [count([1 | rsa]), count([1 | mac]), count([1 | bad]), count([1 | pem]), count(others)]";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.all = x").expect("the query loads");
    let input = Value::object(vec![
        ("rsa".into(), rsa),
        ("oct".into(), oct),
        ("others".into(), Value::array(others)),
        ("bad".into(), bad),
        ("pem".into(), Value::from(pem.as_str())),
    ]);

    let before = found(&needles);
    assert!(before[0] > 0 && before[4] > 0, "the search finds nothing");
    let results = engine
        .eval(
            &query,
            &Value::object(Vec::new()),
            Some(&input),
            &Options::default(),
        )
        .expect("the policy runs");
    let signed = results[0]["x"].to_string();
    let after = found(&needles);
    assert_eq!(signed, "[1, 1, 0, 0, 4]");
    for (Needle(what, _), (before, after)) in needles.iter().zip(before.iter().zip(&after)) {
        assert_eq!(after, before, "copies of {what}");
    }
}
