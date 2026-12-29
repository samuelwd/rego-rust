//! What a private key leaves in memory once a policy has signed with it. The
//! test looks through all the memory this process can write to, freed blocks
//! included, so it has the process to itself.
#![cfg(all(feature = "crypto", target_os = "linux"))]

use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rego_rust::{Engine, Options, Value};
use std::os::unix::fs::FileExt as _;
use std::sync::Mutex;

/// What to look for, masked so that the search does not find itself.
struct Needle(&'static str, Vec<u8>);

const MASK: u8 = 0xa5;
const LENGTH: usize = 24;

/// From the middle, as a freed block loses its first bytes to the allocator.
fn needle(what: &'static str, secret: &[u8]) -> Needle {
    let from = (secret.len() - LENGTH) / 2;
    let masked = secret[from..from + LENGTH].iter().map(|b| b ^ MASK);
    Needle(what, masked.collect())
}

/// A number's bytes as `num-bigint` keeps them.
fn turned(what: &'static str, number: &[u8]) -> Needle {
    let mut needle = needle(what, number);
    needle.1.reverse();
    needle
}

const CHUNK: usize = 1 << 20;
/// Outside the heap: what is read of the heap must not land in it.
static BUFFER: Mutex<[u8; CHUNK + LENGTH - 1]> = Mutex::new([0; CHUNK + LENGTH - 1]);

/// How often each is in memory now.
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
            // A page that is only reserved cannot be read.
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
            // It must hold nothing when the search comes to it.
            chunk.fill(0);
            at += CHUNK as u64;
        }
    }
    counts
}

/// The numbers of an RSA key: PKCS#8, with PKCS#1 in it.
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
    // Neither of these can be read to its end.
    let broken: Vec<u8> = d[60..120].iter().map(|b| b ^ 0x3c).collect();
    let broken_text = format!("{}*", URL_SAFE_NO_PAD.encode(&broken));
    let bad = object(&[("kty", "oct"), ("k", &broken_text)]);
    let other: Vec<u8> = d[120..240].iter().map(|b| b ^ 0x3c).collect();
    let lines = STANDARD.encode(&other);
    let (first, second) = lines.split_at(lines.len() / 2);
    let pem =
        format!("-----BEGIN PRIVATE KEY-----\n{first}\n{second}\n-----END PRIVATE KEY-----\n");

    let policy = "package t
rsa := io.jwt.encode_sign({\"alg\": \"RS256\"}, {}, input.rsa)
mac := io.jwt.encode_sign({\"alg\": \"HS256\"}, {}, input.oct)
bad := io.jwt.encode_sign({\"alg\": \"HS256\"}, {}, input.bad)
pem := crypto.parse_private_keys(input.pem)
all := [count([1 | rsa]), count([1 | mac]), count([1 | bad]), count([1 | pem])]";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.all = x").expect("the query loads");
    let input = Value::object(vec![
        ("rsa".into(), rsa),
        ("oct".into(), oct),
        ("bad".into(), bad),
        ("pem".into(), Value::from(pem.as_str())),
    ]);

    let needles = [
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
    assert_eq!(signed, "[1, 1, 0, 0]");
    for (Needle(what, _), (before, after)) in needles.iter().zip(before.iter().zip(&after)) {
        assert_eq!(after, before, "copies of {what}");
    }
}
