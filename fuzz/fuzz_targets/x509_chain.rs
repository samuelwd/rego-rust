#![no_main]
//! Tests certificate chains with valid signatures, so that a mutation reaches
//! the rules that are checked after the signatures: name constraints, policies,
//! path lengths, and key usages.
//!
//! The input has one record for each certificate: the subject and the issuer (4
//! bits each), the key and the signer (4 bits each), a byte for the kind of
//! certificate, two bytes for a length, and that many bytes of extensions,
//! which are put into the certificate unchanged. The keys are made here from
//! fixed seeds.
//!
//! The two lowest bits of the kind are the version. If its highest bit is set,
//! the extensions start with a description of many names, which can be long. An
//! input this short couldn't contain them itself. See `many`.
#[path = "common.rs"]
mod common;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use libfuzzer_sys::fuzz_target;
use rego_rust::{Engine, Query, Value};
use std::sync::LazyLock;

static ENGINE: LazyLock<(Engine, Query)> = LazyLock::new(|| {
    common::load(
        "package fuzz
plain := crypto.x509.parse_and_verify_certificates(input.a)
any := crypto.x509.parse_and_verify_certificates_with_options(input.a, {\"KeyUsages\": [\"KeyUsageAny\"]})
host := crypto.x509.parse_and_verify_certificates_with_options(input.a, {\"DNSName\": \"a.example.com\"})",
    )
});
static KEYS: LazyLock<Vec<Ed25519KeyPair>> = LazyLock::new(|| {
    let key = |i| Ed25519KeyPair::from_seed_unchecked(&[i; 32]).expect("a key");
    (1..=6u8).map(key).collect()
});

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        256..=65535 => out.extend([0x82, (n >> 8) as u8, n as u8]),
        _ => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    parts.iter().for_each(|p| out.extend_from_slice(p));
    out
}

fn name(i: u8) -> Vec<u8> {
    let cn = tlv(0x30, &[&[6, 3, 0x55, 4, 3], &[0x0c, 1, b'a' + i]]);
    tlv(0x30, &[&tlv(0x31, &[&cn])])
}

const ED: &[u8] = &[0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
/// The most bytes that the repeated names of one extension take, so that the
/// whole chain still fits in a text that the engine reads.
const LIST: usize = 384 * 1024;

/// Makes one extension from five bytes and a text. The bytes are: whether the
/// extension is a list of names (0), or the names that an authority permits (1)
/// or excludes (2); the kind of name; how often the name occurs, as a power of
/// two, up to the size `LIST`; how many `a` are put before the text, which is
/// zero or a power of two; and the length of the text. The list of an authority
/// ends with a rule for the name `b`.
fn many(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let ([list, kind, times, stretch, length], rest) = bytes.split_first_chunk::<5>()?;
    let (text, rest) = rest.split_at_checked((*length as usize).min(rest.len()))?;
    let tag = [0x81, 0x82, 0x86, 0x87][*kind as usize % 4];
    let one = tlv(tag, &[&vec![b'a'; (1 << (stretch % 20)) >> 1], text]);
    let list = list % 3;
    let entry = |name: Vec<u8>| if list == 0 { name } else { tlv(0x30, &[&name]) };
    // The short rule after the long ones, which the leaf's names can match.
    let last = if list == 0 {
        Vec::new()
    } else {
        entry(tlv(tag, &[b"b"]))
    };
    let one = entry(one);
    let times = (1usize << (times % 16)).min(LIST / one.len()).max(1);
    let all = [one.repeat(times), last].concat();
    let (id, value) = match list {
        0 => (17, tlv(0x30, &[&all])),
        side => (30, tlv(0x30, &[&tlv(0x9f + side, &[&all])])),
    };
    let extension = tlv(0x30, &[&[6, 3, 0x55, 0x1d, id], &tlv(4, &[&value])]);
    Some((extension, rest))
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut all = Vec::new();
    let mut serial = 0u8;
    while rest.len() >= 5 && serial < 12 {
        let (head, tail) = rest.split_at(5);
        let n = (u16::from_be_bytes([head[3], head[4]]) as usize).min(tail.len());
        let (mut extensions, tail) = tail.split_at(n);
        rest = tail;
        serial += 1;
        let long = (head[2] & 0x80 != 0).then(|| many(extensions)).flatten();
        let made = long.map_or_else(Vec::new, |(made, after)| {
            extensions = after;
            made
        });
        let key = &KEYS[(head[1] >> 4) as usize % 6];
        let signer = &KEYS[(head[1] & 15) as usize % 6];
        let bits = tlv(3, &[&[0], key.public_key().as_ref()]);
        let version = tlv(0xa0, &[&[2, 1, head[2] % 4]]);
        let wrapped = tlv(0xa3, &[&tlv(0x30, &[&made, extensions])]);
        let tbs = tlv(
            0x30,
            &[
                if head[2] % 4 == 0 { &[] } else { &version },
                &[2, 1, serial],
                ED,
                &name((head[0] & 15) % 6),
                &tlv(0x30, &[b"\x17\x0d200101000000Z", b"\x17\x0d300101000000Z"]),
                &name((head[0] >> 4) % 6),
                &tlv(0x30, &[ED, &bits]),
                if n == 0 { &[] } else { &wrapped },
            ],
        );
        let signature = signer.sign(&tbs);
        all.extend(tlv(0x30, &[&tbs, ED, &tlv(3, &[&[0], signature.as_ref()])]));
    }
    if serial >= 2 {
        common::run(&ENGINE, &[("a", Value::from(B64.encode(&all).as_str()))]);
    }
});
