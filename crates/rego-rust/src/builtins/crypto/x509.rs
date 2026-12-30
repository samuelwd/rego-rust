//! `crypto.x509.*` and `crypto.parse_private_keys`, after OPA 1.22.2's
//! `v1/topdown/crypto.go`: the PEM and base64 forms that each function accepts,
//! and its result for invalid input.

use super::cert::{self, Cert};
use super::keys::{self, Private, Public};
use super::{
    Context, Failure, Out, Secret, bounded, cert_json, chain, failed, from_base64, jwk, object,
    pem, secret_from_base64, to_base64,
};
use crate::builtins::time;
use crate::value::{Repr, Value};

const BEGIN: &str = "-----BEGIN";

/// Returns the concatenated DER of every certificate in the text, which is PEM,
/// or base64 of PEM or DER. Fails if a PEM block isn't a certificate.
fn certificates(context: &mut Context, text: &str) -> Result<Vec<u8>, Failure> {
    let decoded;
    let mut rest = if text.starts_with(BEGIN) {
        text.as_bytes()
    } else {
        decoded = from_base64(text)?;
        if !decoded.starts_with(BEGIN.as_bytes()) {
            return Ok(decoded);
        }
        &decoded[..]
    };
    let mut out = Vec::new();
    while let Some((block, after)) = pem::decode(context, rest)? {
        if block.kind != b"CERTIFICATE" {
            return failed("a PEM block is not a CERTIFICATE");
        }
        out.extend_from_slice(&block.bytes);
        rest = after;
    }
    Ok(out)
}

pub fn parse_certificates(context: &mut Context, args: &[Value]) -> Out {
    let der = certificates(context, bounded(args, 0)?)?;
    let certs = cert::parse_all(context, &der)?;
    answer(context, &certs.iter().collect::<Vec<_>>(), true)
}

fn answer(context: &mut Context, certs: &[&Cert<'_>], uri_texts: bool) -> Out {
    let certs = certs.iter();
    let all: Result<_, _> = certs
        .map(|cert| cert_json::cert(context, cert, uri_texts))
        .collect();
    Ok(Value::array(all?))
}

/// Turns a failure into OPA's answer for a chain that doesn't verify: `[false,
/// []]`. A limit still ends the evaluation.
fn no(failure: Failure) -> Out {
    match failure {
        Failure::Limit(_) => Err(failure),
        _ => Ok(Value::array(vec![false.into(), Value::array(Vec::new())])),
    }
}

fn verified(
    context: &mut Context,
    certs: &[Cert<'_>],
    options: &chain::Options<'_>,
    uri_texts: bool,
) -> Out {
    match chain::verify(context, certs, options)? {
        Some(chain) => {
            let chain = answer(context, &chain, uri_texts)?;
            Ok(Value::array(vec![true.into(), chain]))
        }
        None => no(Failure::Nothing),
    }
}

fn now(context: &mut Context) -> Result<i64, Failure> {
    match time::now_ns(context, &[])? {
        Value(Repr::Number(now)) => now.to_i64().map_or_else(|| failed("no time"), Ok),
        _ => failed("no time"),
    }
}

pub fn parse_and_verify(context: &mut Context, args: &[Value]) -> Out {
    let text = bounded(args, 0)?;
    let options = chain::Options {
        now: now(context)?,
        name: "",
        uses: Vec::new(),
    };
    let der = match certificates(context, text) {
        Ok(der) => der,
        Err(failure) => return no(failure),
    };
    match cert::parse_all(context, &der) {
        Ok(certs) => verified(context, &certs, &options, true),
        Err(failure) => no(failure),
    }
}

pub fn parse_and_verify_with_options(context: &mut Context, args: &[Value]) -> Out {
    let text = bounded(args, 0)?;
    object(args, 1)?;
    // After checking that the options are an object, OPA reads the
    // certificates before checking the individual options. Unreadable
    // certificates give `[false, []]` even if an option is invalid.
    let der = match certificates(context, text) {
        Ok(der) => der,
        Err(failure) => return no(failure),
    };
    let certs = match cert::parse_all(context, &der) {
        Ok(certs) => certs,
        Err(failure) => return no(failure),
    };
    let options = options(context, args)?;
    verified(context, &certs, &options, false)
}

/// The names of the extended key usages, each at the index of its number in
/// Go's `x509.ExtKeyUsage`.
const USES: [&str; 14] = [
    "KeyUsageAny",
    "KeyUsageServerAuth",
    "KeyUsageClientAuth",
    "KeyUsageCodeSigning",
    "KeyUsageEmailProtection",
    "KeyUsageIPSECEndSystem",
    "KeyUsageIPSECTunnel",
    "KeyUsageIPSECUser",
    "KeyUsageTimeStamping",
    "KeyUsageOCSPSigning",
    "KeyUsageMicrosoftServerGatedCrypto",
    "KeyUsageNetscapeServerGatedCrypto",
    "KeyUsageMicrosoftCommercialCodeSigning",
    "KeyUsageMicrosoftKernelCodeSigning",
];

fn options<'a>(context: &mut Context, args: &'a [Value]) -> Result<chain::Options<'a>, Failure> {
    let mut out = chain::Options {
        now: now(context)?,
        name: "",
        uses: Vec::new(),
    };
    for (key, value) in object(args, 1)? {
        let Some(key) = key.as_str() else {
            continue;
        };
        match (key, value) {
            ("DNSName", Value(Repr::String(name, _))) => out.name = name.trim_matches('"'),
            ("DNSName", _) => return failed("'DNSName' should be a string"),
            ("CurrentTime", Value(Repr::Number(_))) => {
                out.now = super::super::whole(std::slice::from_ref(value), 0)?;
            }
            ("CurrentTime", _) => return failed("'CurrentTime' should be a number"),
            // Go no longer counts comparisons, so the value is checked and then
            // ignored. The limit on steps bounds the work here.
            ("MaxConstraintComparisons", Value(Repr::Number(_))) => {
                super::super::whole(std::slice::from_ref(value), 0)?;
            }
            ("MaxConstraintComparisons", _) => {
                return failed("'MaxConstraintComparisons' should be a number");
            }
            ("KeyUsages", Value(Repr::Array(_)) | Value(Repr::Set(_))) => {
                let names = value.items().unwrap_or_default();
                for name in names.iter().filter_map(Value::as_str) {
                    let name = name.trim_matches('"');
                    match (0..).zip(USES).find(|(_, known)| *known == name) {
                        // The usage is already in the list.
                        Some((number, _)) if out.uses.contains(&number) => {}
                        Some((number, _)) => out.uses.push(number),
                        None => return failed("invalid entries for 'KeyUsages' found"),
                    }
                }
            }
            ("KeyUsages", _) => return failed("'KeyUsages' should be an Array or Set"),
            _ => return failed("invalid key option"),
        }
    }
    Ok(out)
}

pub fn parse_certificate_request(context: &mut Context, args: &[Value]) -> Out {
    let text = bounded(args, 0)?;
    let mut bytes = if text.starts_with("-----BEGIN CERTIFICATE REQUEST-----") {
        text.as_bytes().to_vec()
    } else {
        from_base64(text)?
    };
    if let Some((block, _)) = pem::decode(context, &bytes)? {
        if block.kind != b"CERTIFICATE REQUEST" {
            return failed("invalid PEM-encoded certificate signing request");
        }
        bytes = block.bytes.to_vec();
    }
    let request = cert::request(context, &bytes)?;
    context.tick(bytes.len() as u64)?;
    Ok(cert_json::request(&request))
}

/// Reads the RSA, PKCS #8, and EC private keys from PEM, or from base64 of PEM,
/// as OPA's `getPrivateKeysFromPEMData` does. Skips blocks of other kinds.
fn private_keys(context: &mut Context, text: &[u8]) -> Result<Vec<Private>, Failure> {
    let decoded = std::str::from_utf8(text)
        .ok()
        .and_then(|text| secret_from_base64(text).ok());
    let mut rest = decoded.as_ref().map_or(text, |bytes| &bytes[..]);
    let mut out = Vec::new();
    while let Some((block, after)) = pem::decode(context, rest)? {
        match block.kind {
            b"RSA PRIVATE KEY" => out.push(keys::pkcs1(context, &block.bytes)?),
            b"PRIVATE KEY" => out.push(keys::pkcs8(context, &block.bytes)?),
            b"EC PRIVATE KEY" => out.push(keys::sec1(context, &block.bytes, None)?),
            _ => {}
        }
        rest = after;
    }
    Ok(out)
}

pub fn parse_private_keys(context: &mut Context, args: &[Value]) -> Out {
    let text = bounded(args, 0)?;
    if text.is_empty() {
        return Ok(Value(Repr::Null));
    }
    let keys = private_keys(context, text.as_bytes())?;
    let keys = keys.iter();
    let keys: Result<_, _> = keys.map(|key| keys::private_json(context, key)).collect();
    Ok(Value::array(keys?))
}

/// `crypto.x509.parse_rsa_private_key`. Despite its name, the function converts
/// every kind of private key that a JWK can hold here: RSA with two primes, EC,
/// Ed25519, and X25519.
pub fn parse_rsa_private_key(context: &mut Context, args: &[Value]) -> Out {
    let text = bounded(args, 0)?;
    if text.is_empty() {
        return failed("input PEM data was empty");
    }
    let keys = if text.starts_with(BEGIN) {
        private_keys(context, text.as_bytes())?
    } else {
        private_keys(context, &secret_from_base64(text)?)?
    };
    keys.first()
        .map_or(Ok(Value(Repr::Null)), |key| jwk::from_private(context, key))
}

/// Returns the bytes of the PEM blocks whose kind `wanted` accepts. The text is
/// PEM or base64. If the decoded base64 isn't PEM, it is returned whole, as
/// DER.
fn blocks(
    context: &mut Context,
    text: &str,
    wanted: fn(&[u8]) -> bool,
) -> Result<Vec<Secret>, Failure> {
    let decoded;
    let mut rest = text.as_bytes();
    if !text.starts_with("-----BEGIN ") {
        decoded = secret_from_base64(text)?;
        if !decoded.starts_with(b"-----BEGIN ") {
            return Ok(vec![decoded]);
        }
        rest = &decoded;
    }
    let mut out = Vec::new();
    while let Some((block, after)) = pem::decode(context, rest)? {
        if wanted(block.kind) {
            out.push(block.bytes);
        }
        rest = after;
    }
    Ok(out)
}

/// Reads a certificate chain, leaf first, and the leaf's private key, as Go's
/// `tls.X509KeyPair` does.
pub fn parse_keypair(context: &mut Context, args: &[Value]) -> Out {
    let (certs, key) = (bounded(args, 0)?, bounded(args, 1)?);
    let certs = blocks(context, certs, |kind| kind == b"CERTIFICATE")?;
    let keys = blocks(context, key, |kind| {
        kind == b"PRIVATE KEY" || kind.ends_with(b" PRIVATE KEY")
    })?;
    let (Some(first), Some(key)) = (certs.first(), keys.first()) else {
        return failed("failed to find a certificate and a private key");
    };
    let leaf = cert::parse(context, first)?;
    let key = any_private(context, key)?;
    let pair = match &leaf.public_key {
        None | Some(Public::X25519 | Public::Dsa(_)) => false,
        Some(public) => *public == key.public(),
    };
    if !pair {
        return failed("private key does not match public key");
    }
    let leaf = cert_json::cert(context, &leaf, false)?;
    Ok(cert::record([
        (
            "Certificate",
            Value::array(certs.iter().map(|cert| to_base64(cert)).collect()),
        ),
        ("PrivateKey", keys::private_json(context, &key)?),
        ("SupportedSignatureAlgorithms", Value(Repr::Null)),
        ("OCSPStaple", Value(Repr::Null)),
        ("SignedCertificateTimestamps", Value(Repr::Null)),
        ("Leaf", leaf),
    ]))
}

/// Reads a private key as PKCS #8, PKCS #1, or SEC 1, whichever fits. The kind
/// that the PEM block names isn't considered, as in Go.
fn any_private(context: &mut Context, bytes: &[u8]) -> Result<Private, Failure> {
    type Reader = fn(&mut Context, &[u8]) -> Result<Private, Failure>;
    let sec1: Reader = |context, bytes| keys::sec1(context, bytes, None);
    for read in [keys::pkcs8, keys::pkcs1, sec1] {
        match read(context, bytes) {
            Ok(key) => return Ok(key),
            Err(limit @ Failure::Limit(_)) => return Err(limit),
            Err(_) => {}
        }
    }
    failed("failed to parse private key")
}
