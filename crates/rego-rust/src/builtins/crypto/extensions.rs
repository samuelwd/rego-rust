//! Reads the extensions of a certificate like Go's `parser.go`.

use super::cert::Extension;
use super::der::context as tagged;
use super::der::{self, BOOLEAN, Der, INTEGER, OCTETS, OID, Oid, SEQUENCE, inside, malformed};
use super::{Failure, failed};
use crate::builtins::gourl::Url;
use std::collections::HashSet;
use std::net::IpAddr;

/// The subject alternative names of a certificate.
#[derive(Default)]
pub struct Names {
    pub dns: Vec<String>,
    pub emails: Vec<String>,
    pub addresses: Vec<IpAddr>,
    pub uris: Vec<Url>,
}

/// An address and its mask, as written in the certificate.
#[derive(Clone)]
pub struct Range {
    pub address: IpAddr,
    pub mask: Vec<u8>,
}

/// Names for a constraint on the certificates below an authority, which are either
/// permitted or excluded.
#[derive(Default)]
pub struct Subtrees {
    pub dns: Vec<String>,
    pub emails: Vec<String>,
    pub ranges: Vec<Range>,
    pub uris: Vec<String>,
}

#[derive(Default)]
pub struct Extensions<'a> {
    /// Critical extensions that aren't supported, or not completely. A certificate
    /// with one is never valid in a chain.
    pub unhandled: Vec<Oid>,
    pub key_usage: i64,
    /// Whether the certificate is an authority, and the maximum number of
    /// intermediate certificates below it, or -1 without a limit.
    pub basic: Option<(bool, i64)>,
    pub names: Names,
    pub has_names: bool,
    /// The permitted names, the excluded names, and whether the extension is
    /// critical.
    pub constraints: Option<(Subtrees, Subtrees, bool)>,
    pub crls: Vec<String>,
    pub authority_key: Option<&'a [u8]>,
    pub subject_key: Option<&'a [u8]>,
    pub require_explicit_policy: Option<i64>,
    pub inhibit_policy_mapping: Option<i64>,
    pub inhibit_any_policy: Option<i64>,
    /// Go's numbers for the uses that Go supports. `other_uses` has the
    /// identifiers of all others.
    pub uses: Vec<i64>,
    pub other_uses: Vec<Oid>,
    /// The identifier of each policy, in DER.
    pub policies: Option<Vec<&'a [u8]>>,
    pub mappings: Vec<(&'a [u8], &'a [u8])>,
    pub ocsp: Vec<String>,
    pub issuers: Vec<String>,
}

/// Converts bytes to text like Go's JSON, which replaces each invalid byte with
/// U+FFFD.
pub fn lossy(mut bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    loop {
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                out.push_str(text);
                return out;
            }
            Err(error) => {
                let (good, rest) = bytes.split_at(error.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or_default());
                out.push(char::REPLACEMENT_CHARACTER);
                bytes = &rest[1..];
            }
        }
    }
}

pub fn read<'a>(list: &[Extension<'a>]) -> Result<Extensions<'a>, Failure> {
    let mut out = Extensions::default();
    for extension in list {
        let handled = match &extension.oid[..] {
            [2, 5, 29, number] => standard(&mut out, extension, *number)?,
            [1, 3, 6, 1, 5, 5, 7, 1, 1] => {
                access(&mut out, extension)?;
                true
            }
            _ => false,
        };
        if extension.critical && !handled {
            out.unhandled.push(extension.oid.clone());
        }
    }
    Ok(out)
}

/// Reads an extension that X.509 itself defines. Returns whether it was handled.
fn standard<'a>(
    out: &mut Extensions<'a>,
    extension: &Extension<'a>,
    number: u32,
) -> Result<bool, Failure> {
    let mut value = Der(extension.value);
    match number {
        14 => {
            if extension.critical {
                return failed("subject key identifier incorrectly marked critical");
            }
            out.subject_key = Some(value.element(OCTETS, "subject key identifier")?.body);
        }
        15 => {
            let bits = value.bits("key usage")?;
            out.key_usage = (0..9).filter(|i| bits.at(*i)).map(|i| 1 << i).sum();
        }
        17 => {
            out.has_names = true;
            out.names = names(extension.value)?;
            let names = &out.names;
            return Ok(!(names.dns.is_empty()
                && names.emails.is_empty()
                && names.addresses.is_empty()
                && names.uris.is_empty()));
        }
        19 => {
            const WHAT: &str = "basic constraints";
            let mut inner = value.read(SEQUENCE, WHAT)?;
            let ca = inner.peek(BOOLEAN) && inner.boolean(WHAT)?;
            let mut length = -1;
            if inner.peek(INTEGER) {
                length = inner.small(WHAT)?;
                if length < 0 {
                    return malformed(WHAT);
                }
            }
            out.basic = Some((ca, length));
        }
        30 => return constraints(out, extension),
        31 => crls(out, value)?,
        32 => out.policies = Some(policies(value)?),
        33 => {
            const WHAT: &str = "policy mappings";
            let mut inner = value.read(SEQUENCE, WHAT)?;
            while !inner.is_empty() {
                let mut pair = inner.read(SEQUENCE, WHAT)?;
                let from = pair.element(OID, WHAT)?.body;
                out.mappings.push((from, pair.element(OID, WHAT)?.body));
            }
        }
        35 => {
            const WHAT: &str = "authority key identifier";
            if extension.critical {
                return failed("authority key identifier incorrectly marked critical");
            }
            let mut inner = value.read(SEQUENCE, WHAT)?;
            out.authority_key = inner.optional(tagged(0), WHAT)?.map(|key| key.0);
        }
        36 => {
            const WHAT: &str = "policy constraints";
            let mut inner = value.read(SEQUENCE, WHAT)?;
            if inner.peek(tagged(0)) {
                out.require_explicit_policy = Some(inner.small_as(tagged(0), WHAT)?);
            }
            if inner.peek(tagged(1)) {
                out.inhibit_policy_mapping = Some(inner.small_as(tagged(1), WHAT)?);
            }
        }
        37 => {
            const WHAT: &str = "extended key usages";
            let mut inner = value.read(SEQUENCE, WHAT)?;
            while !inner.is_empty() {
                let oid = inner.oid(WHAT)?;
                match usage(&oid) {
                    Some(number) => out.uses.push(number),
                    None => out.other_uses.push(oid),
                }
            }
        }
        54 => out.inhibit_any_policy = Some(value.small("inhibit any policy extension")?),
        _ => return Ok(false),
    }
    Ok(true)
}

/// Returns Go's number for a use of a key.
fn usage(oid: &[u32]) -> Option<i64> {
    Some(match oid {
        [2, 5, 29, 37, 0] => 0,
        [1, 3, 6, 1, 5, 5, 7, 3, n @ 1..=9] => i64::from(*n),
        [1, 3, 6, 1, 4, 1, 311, 10, 3, 3] => 10,
        [2, 16, 840, 1, 113_730, 4, 1] => 11,
        [1, 3, 6, 1, 4, 1, 311, 2, 1, 22] => 12,
        [1, 3, 6, 1, 4, 1, 311, 61, 1, 1] => 13,
        _ => return None,
    })
}

fn ascii(body: &[u8], what: &str) -> Result<String, Failure> {
    match std::str::from_utf8(body) {
        Ok(text) if text.is_ascii() => Ok(text.to_string()),
        _ => malformed(what),
    }
}

/// Reads an IP address of 4 or 16 bytes. An IPv4-mapped IPv6 address is refused.
fn address(body: &[u8]) -> Result<IpAddr, Failure> {
    if let Ok(four) = <[u8; 4]>::try_from(body) {
        return Ok(IpAddr::from(four));
    }
    match <[u8; 16]>::try_from(body).map(std::net::Ipv6Addr::from) {
        Ok(address) if address.to_ipv4_mapped().is_none() => Ok(address.into()),
        _ => malformed("IP address"),
    }
}

/// Go's `parseSANExtension`.
pub fn names(value: &[u8]) -> Result<Names, Failure> {
    const WHAT: &str = "subject alternative name";
    let mut out = Names::default();
    let mut inner = Der(value).read(SEQUENCE, WHAT)?;
    while !inner.is_empty() {
        let Some(name) = inner.any() else {
            return malformed(WHAT);
        };
        match name.tag {
            0x81 => out.emails.push(ascii(name.body, WHAT)?),
            0x82 => out.dns.push(ascii(name.body, WHAT)?),
            0x86 => match Url::parse(&ascii(name.body, WHAT)?) {
                Ok(uri) if domain(&uri.host, false) => out.uris.push(uri),
                _ => return malformed("URI in a subject alternative name"),
            },
            0x87 => out.addresses.push(address(name.body)?),
            _ => {}
        }
    }
    Ok(out)
}

/// Go's `domainNameValid`: labels can't be empty, and can contain only visible
/// ASCII characters. An empty name is valid, and a constraint can start with a
/// dot.
pub fn domain(name: &[u8], constraint: bool) -> bool {
    if name.is_empty() {
        return true;
    }
    let name = match name {
        [b'.', rest @ ..] if constraint && !rest.is_empty() => rest,
        _ => name,
    };
    name.split(|b| *b == b'.')
        .all(|label| !label.is_empty() && label.iter().all(u8::is_ascii_graphic))
}

/// Go's `isValidIPMask`: all one bits must come before all zero bits.
fn mask(bytes: &[u8]) -> bool {
    let ones: u32 = bytes.iter().map(|b| b.leading_ones()).sum();
    let all: u32 = bytes.iter().map(|b| b.count_ones()).sum();
    let first = bytes.iter().position(|b| *b != 0xff).unwrap_or(bytes.len());
    ones == all && bytes[first..].iter().skip(1).all(|b| *b == 0)
}

fn constraints(out: &mut Extensions<'_>, extension: &Extension<'_>) -> Result<bool, Failure> {
    const WHAT: &str = "name constraints";
    let mut value = Der(extension.value);
    let mut inner = value.read(SEQUENCE, WHAT)?;
    let permitted = inner.optional(inside(0), WHAT)?.unwrap_or(Der(&[]));
    let excluded = inner.optional(inside(1), WHAT)?.unwrap_or(Der(&[]));
    if !value.is_empty() || !inner.is_empty() || permitted.is_empty() && excluded.is_empty() {
        return malformed(WHAT);
    }
    let mut handled = true;
    let permitted = subtrees(permitted, &mut handled)?;
    let excluded = subtrees(excluded, &mut handled)?;
    out.constraints = Some((permitted, excluded, extension.critical));
    Ok(handled)
}

fn subtrees(mut from: Der<'_>, handled: &mut bool) -> Result<Subtrees, Failure> {
    const WHAT: &str = "name constraint";
    let mut out = Subtrees::default();
    while !from.is_empty() {
        let Some(name) = from.read(SEQUENCE, WHAT)?.any() else {
            return malformed(WHAT);
        };
        match name.tag {
            0x81 => {
                let text = ascii(name.body, WHAT)?;
                let sound = if text.contains('@') {
                    mailbox(&text).is_some()
                } else {
                    domain(name.body, true)
                };
                if !sound {
                    return malformed(WHAT);
                }
                out.emails.push(text);
            }
            0x82 => {
                let text = ascii(name.body, WHAT)?;
                if !domain(name.body, true) {
                    return malformed(WHAT);
                }
                out.dns.push(text);
            }
            0x86 => {
                let text = ascii(name.body, WHAT)?;
                if text.parse::<IpAddr>().is_ok() || !domain(name.body, true) {
                    return malformed(WHAT);
                }
                out.uris.push(text);
            }
            0x87 => {
                let (start, bits) = match name.body.len() {
                    length @ (8 | 32) => name.body.split_at(length / 2),
                    _ => return malformed(WHAT),
                };
                if !mask(bits) {
                    return malformed(WHAT);
                }
                out.ranges.push(Range {
                    address: address(start)?,
                    mask: bits.to_vec(),
                });
            }
            _ => *handled = false,
        }
    }
    Ok(out)
}

fn crls(out: &mut Extensions<'_>, mut value: Der<'_>) -> Result<(), Failure> {
    const WHAT: &str = "CRL distribution point";
    let mut points = value.read(SEQUENCE, WHAT)?;
    while !points.is_empty() {
        let mut point = points.read(SEQUENCE, WHAT)?;
        let Some(mut name) = point.optional(inside(0), WHAT)? else {
            continue;
        };
        let mut names = name.read(inside(0), WHAT)?;
        while let Some(uri) = names.optional(tagged(6), WHAT)? {
            out.crls.push(lossy(uri.0));
        }
    }
    Ok(())
}

fn access(out: &mut Extensions<'_>, extension: &Extension<'_>) -> Result<(), Failure> {
    const WHAT: &str = "authority info access";
    if extension.critical {
        return failed("authority info access incorrectly marked critical");
    }
    let mut inner = Der(extension.value).read(SEQUENCE, WHAT)?;
    while !inner.is_empty() {
        let mut one = inner.read(SEQUENCE, WHAT)?;
        let method = one.oid(WHAT)?;
        let Some(uri) = one.optional(tagged(6), WHAT)? else {
            continue;
        };
        match &method[..] {
            [1, 3, 6, 1, 5, 5, 7, 48, 1] => out.ocsp.push(lossy(uri.0)),
            [1, 3, 6, 1, 5, 5, 7, 48, 2] => out.issuers.push(lossy(uri.0)),
            _ => {}
        }
    }
    Ok(())
}

fn policies<'a>(mut value: Der<'a>) -> Result<Vec<&'a [u8]>, Failure> {
    const WHAT: &str = "certificate policies";
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut inner = value.read(SEQUENCE, WHAT)?;
    while !inner.is_empty() {
        let oid = inner.read(SEQUENCE, WHAT)?.element(OID, WHAT)?.body;
        // The numbers of the identifier can have any size here, but must have the
        // shortest form.
        let sound = oid.last().is_some_and(|b| b & 0x80 == 0)
            && oid
                .split_inclusive(|b| b & 0x80 == 0)
                .all(|part| part[0] != 0x80);
        if !sound || !seen.insert(oid) {
            return malformed(WHAT);
        }
        out.push(oid);
    }
    Ok(out)
}

/// Returns the steps for `dotted`. The time to convert a number to decimal grows
/// with the square of its length, and a number of three quarters of a mebibyte
/// takes most of a second.
pub fn dotted_cost(oid: &[u8]) -> u64 {
    let parts = oid.split_inclusive(|b| b & 0x80 == 0);
    let squares = parts.map(|part| (part.len() as u64 / 64).pow(2));
    1 + oid.len() as u64 / 16 + squares.sum::<u64>() / 16
}

/// Returns an identifier in dotted form. Its numbers can have any size.
pub fn dotted(oid: &[u8]) -> String {
    use num_bigint::BigUint;
    let mut out = String::new();
    for part in oid.split_inclusive(|b| b & 0x80 == 0) {
        let digits: Vec<u8> = part.iter().map(|b| b & 0x7f).collect();
        let number = BigUint::from_radix_be(&digits, 128).unwrap_or_default();
        if !out.is_empty() {
            out.push('.');
            out.push_str(&number.to_string());
        } else if number < BigUint::from(80u8) {
            let first = &number / 40u8;
            out = format!("{first}.{}", &number % 40u8);
        } else {
            out = format!("2.{}", number - 80u8);
        }
    }
    out
}

/// Returns the numbers of a policy identifier, or `None` if the identifier is
/// invalid or an encoded number has more than 31 bits. The first encoded number
/// stands for the first two numbers.
pub fn short(oid: &[u8]) -> Option<Oid> {
    der::oid(oid)
}

/// Go's `parseRFC2821Mailbox`: splits an email address into its two parts.
pub fn mailbox(text: &str) -> Option<(Vec<u8>, &str)> {
    let bytes = text.as_bytes();
    let mut local = Vec::with_capacity(bytes.len());
    let mut at = 0;
    if bytes.first() == Some(&b'"') {
        at = 1;
        loop {
            let byte = *bytes.get(at)?;
            at += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let next = *bytes.get(at)?;
                    if !matches!(next, 1..=9 | 11 | 12 | 14..=127) {
                        return None;
                    }
                    local.push(next);
                    at += 1;
                }
                1..=8 | 11 | 12 | 14..=33 | 35..=91 | 93..=127 => local.push(byte),
                _ => return None,
            }
        }
    } else {
        while let Some(byte) = bytes.get(at) {
            if *byte == b'\\' {
                at += 1;
                local.push(*bytes.get(at)?);
            } else if byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(byte) {
                local.push(*byte);
            } else {
                break;
            }
            at += 1;
        }
        // The local part can't start or end with a dot, or contain two dots in a
        // row.
        if local.split(|b| *b == b'.').any(<[u8]>::is_empty) {
            return None;
        }
    }
    let name = text.get(at..)?.strip_prefix('@')?;
    (domain(name.as_bytes(), false) && !name.contains('@')).then_some((local, name))
}
