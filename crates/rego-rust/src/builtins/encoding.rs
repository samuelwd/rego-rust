//! Base64, hexadecimal, digests, and UUIDs. `primitives` computes the digests,
//! and this file has no cryptography.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/encoding>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/crypto>

use super::primitives;
use super::raw::bytes;
#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
use super::{
    Builtin,
    primitives::{Digest, digests},
};
use super::{Context, Failure, Out, failed, text};
use crate::value::Value;
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use std::fmt::Write as _;

/// Decodes as Go does: padding is required, and nonzero bits after the last
/// byte are accepted.
const STANDARD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);
const URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// Removes line breaks, which Go ignores in base64.
fn joined(text: &str) -> String {
    text.replace(['\r', '\n'], "")
}

pub fn base64_encode(_: &mut Context, args: &[Value]) -> Out {
    Ok(STANDARD.encode(bytes(args, 0)?).into())
}

pub fn base64_decode(_: &mut Context, args: &[Value]) -> Out {
    let bytes = STANDARD.decode(joined(text(args, 0)?));
    let bytes = bytes.map_err(|e| Failure::Failed(e.to_string()))?;
    Ok(Value::from_bytes(bytes))
}

pub fn base64_is_valid(_: &mut Context, args: &[Value]) -> Out {
    let valid = |text| STANDARD.decode(joined(text)).is_ok();
    Ok(args[0].as_str().is_some_and(valid).into())
}

pub fn base64url_encode(_: &mut Context, args: &[Value]) -> Out {
    Ok(URL.encode(bytes(args, 0)?).into())
}

pub fn base64url_encode_no_pad(_: &mut Context, args: &[Value]) -> Out {
    Ok(URL.encode(bytes(args, 0)?).trim_end_matches('=').into())
}

pub fn base64url_decode(_: &mut Context, args: &[Value]) -> Out {
    let text = text(args, 0)?;
    // OPA adds missing padding by the length of the text as written, including
    // line breaks. It adds none if the text already ends in `=`, so `YQ=` is
    // refused.
    let padding = match text.len() % 4 {
        _ if text.ends_with('=') => "",
        0 => "",
        2 => "==",
        3 => "=",
        _ => return failed("illegal base64url string"),
    };
    let bytes = URL.decode(joined(text) + padding);
    let bytes = bytes.map_err(|e| Failure::Failed(e.to_string()))?;
    Ok(Value::from_bytes(bytes))
}

fn hex(bytes: &[u8]) -> Value {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out.into()
}

pub fn hex_encode(_: &mut Context, args: &[Value]) -> Out {
    Ok(hex(bytes(args, 0)?))
}

pub fn hex_decode(_: &mut Context, args: &[Value]) -> Out {
    let text = text(args, 0)?;
    let mut digits = Vec::with_capacity(text.len());
    for c in text.chars() {
        match c.to_digit(16).and_then(|d| u8::try_from(d).ok()) {
            Some(digit) => digits.push(digit),
            None => return failed(format!("invalid byte: U+{:04X} '{c}'", u32::from(c))),
        }
    }
    if digits.len() % 2 != 0 {
        return failed("odd length hex string");
    }
    let pairs = digits.as_chunks().0.iter();
    let bytes = pairs.map(|[high, low]| high << 4 | low).collect();
    Ok(Value::from_bytes(bytes))
}

/// The digest and MAC functions, except those that use MD5.
#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
pub static DIGESTS: &[Builtin] = table! {
    "crypto.sha1" 1 named::sha1, raw named::sha1;
    "crypto.sha256" 1 named::sha256, raw named::sha256;
    "crypto.hmac.sha1" 2 named::hmac_sha1, raw named::hmac_sha1;
    "crypto.hmac.sha256" 2 named::hmac_sha256, raw named::hmac_sha256;
    "crypto.hmac.sha512" 2 named::hmac_sha512, raw named::hmac_sha512;
    "crypto.hmac.equal" 2 named::hmac_equal, raw named::hmac_equal;
};

#[cfg(all(
    feature = "digests",
    not(any(feature = "fips", feature = "fips-aws-lc"))
))]
pub static MD5: &[Builtin] = table! {
    "crypto.md5" 1 named::md5, raw named::md5;
    "crypto.hmac.md5" 2 named::hmac_md5, raw named::hmac_md5;
};

#[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
mod named {
    use super::primitives::{Work, extra};
    use super::{Context, Digest, Out, Value, bytes, digests, hex};

    fn digest(context: &mut Context, kind: Digest, args: &[Value]) -> Out {
        context.tick(extra(Work::Digest))?;
        Ok(hex(&digests::digest(kind, bytes(args, 0)?)?))
    }

    pub fn sha1(context: &mut Context, args: &[Value]) -> Out {
        digest(context, Digest::Sha1, args)
    }

    pub fn sha256(context: &mut Context, args: &[Value]) -> Out {
        digest(context, Digest::Sha256, args)
    }

    fn mac(context: &mut Context, kind: Digest, args: &[Value]) -> Out {
        context.tick(extra(Work::Mac))?;
        let (message, key) = (bytes(args, 0)?, bytes(args, 1)?);
        Ok(hex(&digests::mac(kind, key, message)?))
    }

    pub fn hmac_sha1(context: &mut Context, args: &[Value]) -> Out {
        mac(context, Digest::Sha1, args)
    }

    pub fn hmac_sha256(context: &mut Context, args: &[Value]) -> Out {
        mac(context, Digest::Sha256, args)
    }

    pub fn hmac_sha512(context: &mut Context, args: &[Value]) -> Out {
        mac(context, Digest::Sha512, args)
    }

    /// Compares two MACs in a time that doesn't depend on where they differ.
    pub fn hmac_equal(context: &mut Context, args: &[Value]) -> Out {
        context.tick(extra(Work::Random))?;
        Ok(digests::equal(bytes(args, 0)?, bytes(args, 1)?)?.into())
    }

    #[cfg(all(
        feature = "digests",
        not(any(feature = "fips", feature = "fips-aws-lc"))
    ))]
    pub fn md5(context: &mut Context, args: &[Value]) -> Out {
        digest(context, Digest::Md5, args)
    }

    #[cfg(all(
        feature = "digests",
        not(any(feature = "fips", feature = "fips-aws-lc"))
    ))]
    pub fn hmac_md5(context: &mut Context, args: &[Value]) -> Out {
        mac(context, Digest::Md5, args)
    }
}

/// Returns a random UUID. During one evaluation, the same argument gives the
/// same UUID. The UUID is an identifier and isn't suitable as a secret.
pub fn uuid_rfc4122(context: &mut Context, args: &[Value]) -> Out {
    bytes(args, 0)?;
    if let Some(value) = context.drawn.get(&args[0]) {
        return Ok(value.clone());
    }
    context.tick(primitives::extra(primitives::Work::Random))?;
    let bits = primitives::random()?;
    // Sets version 4 and the variant that RFC 4122 defines.
    let bits = bits & !(0xf << 76) & !(0x3 << 62) | 0x4 << 76 | 0x2 << 62;
    let all = format!("{bits:032x}");
    let parts = [
        &all[..8],
        &all[8..12],
        &all[12..16],
        &all[16..20],
        &all[20..],
    ];
    let value = Value::from(parts.join("-"));
    context.grow(super::KEPT + args[0].size())?;
    context.drawn.insert(args[0].clone(), value.clone());
    Ok(value)
}

/// Returns the fields of a UUID: its version and variant, and for versions 1
/// and 2 also its time, clock sequence, and node. Accepts the four notations
/// that Go's `google/uuid` accepts.
pub fn uuid_parse(_: &mut Context, args: &[Value]) -> Out {
    let text = text(args, 0)?;
    // As in OPA, an invalid UUID leaves the call undefined, even in strict
    // mode.
    let bad = || Failure::Nothing;
    if !text.is_ascii() {
        return Err(bad());
    }
    let inner = match text.len() {
        36 | 32 => text,
        // Go checks only the length here, so `(…)` is accepted like `{…}`.
        38 => &text[1..37],
        45 if text[..9].eq_ignore_ascii_case("urn:uuid:") => &text[9..],
        _ => return Err(bad()),
    };
    let dashes = inner.len() == 36;
    if dashes
        && [8, 13, 18, 23]
            .iter()
            .any(|at| inner.as_bytes()[*at] != b'-')
    {
        return Err(bad());
    }
    let digits = if dashes {
        inner.replace('-', "")
    } else {
        inner.into()
    };
    if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let bits = u128::from_str_radix(&digits, 16).map_err(|_| bad())?;
    let field =
        |shift: u32, size: u32| i64::try_from(bits >> shift & ((1 << size) - 1)).unwrap_or(0);
    let version = field(76, 4);
    let variant = match field(61, 3) {
        0..=3 => "Reserved",
        4 | 5 => "RFC4122",
        6 => "Microsoft",
        _ => "Future",
    };
    let mut out: Vec<(Value, Value)> = vec![
        ("version".into(), Value::int(version)),
        ("variant".into(), variant.into()),
    ];
    if version == 1 || version == 2 {
        // The number of 100 ns intervals since 1582-10-15.
        let ticks = field(64, 12) << 48 | field(80, 16) << 32 | field(96, 32);
        // Go computes the time in a 64-bit integer, which wraps on overflow.
        let since = (ticks - 0x01b2_1dd2_1381_4000).wrapping_mul(100);
        let node = field(0, 48);
        let bytes: Vec<String> = (0..6)
            .rev()
            .map(|i| format!("{:02x}", node >> (8 * i) & 0xff))
            .collect();
        let first = node >> 40;
        let scope = if first & 2 == 0 { "global" } else { "local" };
        let cast = if first & 1 == 0 {
            "unicast"
        } else {
            "multicast"
        };
        out.extend([
            ("time".into(), Value::int(since)),
            ("nodeid".into(), bytes.join("-").into()),
            ("macvariables".into(), format!("{scope}:{cast}").into()),
            ("clocksequence".into(), Value::int(field(48, 14))),
        ]);
    }
    if version == 2 {
        let domain = match field(48, 8) {
            0 => "Person".to_string(),
            1 => "Group".to_string(),
            2 => "Org".to_string(),
            other => format!("Domain{other}"),
        };
        out.push(("id".into(), Value::int(field(96, 32))));
        out.push(("domain".into(), domain.into()));
    }
    Ok(Value::object(out))
}
