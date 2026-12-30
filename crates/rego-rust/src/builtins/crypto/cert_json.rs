//! Converts certificates and requests to the values that a policy sees, which
//! are the same as the output of Go's `encoding/json`. An empty list is `null`,
//! except for `PolicyIdentifiers`, which is an empty array if a certificate has
//! policies but none can be represented.

use super::cert::{Attribute, Cert, Extension, Request, numbers, record};
use super::extensions::{Range, Subtrees, dotted, dotted_cost, lossy, short};
use super::keys::{self, big};
use super::{Context, Out, to_base64};
use crate::builtins::gourl::Url;
use crate::value::{Repr, Value};

fn list<T>(from: &[T], each: impl Fn(&T) -> Value) -> Value {
    if from.is_empty() {
        return Value(Repr::Null);
    }
    Value::array(from.iter().map(each).collect())
}

fn texts(from: &[String]) -> Value {
    list(from, |text| text.as_str().into())
}

fn name(attributes: &[Attribute]) -> Value {
    let texts_of = |number: u32| {
        let own = move |a: &&Attribute| a.text && a.oid == [2, 5, 4, number];
        attributes.iter().filter(own).map(|a| a.value.clone())
    };
    let all = |number| {
        let values: Vec<Value> = texts_of(number).collect();
        list(&values, Value::clone)
    };
    // If a name has several common names or serial numbers, the last one is
    // used.
    let last = |number| texts_of(number).next_back().unwrap_or_else(|| "".into());
    let pair = |a: &Attribute| record([("Type", numbers(&a.oid)), ("Value", a.value.clone())]);
    record([
        ("CommonName", last(3)),
        ("SerialNumber", last(5)),
        ("Country", all(6)),
        ("Locality", all(7)),
        ("Province", all(8)),
        ("StreetAddress", all(9)),
        ("Organization", all(10)),
        ("OrganizationalUnit", all(11)),
        ("PostalCode", all(17)),
        ("Names", list(attributes, pair)),
        ("ExtraNames", Value(Repr::Null)),
    ])
}

fn extensions(from: &[Extension<'_>]) -> Value {
    list(from, |extension| {
        record([
            ("Id", numbers(&extension.oid)),
            ("Critical", extension.critical.into()),
            ("Value", to_base64(extension.value)),
        ])
    })
}

fn uri(url: &Url) -> Value {
    let user = match url.user {
        Some(_) => Value::object(Vec::new()),
        None => Value(Repr::Null),
    };
    record([
        ("Scheme", url.scheme.as_str().into()),
        ("Opaque", url.opaque.as_str().into()),
        ("User", user),
        ("Host", lossy(&url.host).into()),
        ("Path", lossy(&url.path).into()),
        ("RawPath", url.raw_path.as_str().into()),
        ("OmitHost", url.omit_host.into()),
        ("ForceQuery", url.force_query.into()),
        ("RawQuery", url.query.as_str().into()),
        ("Fragment", lossy(&url.fragment).into()),
        ("RawFragment", url.raw_fragment.as_str().into()),
    ])
}

fn subtrees(out: &mut Vec<(Value, Value)>, kind: &str, from: Option<&Subtrees>) {
    let none = Subtrees::default();
    let from = from.unwrap_or(&none);
    let range = |range: &Range| {
        record([
            ("IP", range.address.to_string().into()),
            ("Mask", to_base64(&range.mask)),
        ])
    };
    let parts = [
        ("DNSDomains", texts(&from.dns)),
        ("EmailAddresses", texts(&from.emails)),
        ("IPRanges", list(&from.ranges, range)),
        ("URIDomains", texts(&from.uris)),
    ];
    out.extend(parts.map(|(key, value)| (format!("{kind}{key}").into(), value)));
}

/// Returns the value of a certificate. In some results, OPA adds the texts of
/// its URIs, which `uri_texts` enables.
pub fn cert(context: &mut Context, cert: &Cert<'_>, uri_texts: bool) -> Out {
    let from = &cert.extensions;
    let mapped = from.mappings.iter().flat_map(|(from, to)| [*from, *to]);
    let oids = from.policies.iter().flatten().copied().chain(mapped);
    context.tick(cert.raw.len() as u64 + oids.map(dotted_cost).sum::<u64>())?;
    let basic = from.basic;
    let number = |value: Option<i64>| Value::int(value.unwrap_or(0));
    let zero = |value: Option<i64>| Value::from(value == Some(0));
    let bytes = |value: Option<&[u8]>| value.map_or(Value(Repr::Null), to_base64);
    let policies = from.policies.as_deref();
    let identifiers = policies.map_or(Value(Repr::Null), |all| {
        let known = all.iter().filter_map(|oid| short(oid));
        Value::array(known.map(|oid| numbers(&oid)).collect())
    });
    let mapping = |(from, to): &(&[u8], &[u8])| {
        record([
            ("IssuerDomainPolicy", dotted(from).into()),
            ("SubjectDomainPolicy", dotted(to).into()),
        ])
    };
    let key = cert.public_key.as_ref();
    let parts = [
        ("Raw", to_base64(cert.raw)),
        ("RawTBSCertificate", to_base64(cert.tbs)),
        ("RawSubjectPublicKeyInfo", to_base64(cert.raw_key)),
        ("RawSubject", to_base64(cert.raw_subject)),
        ("RawIssuer", to_base64(cert.raw_issuer)),
        ("RawSignatureAlgorithm", to_base64(cert.raw_algorithm)),
        ("Signature", to_base64(&cert.signature)),
        ("SignatureAlgorithm", Value::int(cert.algorithm)),
        ("PublicKeyAlgorithm", Value::int(cert.key_algorithm)),
        (
            "PublicKey",
            key.map_or(Value(Repr::Null), keys::public_json),
        ),
        ("Version", Value::int(cert.version)),
        ("SerialNumber", big(&cert.serial)),
        ("Issuer", name(&cert.issuer)),
        ("Subject", name(&cert.subject)),
        ("NotBefore", cert.not_before.text.as_str().into()),
        ("NotAfter", cert.not_after.text.as_str().into()),
        ("KeyUsage", Value::int(from.key_usage)),
        ("Extensions", extensions(&cert.list)),
        ("ExtraExtensions", Value(Repr::Null)),
        (
            "UnhandledCriticalExtensions",
            list(&from.unhandled, |oid| numbers(oid)),
        ),
        (
            "ExtKeyUsage",
            list(&from.uses, |number| Value::int(*number)),
        ),
        (
            "UnknownExtKeyUsage",
            list(&from.other_uses, |oid| numbers(oid)),
        ),
        ("BasicConstraintsValid", basic.is_some().into()),
        ("IsCA", basic.is_some_and(|(ca, _)| ca).into()),
        ("MaxPathLen", number(basic.map(|(_, length)| length))),
        ("MaxPathLenZero", zero(basic.map(|(_, length)| length))),
        ("SubjectKeyId", bytes(from.subject_key)),
        ("AuthorityKeyId", bytes(from.authority_key)),
        ("OCSPServer", texts(&from.ocsp)),
        ("IssuingCertificateURL", texts(&from.issuers)),
        ("DNSNames", texts(&from.names.dns)),
        ("EmailAddresses", texts(&from.names.emails)),
        (
            "IPAddresses",
            list(&from.names.addresses, |ip| ip.to_string().into()),
        ),
        ("URIs", list(&from.names.uris, uri)),
        (
            "PermittedDNSDomainsCritical",
            from.constraints
                .as_ref()
                .is_some_and(|(_, _, critical)| *critical)
                .into(),
        ),
        ("CRLDistributionPoints", texts(&from.crls)),
        ("PolicyIdentifiers", identifiers),
        (
            "Policies",
            list(policies.unwrap_or_default(), |oid| dotted(oid).into()),
        ),
        ("PolicyMappings", list(&from.mappings, mapping)),
        ("InhibitAnyPolicy", number(from.inhibit_any_policy)),
        ("InhibitAnyPolicyZero", zero(from.inhibit_any_policy)),
        ("InhibitPolicyMapping", number(from.inhibit_policy_mapping)),
        (
            "InhibitPolicyMappingZero",
            zero(from.inhibit_policy_mapping),
        ),
        (
            "RequireExplicitPolicy",
            number(from.require_explicit_policy),
        ),
        (
            "RequireExplicitPolicyZero",
            zero(from.require_explicit_policy),
        ),
    ];
    let mut out: Vec<(Value, Value)> = parts.into_iter().map(|(k, v)| (k.into(), v)).collect();
    let constraints = from.constraints.as_ref();
    subtrees(
        &mut out,
        "Permitted",
        constraints.map(|(permitted, _, _)| permitted),
    );
    subtrees(
        &mut out,
        "Excluded",
        constraints.map(|(_, excluded, _)| excluded),
    );
    if uri_texts {
        let all = list(&from.names.uris, |url| url.text().into());
        out.push(("URIStrings".into(), all));
    }
    Ok(Value::object(out))
}

pub fn request(request: &Request<'_>) -> Value {
    let key = request.public_key.as_ref();
    let names = &request.names;
    record([
        ("Raw", to_base64(request.raw)),
        ("RawTBSCertificateRequest", to_base64(request.tbs)),
        ("RawSubjectPublicKeyInfo", to_base64(request.raw_key)),
        ("RawSubject", to_base64(request.raw_subject)),
        ("RawSignatureAlgorithm", to_base64(request.raw_algorithm)),
        ("Version", Value::int(request.version)),
        ("Signature", to_base64(&request.signature)),
        ("SignatureAlgorithm", Value::int(request.algorithm)),
        ("PublicKeyAlgorithm", Value::int(request.key_algorithm)),
        (
            "PublicKey",
            key.map_or(Value(Repr::Null), keys::public_json),
        ),
        ("Subject", name(&request.subject)),
        ("Attributes", list(&request.attributes, Value::clone)),
        ("Extensions", extensions(&request.list)),
        ("ExtraExtensions", Value(Repr::Null)),
        ("DNSNames", texts(&names.dns)),
        ("EmailAddresses", texts(&names.emails)),
        (
            "IPAddresses",
            list(&names.addresses, |ip| ip.to_string().into()),
        ),
        ("URIs", list(&names.uris, uri)),
    ])
}
