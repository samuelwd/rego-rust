use std::path::Path;

use super::*;
use crate::bundle::{Rules, of_archive};
use signing::{Files, Signer, archive, signatures};

#[path = "../../tests/it/signing.rs"]
mod signing;

const NOW: u64 = 1_800_000_000;

fn keys(all: &[(&str, &str)], scope: &str) -> Result<Keys, Failure> {
    let key = |(id, pem): &(&str, &str)| ((*id).into(), Path::new("key.pem"), (*pem).into());
    Keys::new(all.iter().map(key).collect(), scope.into())
}

/// These bundles were signed by `opa sign` of OPA 1.22.2.
#[test]
fn what_opa_signs_is_valid() {
    let all = json::parse(include_str!("../../tests/data/opa-signed.json")).unwrap();
    let text =
        |value: &Value, name: &str| value.get_str(name).unwrap().as_str().unwrap().to_owned();
    let files: Vec<(String, String)> = all
        .get_str("files")
        .unwrap()
        .entries()
        .unwrap()
        .map(|(name, text)| (name.as_str().unwrap().into(), text.as_str().unwrap().into()))
        .collect();
    for signed in all.get_str("signed").unwrap().items().unwrap() {
        let algorithm = text(signed, "algorithm");
        let (key, scope) = (text(signed, "key"), text(signed, "scope"));
        let keys = keys(&[("main", &key)], &scope).unwrap();
        let mut bundle: Files<'_> = files
            .iter()
            .map(|(name, text)| (name.as_str(), text.clone()))
            .collect();
        bundle.insert(".signatures.json", text(signed, "signatures"));
        let read = |bundle: &Files<'_>| {
            let rules = Rules {
                most: 1 << 20,
                policies: 1 << 20,
                keys: Some(&keys),
            };
            of_archive(&archive(bundle)[..], "b".into(), rules)
        };
        assert_eq!(read(&bundle).unwrap().modules.len(), 1, "{algorithm}");
        // A change to any file is detected.
        for (name, text) in &files {
            let mut changed = bundle.clone();
            changed.insert(name, text.replace(['1', 'x', 'e'], "7"));
            let error = read(&changed).unwrap_err();
            assert!(error.contains(name), "{algorithm} {name}: {error}");
        }
    }
}

/// This archive was written by `opa build --signing-key` of OPA 1.22.2.
#[test]
fn what_opa_builds_is_valid() {
    let built = json::parse(include_str!("../../tests/data/opa-built.json")).unwrap();
    let bundle: Files<'_> = built
        .get_str("files")
        .and_then(Value::entries)
        .unwrap()
        .map(|(name, text)| (name.as_str().unwrap(), text.as_str().unwrap().into()))
        .collect();
    let signatures = &bundle[".signatures.json"];
    assert!(signatures.contains("\"plugin\": \"_default\""));
    let keys = keys(
        &[("default", built.get_str("key").unwrap().as_str().unwrap())],
        "",
    )
    .unwrap();
    let read = |bundle: &Files<'_>| {
        let rules = Rules {
            most: 1 << 20,
            policies: 1 << 20,
            keys: Some(&keys),
        };
        of_archive(&archive(bundle)[..], "b".into(), rules)
    };
    assert_eq!(read(&bundle).unwrap().modules.len(), 1);
    let mut other = bundle.clone();
    other.insert(".signatures.json", signatures.replace("_default", "own"));
    let error = read(&other).unwrap_err();
    assert!(error.contains("plugin"), "{error}");
    other = bundle.clone();
    other.insert("data.json", "{}".into());
    assert!(read(&other).is_err());
}

#[test]
fn a_key_goes_with_the_algorithms_of_its_kind() {
    let algorithms = |pem: &str| {
        let keys = keys(&[("a", pem)], "").unwrap();
        keys.keys[0]
            .schemes
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
    };
    let signer = Signer::new();
    assert_eq!(algorithms(&signer.public), ["ES256"]);
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    assert_eq!(algorithms(&ed.public_key_pem()), ["EdDSA"]);
    let certificate = rcgen::CertificateParams::new(Vec::new()).unwrap();
    let certificate = certificate.self_signed(&ed).unwrap();
    assert_eq!(algorithms(&certificate.pem()), ["EdDSA"]);
    let all = json::parse(include_str!("../../tests/data/opa-signed.json")).unwrap();
    let rsa = &all.get_str("signed").unwrap().items().unwrap()[0];
    let rsa = rsa.get_str("key").unwrap().as_str().unwrap();
    assert_eq!(
        algorithms(rsa),
        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]
    );
    for wrong in ["", "secret", &ed.serialize_pem(), &signer.public[..60]] {
        assert!(keys(&[("a", wrong)], "").is_err(), "{wrong}");
    }
}

#[test]
fn a_signature_that_does_not_hold_is_refused() {
    let (signer, other) = (Signer::new(), Signer::new());
    let one = keys(&[("main", &signer.public)], "").unwrap();
    let both = [("main", signer.public.as_str()), ("other", &other.public)];
    let two = keys(&both, "").unwrap();
    let scoped = keys(&[("main", &signer.public)], "read").unwrap();
    let token = |header: &str, payload: &str| signatures(&signer.token(header, payload));
    let es256 = r#"{"alg":"ES256"}"#;
    let named = r#"{"alg":"ES256","kid":"main"}"#;
    let empty = r#"{"files":[]}"#;
    for (keys, good) in [
        (&one, token(es256, empty)),
        (&one, token(named, empty)),
        (&two, token(named, empty)),
        (&two, token(es256, r#"{"keyid":"main","files":[]}"#)),
        (
            &one,
            token(
                es256,
                r#"{"exp":1800000001,"nbf":1800000000,"iat":9e9,"files":[]}"#,
            ),
        ),
        (&scoped, token(es256, r#"{"scope":"read","files":[]}"#)),
    ] {
        assert!(keys.verify(&good, NOW).is_ok(), "{good}");
    }
    let good = signer.token(es256, empty);
    let (text, signature) = good.rsplit_once('.').unwrap();
    let (header, payload) = text.split_once('.').unwrap();
    let file = |more: &str| {
        token(
            es256,
            &format!(r#"{{"files":[{{"name":"a","hash":"00"{more}}}]}}"#),
        )
    };
    let twice = r#"{"name":"a","hash":"00","algorithm":"SHA-256"}"#;
    for (keys, wrong, message) in [
        (&one, "".into(), "JSON"),
        (&one, "[]".into(), "one signature"),
        (&one, r#"{"signatures":[]}"#.into(), "one signature"),
        (
            &one,
            format!(r#"{{"signatures":["{good}","{good}"]}}"#),
            "one signature",
        ),
        (&one, r#"{"signatures":[1]}"#.into(), "string"),
        (
            &one,
            format!(r#"{{"plugin":"x","signatures":["{good}"]}}"#),
            "plugin",
        ),
        (&one, signatures("a.b"), "JSON Web Token"),
        (
            &one,
            signatures(&format!("{text}.")),
            "isn't one of the key",
        ),
        (
            &one,
            signatures(&format!("{text}.{}A", &signature[1..])),
            "isn't one of the key",
        ),
        (
            &one,
            signatures(&other.token(es256, empty)),
            "isn't one of the key",
        ),
        (
            &two,
            signatures(&other.token(named, empty)),
            "isn't one of the key",
        ),
        (&two, token(es256, empty), "with which key"),
        (
            &one,
            token(r#"{"alg":"ES256","kid":"other"}"#, empty),
            "no bundle-verify-key",
        ),
        (&one, token(r#"{"alg":"ES256","kid":7}"#, empty), "string"),
        (&one, token(r#"{"alg":"none"}"#, empty), "algorithm"),
        (
            &one,
            signatures(&format!("{}.{payload}.", "eyJhbGciOiJub25lIn0")),
            "algorithm",
        ),
        (&one, token(r#"{"alg":"HS256"}"#, empty), "algorithm"),
        (&one, token(r#"{"alg":"RS256"}"#, empty), "algorithm"),
        (&one, token("{}", empty), "algorithm"),
        (
            &one,
            token(r#"{"alg":"ES256","crit":["b64"],"b64":false}"#, empty),
            "crit",
        ),
        (
            &one,
            token(es256, r#"{"exp":1800000000,"files":[]}"#),
            "expired",
        ),
        (
            &one,
            token(es256, r#"{"exp":"1900000000","files":[]}"#),
            "time",
        ),
        (&one, token(es256, r#"{"exp":null,"files":[]}"#), "time"),
        (
            &one,
            token(es256, r#"{"nbf":1800000001,"files":[]}"#),
            "yet",
        ),
        (
            &one,
            token(es256, r#"{"scope":"read","files":[]}"#),
            "scope",
        ),
        (&scoped, token(es256, empty), "scope"),
        (&one, token(es256, "{}"), "list of files"),
        (&one, token(es256, r#"{"files":{}}"#), "list of files"),
        (&one, token(es256, r#"{"files":[1]}"#), "no name"),
        (&one, file(""), "no algorithm"),
        (&one, file(r#","algorithm":"MD5""#), "MD5"),
        (
            &one,
            token(es256, &format!(r#"{{"files":[{twice},{twice}]}}"#)),
            "twice",
        ),
    ] {
        let error = keys.verify(&wrong, NOW).unwrap_err();
        assert!(error.contains(message), "{message}: {error}\n{wrong}");
    }
    // A signature doesn't cover the payload of another token.
    let long = token(es256, r#"{"files":[],"x":1}"#);
    let foreign = long.split('.').nth(1).unwrap();
    assert!(
        one.verify(&signatures(&format!("{header}.{foreign}.{signature}")), NOW)
            .is_err()
    );
}

#[test]
fn every_file_must_be_the_signed_one() {
    let signer = Signer::new();
    let keys = keys(&[("main", &signer.public)], "").unwrap();
    let read = |files: &Files<'_>, signature: Option<&String>| {
        let mut files = files.clone();
        files.extend(signature.map(|text| (".signatures.json", text.clone())));
        let rules = Rules {
            most: 1000,
            policies: 1 << 20,
            keys: Some(&keys),
        };
        of_archive(&archive(&files)[..], "b".into(), rules).map(|contents| contents.modules.len())
    };
    let files = Files::from([
        ("p.rego", "package a".into()),
        ("data.json", r#"{"b":1}"#.into()),
        ("README", "x".into()),
    ]);
    let signature = signer.sign(&files, "");
    assert_eq!(read(&files, Some(&signature)), Ok(1));
    let with = |name, text: &str| {
        let mut files = files.clone();
        files.insert(name, text.into());
        files
    };
    // Whitespace between JSON values doesn't matter, but the signature also
    // covers files that the server doesn't use.
    assert_eq!(
        read(&with("data.json", "{ \"b\": 1 }\n"), Some(&signature)),
        Ok(1)
    );
    let without = |name| {
        let mut files = files.clone();
        files.remove(name);
        files
    };
    for (files, signature, message) in [
        (files.clone(), None, "isn't signed"),
        (
            with("p.rego", "package a\n"),
            Some(&signature),
            "that was signed",
        ),
        (
            with("data.json", r#"{"b":2}"#),
            Some(&signature),
            "that was signed",
        ),
        (with("README", "y"), Some(&signature), "that was signed"),
        (
            with("q.rego", "package b"),
            Some(&signature),
            "in the signature",
        ),
        (with("a/x.txt", ""), Some(&signature), "in the signature"),
        (
            with("a/.signatures.json", &signature),
            Some(&signature),
            "in a folder",
        ),
        (without("p.rego"), Some(&signature), "not there"),
        (without("README"), Some(&signature), "not there"),
    ] {
        let error = read(&files, signature).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
    // Without a key, a signature can't be checked, so a signed bundle is
    // refused.
    let rules = Rules {
        most: 1000,
        policies: 1 << 20,
        keys: None,
    };
    let signed = Files::from([(".signatures.json", signature)]);
    assert!(of_archive(&archive(&signed)[..], "b".into(), rules).is_err());
}

#[test]
fn a_list_of_many_files_is_checked() {
    let signer = Signer::new();
    let keys = keys(&[("main", &signer.public)], "").unwrap();
    let names: Vec<_> = (0..30_000)
        .map(|n| format!("some/longer/folder/{n}/data.json"))
        .collect();
    let files: Files<'_> = names
        .iter()
        .map(|name| (name.as_str(), "1".into()))
        .collect();
    let signature = signer.sign(&files, "");
    assert!(signature.len() > 5 << 20, "{}", signature.len());
    let listed = keys.verify(&signature, NOW).unwrap();
    assert_eq!(listed.0.len(), files.len());
}
