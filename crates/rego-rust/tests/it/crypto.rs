//! Tests of tokens, keys, and certificates: intentional differences from OPA,
//! limits, and error messages. The cases of malicious tokens and chains, with
//! OPA's own results, are in `cases/ours/RR-tokens-and-certificates.yaml`.
//!
//! The private keys here are the numbers 1 and 2, and are only for these tests.

use crate::certificates::grows_with_its_size;
use crate::{answers, p, p_with};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rego_rust::{EvalCode, EvalError, Limits, Options};

/// P-256 keys: the public halves of the private keys 1 and 2.
const X1: &str = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
const Y1: &str = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
const X2: &str = "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg";
const Y2: &str = "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E";
const ONE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE";

fn ec(x: &str, y: &str, more: &str) -> String {
    format!(r#"{{"kty": "EC", "crv": "P-256", "x": "{x}", "y": "{y}"{more}}}"#)
}

/// Returns a rule that makes `t` an HS256 token with these claims, signed with
/// the secret `made-up-secret`.
fn token(claims: &str) -> String {
    format!(
        "t := io.jwt.encode_sign({{\"alg\": \"HS256\"}}, {claims}, {{\"kty\": \"oct\", \"k\": \"bWFkZS11cC1zZWNyZXQ\"}})\n"
    )
}

/// Returns the error that `p` ends with if a failing built-in function ends the
/// evaluation.
#[track_caller]
fn fails(policy: &str, limits: Limits) -> EvalError {
    let options = Options::default().with_strict(true).with_limits(limits);
    match answers(policy, "{}", &options) {
        Ok(all) => panic!("it answers {all:?}"),
        Err(error) => error,
    }
}

#[test]
fn a_signed_token_checks_with_its_own_key_only() {
    let private = ec(X1, Y1, &format!(r#", "d": "{ONE}""#));
    let policy = format!(
        "t := io.jwt.encode_sign({{\"alg\": \"ES256\"}}, {{\"sub\": \"ann\"}}, {private})\n\
         p := [io.jwt.verify_es256(t, `{}`), io.jwt.verify_es256(t, `{}`)]",
        ec(X1, Y1, ""),
        ec(X2, Y2, "")
    );
    assert_eq!(p(&policy), "[true, false]");
}

/// Tests elements after a key's curve. Go ignores an element that it doesn't
/// know, but still reads its tag and its length. OPA 1.22.2 gives the same
/// results.
#[test]
fn an_element_that_a_key_may_leave_out_is_read_as_go_reads_it() {
    let whole = |hex: &str| {
        let body = format!("02010104 20{:064x} a00a06082a8648ce3d030107 {hex}", 1);
        let digits: Vec<u8> = body.bytes().filter(|b| *b != b' ').collect();
        let byte = |two: &[u8]| {
            let text = std::str::from_utf8(two).expect("hex");
            u8::from_str_radix(text, 16).expect("hex")
        };
        let mut bytes: Vec<u8> = digits.chunks(2).map(byte).collect();
        bytes.splice(..0, [0x30, u8::try_from(bytes.len()).expect("it is short")]);
        bytes
    };
    for (after, read) in [
        ("", true),
        ("0500", false),
        ("05000500", true),
        ("ff4403020101", true),
        ("bf8780808000000500", true),
        ("bf87ffffff7f000500", true),
        ("bf8880808080000500", false),
        ("bf8880808000000500", false),
        ("9f1e000500", false),
        ("9f8044000500", false),
        ("1f1f84100000000500", true),
        ("1f1f84800000000500", false),
        ("1f1f8101000500", false),
        ("1f1f80", false),
        ("44", false),
        ("a103020101", true),
        ("a1031f1f00", true),
        ("a1050304", false),
        ("a18401000000030200010500", true),
        ("a2847fffffff0500", true),
        ("a285017fffffff0500", false),
    ] {
        let text = STANDARD.encode(whole(after));
        let policy = format!(
            "p := crypto.x509.parse_rsa_private_key(concat(\"\\n\", \
             [`-----BEGIN EC PRIVATE KEY-----`, `{text}`, `-----END EC PRIVATE KEY-----`, ``])).crv"
        );
        let want = if read { "\"P-256\"" } else { "undefined" };
        assert_eq!(p(&policy), want, "{after}");
    }
}

/// OPA signs with such a key, but the signature doesn't match either public
/// key.
#[test]
fn a_private_key_beside_another_public_key_ends_the_evaluation() {
    let mixed = ec(X2, Y2, &format!(r#", "d": "{ONE}""#));
    let policy = format!("p := io.jwt.encode_sign({{\"alg\": \"ES256\"}}, {{}}, {mixed})");
    let error = fails(&policy, Limits::default());
    assert_eq!(error.code, EvalCode::Internal, "{error}");
}

/// OPA uses the last of the two types. This engine ends the evaluation even if
/// both are the same.
#[test]
fn a_key_of_two_types_ends_the_evaluation() {
    let key = ec(X1, Y1, r#", "Kty": "EC""#);
    let policy = format!("p := io.jwt.verify_es256(\"e30.e30.\", `{key}`)");
    let error = fails(&policy, Limits::default());
    assert_eq!(error.code, EvalCode::Internal, "{error}");
}

/// OPA accepts an Ed25519 key in an encoding that this engine's library
/// refuses. With any other key, an invalid signature is `false`.
#[test]
fn a_loose_ed25519_key_ends_the_evaluation() {
    let verify = |x: &str| {
        let key = format!(r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{x}"}}"#);
        let signature = "A".repeat(86);
        format!("p := io.jwt.verify_eddsa(\"e30.e30.{signature}\", `{key}`)")
    };
    for loose in [
        "7f_______________________________________38",
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA",
        "7P________________________________________8",
    ] {
        let error = fails(&verify(loose), Limits::default());
        assert_eq!(error.code, EvalCode::Internal, "{error}");
    }
    assert_eq!(p(&verify(X1)), "false");
}

/// If the policy requires an `iss`, the token's `iss` must be a string.
#[test]
fn an_issuer_that_is_no_text_has_no_answer() {
    for claims in ["{\"iss\": [\"me\"]}", "{\"iss\": 1}", "{\"iss\": null}"] {
        let policy = token(claims)
            + "p := io.jwt.decode_verify(t, {\"secret\": \"made-up-secret\", \"iss\": \"me\"})";
        assert_eq!(p(&policy), "undefined", "{claims}");
    }
}

/// `false` would look like an invalid signature.
#[test]
fn a_key_this_engine_cannot_use_ends_the_evaluation() {
    // The modulus is an odd number of 9,216 bits. The signature is zero,
    // written with as many bytes.
    let (n, signature) = ("_".repeat(1536), "A".repeat(1536));
    let key = format!(r#"{{"kty": "RSA", "e": "AQAB", "n": "{n}"}}"#);
    let policy = format!("p := io.jwt.verify_rs256(\"e30.e30.{signature}\", `{key}`)");
    let error = fails(&policy, Limits::default());
    assert_eq!(error.code, EvalCode::Internal, "{error}");
}

#[test]
fn the_time_is_the_evaluations_own_when_none_is_given() {
    let policy = token("{\"exp\": 100}")
        + "p := [io.jwt.decode_verify(t, {\"secret\": \"made-up-secret\"})[0], \
           io.jwt.decode_verify(t, {\"secret\": \"made-up-secret\", \"time\": 1})[0]]";
    let at = |now_ns| {
        let options = Options::default().with_now_ns(now_ns);
        answers(&policy, "{}", &options).expect("the policy evaluates")
    };
    assert_eq!(at(99_000_000_000), ["[true, true]"]);
    assert_eq!(at(100_000_000_000), ["[false, true]"]);
}

#[test]
fn an_error_never_quotes_a_secret() {
    const SECRET: &str = "c2VjcmV0LXdvcmRz";
    let pem = format!("-----BEGIN PRIVATE KEY-----\\n{SECRET}\\n-----END PRIVATE KEY-----\\n");
    for policy in [
        format!("p := crypto.parse_private_keys(\"{pem}\")"),
        format!("p := crypto.x509.parse_rsa_private_key(\"{pem}\")"),
        format!("p := crypto.x509.parse_keypair(\"{SECRET}\", \"{SECRET}\")"),
        format!("p := crypto.x509.parse_rsa_private_key(\"{SECRET}*\")"),
        format!(
            "p := io.jwt.encode_sign({{\"alg\": \"ES256\"}}, {{}}, {})",
            ec(X1, Y1, &format!(r#", "d": "{SECRET}""#))
        ),
        format!(
            "p := io.jwt.encode_sign({{\"alg\": \"HS256\"}}, {{}}, {{\"kty\": \"oct\", \"k\": \"{SECRET}*\"}})"
        ),
        format!(
            "p := io.jwt.encode_sign_raw(`{{\"alg\":\"HS256\"}}`, `{{}}`, `{{\"k\": \"{SECRET}\"`)"
        ),
        format!(
            "p := providers.aws.sign_req({{\"method\": \"get\", \"url\": \"https://example.com\"}}, \
             {{\"aws_secret_access_key\": \"{SECRET}\", \"aws_region\": \"a\", \"aws_service\": \"s3\"}}, 1)"
        ),
    ] {
        let error = fails(&policy, Limits::default());
        assert!(
            matches!(error.code, EvalCode::Builtin | EvalCode::Type),
            "{policy}"
        );
        let shown = format!("{error} {error:?}");
        for quoted in [SECRET, "secret-words", &SECRET[..6]] {
            assert!(!shown.contains(quoted), "{shown}");
        }
    }
}

#[test]
fn what_a_caller_can_make_grow_has_a_limit() {
    let limits = Limits::default();
    for policy in [
        // A token, a key, and a certificate that are longer than a mebibyte.
        "a := sprintf(\"%1048577s\", [\"x\"])\np := io.jwt.decode(a)",
        "a := sprintf(\"%1048577s\", [\"x\"])\np := io.jwt.verify_rs256(\"e30.e30.\", a)",
        "a := sprintf(\"%1048577s\", [\"x\"])\np := crypto.x509.parse_certificates(a)",
        // An RSA modulus with more bits than Go's TLS and `aws-lc-rs` accept.
        "p := io.jwt.verify_rs256(\"e30.e30.\", sprintf(`{\"kty\": \"RSA\", \"e\": \"Aw\", \"n\": \"%s\"}`, \
         [concat(\"\", [\"_\" | some i in numbers.range(1, 3000)])]))",
    ] {
        let code = fails(policy, limits).code;
        assert!(
            matches!(code, EvalCode::Size | EvalCode::Builtin),
            "{policy}: {code:?}"
        );
    }
}

/// Each signature check counts its share of the evaluation's steps.
#[test]
fn signatures_are_charged_to_the_steps() {
    let limits = Limits::default().with_steps(100_000);
    let policy = format!(
        "p := count([1 | some i in numbers.range(1, 1000); \
         not io.jwt.verify_es256(sprintf(\"e30.e30.%086d\", [i]), `{}`)])",
        ec(X1, Y1, "")
    );
    assert_eq!(fails(&policy, limits).code, EvalCode::Budget);
}

#[test]
fn a_tokens_header_reads_as_go_reads_it() {
    // Base64 of `{"alg":"HS256"}` and `{}`, and an empty signature.
    assert_eq!(
        p("p := io.jwt.decode(\"eyJhbGciOiJIUzI1NiJ9.e30.\")"),
        r#"[{"alg": "HS256"}, {}, ""]"#
    );
    assert_eq!(
        p_with("p := io.jwt.decode(input)", "\"eyJhbGciOiJIUzI1NiJ9.e30\""),
        "undefined"
    );
}

/// Returns nested lists. The innermost one is empty.
fn nested(levels: usize) -> String {
    format!("{}{}", "[".repeat(levels), "]".repeat(levels))
}

/// Returns the calls that parse JSON, each with an object that contains this
/// many nested arrays. The documents are valid in every other way.
fn deep(levels: usize) -> Vec<(&'static str, String)> {
    let zz = nested(levels);
    let oct = r#""kty": "oct", "k": "bWFkZS11cC1zZWNyZXQ""#;
    let part = |json: &str| format!("base64url.encode_no_pad(`{json}`)");
    let decoded = |header: &str, payload: &str| {
        let (header, payload) = (part(header), part(payload));
        format!("io.jwt.decode(concat(\".\", [{header}, {payload}, \"\"]))")
    };
    let made = |header: &str, payload: &str, key: &str| {
        format!("io.jwt.encode_sign_raw(`{header}`, `{payload}`, `{key}`)")
    };
    let hs = r#"{"alg": "HS256"}"#;
    let key = format!("{{{oct}}}");
    let deep_key = format!("{{{oct}, \"zz\": {zz}}}");
    let deep_claims = format!("{{\"zz\": {zz}}}");
    let deep_header = format!("{{\"alg\": \"HS256\", \"zz\": {zz}}}");
    let ec = ec(X1, Y1, &format!(", \"zz\": {zz}"));
    let set = format!("{{\"keys\": [], \"zz\": {zz}}}");
    vec![
        ("a token's header", decoded(&deep_header, "{}")),
        ("a token's claims", decoded(hs, &deep_claims)),
        ("the claims to sign", made(hs, &deep_claims, &key)),
        ("the key to sign with", made(hs, "{}", &deep_key)),
        (
            "the key to check with",
            format!("io.jwt.verify_es256(\"e30.e30.\", `{ec}`)"),
        ),
        ("the header to sign", made(&deep_header, "{}", &key)),
        (
            "a set of keys",
            format!("io.jwt.verify_es256(\"e30.e30.\", `{set}`)"),
        ),
    ]
}

/// Nesting beyond this engine's limit ends the evaluation. If the call were
/// undefined instead, `not` would succeed.
#[test]
fn json_past_our_limit_never_looks_like_a_bad_token() {
    for (what, call) in deep(1001) {
        for policy in [format!("p := {call}"), format!("p if not {call}")] {
            let answer = answers(&policy, "{}", &Options::default());
            let code = answer.map_err(|error| error.code);
            assert_eq!(code, Err(EvalCode::Depth), "{what}");
        }
    }
}

/// OPA's library parses a set of keys and the header to sign up to 300 levels
/// deep, and everything else deeper than this engine does.
#[test]
fn json_is_read_as_deep_as_opa_reads_it() {
    for (levels, shallow) in [(299, true), (300, false), (900, false)] {
        for (what, call) in deep(levels) {
            let own = !matches!(what, "the header to sign" | "a set of keys");
            let value = p(&format!(
                "p if {{ x := {call}; is_boolean(x) }}\np if {{ x := {call}; not is_boolean(x) }}"
            ));
            assert_eq!(value == "true", own || shallow, "{what} of {levels}");
        }
    }
}

/// Go replaces half of a surrogate pair with U+FFFD, also in a key. This engine
/// would have to copy the key for that, so it ends the evaluation instead.
#[test]
fn half_a_surrogate_pair_is_read_in_a_token_and_not_in_a_key() {
    let sign = |claims: &str, key: &str| {
        format!("p := io.jwt.encode_sign_raw(`{{\"alg\": \"HS256\"}}`, `{claims}`, `{key}`)")
    };
    let key = r#"{"kty": "oct", "k": "bWFkZS11cC1zZWNyZXQ"}"#;
    assert_ne!(p(&sign(r#"{"a": "\ud800"}"#, key)), "undefined");
    let half = r#"{"kty": "oct", "k": "bWFkZS11cC1zZWNyZXQ", "zz": "\ud800"}"#;
    let error = fails(&sign("{}", half), Limits::default());
    assert_eq!(error.code, EvalCode::Internal);
}

/// OPA's library accepts any number of operations.
#[test]
fn a_key_may_name_many_operations() {
    let operations = vec!["\"verify\""; 1000].join(", ");
    let key = ec(X1, Y1, &format!(", \"key_ops\": [{operations}]"));
    let policy = format!("p := io.jwt.verify_es256(\"e30.e30.\", `{key}`)");
    assert_eq!(p(&policy), "false");
}

/// Go converts a header's name to lowercase one character at a time: `\u{130}`
/// becomes just `i`, and a sigma at the end of a word isn't treated
/// differently.
#[test]
fn an_aws_header_is_signed_under_go_s_lower_case() {
    let answer = p("p := s if {
            request := {\"method\": \"get\", \"url\": \"https://example.com\", \"headers\": {\"\u{130}\": \"a\", \"\u{391}\u{3a3}\": \"b\"}}
            config := {\"aws_access_key\": \"made-up\", \"aws_secret_access_key\": \"made-up-secret\", \"aws_region\": \"a\", \"aws_service\": \"s3\"}
            all := providers.aws.sign_req(request, config, 1).headers.Authorization
            s := regex.find_n(`SignedHeaders=[^,]*`, all, 1)
        }");
    assert_eq!(
        answer,
        "[\"SignedHeaders=host;i;x-amz-content-sha256;x-amz-date;\u{3b1}\u{3c3}\"]"
    );
}

/// OPA's library reads every entry in order, so an invalid entry counts even if
/// a valid one with the same name follows. If there are two lists of keys, they
/// are combined.
#[test]
fn every_entry_of_a_key_counts() {
    let good = ec(X1, Y1, "");
    let valid = |key: &str| {
        let private = ec(X1, Y1, &format!(", \"d\": \"{ONE}\""));
        p(&format!(
            "t := io.jwt.encode_sign({{\"alg\": \"ES256\"}}, {{}}, {private})\n\
             p := io.jwt.verify_es256(t, `{key}`)"
        ))
    };
    assert_eq!(valid(&good), "true");
    for broken in [
        r#""y": "n""#,
        r#""crv": "none""#,
        r#""kty": "RSA""#,
        r#""kty": null"#,
        r#""alg": 5"#,
        r#""key_ops": 5"#,
        r#""x5c": 5"#,
    ] {
        let rest = &good[1..];
        let fixed = r#""alg": "ES256", "key_ops": [], "x5c": []"#;
        let key = format!("{{{broken}, {fixed}, {rest}");
        assert_eq!(valid(&key), "undefined", "{broken}");
    }
    let other = ec(X2, Y2, "");
    let sets = |a: &str, b: &str| format!("{{\"keys\": {a}, \"keys\": {b}}}");
    let (good, other) = (format!("[{good}]"), format!("[{other}]"));
    assert_eq!(valid(&sets(&good, &other)), "true");
    assert_eq!(valid(&sets(&other, &good)), "true");
    assert_eq!(valid(&sets(&other, "[]")), "false");
    assert_eq!(valid(&sets("null", &good)), "undefined");
}

/// The names in `crit` are looked up in the header before the signature is
/// checked. The time must not grow with the product of the two lengths.
#[test]
fn a_long_list_of_critical_names_is_read_at_once() {
    let token = |critical: &str, rest: &str| {
        let header = format!("{{\"alg\": \"HS256\", \"crit\": [{critical}]{rest}}}");
        format!("{}.e30.", URL_SAFE_NO_PAD.encode(header))
    };
    let valid = |token: &str| {
        p(&format!(
            "p := [io.jwt.decode_verify(\"{token}\", {{\"secret\": \"made-up-secret\"}})[0], \
             io.jwt.verify_es256(\"{token}\", `{}`)]",
            ec(X1, Y1, "")
        ))
    };
    grows_with_its_size(|size| {
        let names: Vec<String> = (0..2500 * size).map(|n| format!("\"b{n}\"")).collect();
        let rest: String = (0..2500 * size).map(|n| format!(", \"a{n}\": 0")).collect();
        assert_eq!(valid(&token(&names.join(", "), &rest)), "[false, false]");
    });
}

/// OPA reads `crit` up to the first item that isn't a string. If the header
/// contains one of these names and OPA doesn't know it, the token is refused. A
/// name that isn't in the header has no effect.
#[test]
fn a_critical_name_in_the_header_refuses_the_token() {
    let valid = |header: &str| {
        p(&format!(
            "t := io.jwt.encode_sign_raw(`{header}`, `{{}}`, `{{\"kty\": \"oct\", \"k\": \"bWFkZS11cC1zZWNyZXQ\"}}`)\n\
             p := io.jwt.decode_verify(t, {{\"secret\": \"made-up-secret\"}})[0]"
        ))
    };
    for (critical, holds) in [
        (r#"["a"]"#, "false"),
        (r#"["m"]"#, "false"),
        (r#"["none", "z"]"#, "false"),
        (r#"["none", "alg", "crit"]"#, "true"),
        (r#"["none", 1, "z"]"#, "true"),
    ] {
        let header = format!(r#"{{"z": 0, "alg": "HS256", "a": 0, "m": 0, "crit": {critical}}}"#);
        assert_eq!(valid(&header), holds, "{critical}");
    }
}

const REQUEST: &str = "config := {\"aws_access_key\": \"made-up\", \"aws_secret_access_key\": \"made-up-secret\", \
                       \"aws_region\": \"a\", \"aws_service\": \"es\"}\n";

/// The host of a URL can have percent-encoded bytes that aren't valid UTF-8.
/// OPA 1.22.2 signs the decoded bytes unchanged, and returned these signatures.
/// Invalid bytes must not be replaced with U+FFFD.
#[test]
fn an_aws_host_is_signed_by_its_bytes() {
    for (url, host, signature) in [
        (
            "https://a%e2%82.test/",
            "61e2822e74657374",
            "06d340f3cfbb2e1d79ab3512b587b391e3864c969a4639ae49151dbdc0d24961",
        ),
        (
            "https://%ff:80/?a=%ff",
            "ff3a3830",
            "6b53ec4f991232395a9dded54a54496ac10f4c9c43e8b9ab5d0f8ed59229260f",
        ),
        (
            "https://a%e2%82%ac.test/x%ff",
            "61e282ac2e74657374",
            "2472d8db55de356f76d0f98def3b813a518fa097e620be2d26d64bc92845a6d7",
        ),
    ] {
        let answer = p(&format!(
            "{REQUEST}p := [hex.encode(all.host), split(all.Authorization, \"Signature=\")[1]] if {{
                all := providers.aws.sign_req({{\"method\": \"get\", \"url\": \"{url}\"}}, config, 1).headers
            }}"
        ));
        assert_eq!(answer, format!("[\"{host}\", \"{signature}\"]"), "{url}");
    }
}

/// Texts inside the arguments count too. The call itself only counts the length
/// of the arguments' own lists and objects.
#[test]
fn long_secrets_urls_and_headers_are_charged_for() {
    let given = "s := replace(sprintf(\"%2000000s\", [\"a\"]), \" \", \"a\")
        hs := {sprintf(\"h%d\", [n]): \"a\" | some n in numbers.range(1, 20000)}";
    let sign = |request: &str, config: &str| {
        format!(
            "providers.aws.sign_req(object.union({{\"method\": sprintf(\"%d\", [i]), \"url\": \"https://a.test\"}}, \
             {request}), object.union(config, {config}), 1)"
        )
    };
    for call in [
        "io.jwt.decode_verify(sprintf(\"eyJhbGciOiJIUzI1NiJ9.e30.%04d\", [i]), {\"secret\": s})",
        &sign("{}", "{\"aws_secret_access_key\": s}"),
        &sign("{\"url\": concat(\"\", [\"https://a.test/\", s])}", "{}"),
        &sign("{\"headers\": hs}", "{}"),
    ] {
        // `i` takes the place of the call, to show that creating `s` and `hs`
        // takes far fewer steps.
        for (call, most) in [("i", 9_000_000), (call, 10_000_000)] {
            let policy = format!(
                "{REQUEST}{given}\np := count([1 | some i in numbers.range(1, 100); is_object(hs); s != \"\"; {call}])"
            );
            let options = Options::default().with_limits(Limits::default().with_steps(most));
            let code = answers(&policy, "{}", &options).map_err(|error| error.code);
            let expected = match call {
                "i" => Ok(vec!["100".to_string()]),
                _ => Err(EvalCode::Budget),
            };
            assert_eq!(code, expected, "{call}");
        }
    }
}

/// Tests what a policy can require of a token, and the token's audience. OPA
/// 1.22.2 gives the same results.
#[test]
fn a_token_is_held_to_what_the_policy_asks_for() {
    let answers = |claims: &str, asked: &str| {
        let ask = "p := [io.jwt.decode_verify(t, object.union({\"secret\": \"made-up-secret\"}, more))[0]";
        p(&format!("{}{ask} | some more in {asked}]", token(claims)))
    };
    let algorithms = r#"[{"alg": "HS256"}, {"alg": "HS512"}, {"alg": "RS256"}]"#;
    assert_eq!(answers("{}", algorithms), "[true, false, false]");
    let meant = r#"[{}, {"aud": "us"}, {"aud": "them"}]"#;
    assert_eq!(answers(r#"{"aud": "them"}"#, meant), "[false, false, true]");
    assert_eq!(answers("{}", meant), "[true, false, false]");
}

/// The second part of an encrypted token is a key and not the claims. The call
/// is undefined in OPA too.
#[test]
fn an_encrypted_token_is_not_read_as_a_signed_one() {
    let policy = |header: &str| {
        format!(
            "part(x) := base64url.encode_no_pad(json.marshal(x))\n\
             p := io.jwt.decode(concat(\".\", [part({header}), part({{\"sub\": \"ann\"}}), \"\"]))[1]"
        )
    };
    assert_eq!(p(&policy(r#"{"alg": "HS256"}"#)), r#"{"sub": "ann"}"#);
    let encrypted = policy(r#"{"alg": "HS256", "enc": "A128GCM"}"#);
    assert_eq!(p(&encrypted), "undefined");
}

/// The names in a key's objects count together, like its strings. Each name
/// here is a value whose text doubles at every level.
#[test]
fn a_key_counts_the_names_in_it() {
    let deep = format!("{}1{}", "{".repeat(17), ": 1}".repeat(17));
    let policy = format!(
        "p := io.jwt.encode_sign({{\"alg\": \"HS256\"}}, {{}}, \
         {{[i, {deep}]: 1 | some i in numbers.range(1, 3000)}})"
    );
    let answer = answers(&policy, "{}", &Options::default());
    assert_eq!(answer.expect_err("a limit").code, EvalCode::Size);
}
