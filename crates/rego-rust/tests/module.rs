//! Tests of the FIPS build in processes without a usable module, or with
//! another provider or random number generator. OpenSSL reads its configuration
//! once for each process, so each case runs in a process of its own.
//!
//! `scripts/fips-env.sh` writes the configurations and runs these tests.
#![cfg(feature = "fips")]

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::error::ErrorStack;
use openssl::md::Md;
use openssl::md_ctx::MdCtx;
use openssl::nid::Nid;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::provider::Provider;
use openssl::rsa::Rsa;
use rego_rust::{Engine, EvalCode, Host, LoadCode, LoadError, Options, Query, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const PLAIN: &[(&str, &str)] = &[("t.rego", "package t\np := 1")];
const BROKEN: &[(&str, &str)] = &[("t.rego", "no policy")];

type Way = fn(&[(&str, &str)]) -> Result<Engine, LoadError>;

/// Every function that creates an engine.
const WAYS: [Way; 4] = [
    Engine::load,
    |modules| Engine::load_with_host(modules, Host::default()),
    Engine::load_unindexed,
    |modules| Engine::load_unindexed_with_host(modules, Host::default()),
];

/// Returns the folder of the OpenSSL configurations.
fn folder() -> PathBuf {
    let folder = std::env::var_os("REGO_RUST_FIPS");
    let folder = folder.expect("run the tests of the FIPS build with scripts/fips-env.sh");
    PathBuf::from(folder)
}

/// Compiles a C file of the folder `module` into a library for the processes of
/// a test.
fn library(source: &str, name: &str) -> PathBuf {
    let library = folder().join(format!("{name}.so"));
    let made = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library)
        .arg(format!(
            "{}/tests/module/{source}.c",
            env!("CARGO_MANIFEST_DIR")
        ))
        .status()
        .expect("a C compiler, which every build needs");
    assert!(made.success());
    library
}

/// Runs one of the ignored tests below in a new process with this OpenSSL
/// configuration. The process loads `library`, and `lose` selects what the
/// library does.
#[track_caller]
fn alone(test: &str, configuration: &str, says: &str, (lose, library): (&str, &Path)) {
    let out = Command::new(std::env::current_exe().expect("the test knows its file"))
        .args(["--exact", test, "--ignored", "--nocapture"])
        // If `configuration` is an absolute path, `join` returns it unchanged.
        .env("OPENSSL_CONF", folder().join(configuration))
        .env("LD_PRELOAD", library)
        .env("LOSE", lose)
        .env("SAYS", says)
        // Selects the algorithms of `second.c`, in a configuration that loads
        // that provider.
        .env("SECOND", says)
        .output()
        .expect("the test runs itself");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{configuration}: {said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn without_the_module_nothing_loads() {
    let missing = "no OpenSSL provider named `fips` is loaded and working";
    let property = "`default_properties` isn't `fips=yes`";
    for (configuration, says) in [
        ("/dev/null", missing),
        ("/no/such/file", missing),
        ("default.cnf", missing),
        ("loose.cnf", property),
        ("both.cnf", "isn't"),
    ] {
        alone("nothing_loads", configuration, says, ("", Path::new("")));
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn nothing_loads() {
    let says = std::env::var("SAYS").expect("run by another test");
    // `generate` stands for a provider that only generates Ed25519 keys.
    let says = says.replace("generate", "ED25519");
    let left = left();
    // Load twice: a failed check must not change the state so that the next one
    // passes.
    for way in WAYS.into_iter().chain(WAYS) {
        // The check comes before the policy is parsed, so an invalid policy
        // gives the same error.
        for modules in [PLAIN, BROKEN, &[]] {
            left.put();
            let error = way(modules).expect_err("it is refused");
            assert!(!error.message.contains("invalid encoding"), "{error}");
            assert_eq!(error.code, LoadCode::Fips, "{error}");
            assert_eq!(error.code.as_str(), "fips_module_unavailable");
            assert!(error.message.contains(&says), "{error}");
        }
    }
}

/// The second configuration also loads OpenSSL's `default` provider, which
/// can't answer while the default property is set.
#[test]
fn a_process_that_stops_using_the_module_stops_every_operation() {
    let library = library("lose", "property");
    for configuration in ["openssl.cnf", "beside.cnf"] {
        alone(
            "everything_stops",
            configuration,
            "",
            ("property", &library),
        );
    }
}

/// Neither the default property nor the module controls the generator of
/// `RAND_priv_bytes` in these processes.
#[test]
fn random_bytes_come_from_the_module_whatever_the_host_does() {
    let library = library("lose", "random");
    alone(
        "no_byte_is_the_hosts",
        "openssl.cnf",
        "",
        ("method", &library),
    );
    for configuration in ["random-default.cnf", "random-none.cnf"] {
        let lose = ("generator", &*library);
        alone("no_generator_but_the_modules", configuration, "", lose);
    }
}

/// The algorithms that `second.c` can have.
const KINDS: [&str; 12] = [
    "SHA1",
    "SHA256",
    "SHA384",
    "SHA512",
    "HMAC",
    "RSA",
    "RSA-PSS",
    "EC",
    "ED25519",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
];

#[test]
fn a_second_provider_that_says_it_is_approved_is_refused() {
    library("second", "second");
    let alone = |test: &str, configuration: &str, says: &str| {
        alone(test, configuration, says, ("", Path::new("")));
    };
    for configuration in ["second-first.cnf", "second-last.cnf"] {
        for name in KINDS.into_iter().chain(["generate"]) {
            alone("nothing_loads", configuration, name);
        }
        // OpenSSL doesn't use the signatures of a provider that doesn't have
        // the kind of key, so every result comes from the module.
        alone(
            "signatures_alone_are_not_asked",
            configuration,
            "signatures",
        );
    }
    for name in ["HMAC", "ED25519", "RSA", "EC", "generate"] {
        alone("the_second_would_answer", "second-first.cnf", name);
    }
    for name in KINDS {
        alone("one_kind_stops", "second-later.cnf", name);
    }
}

/// Shows why the checks are needed. Without them, OpenSSL uses the second
/// provider for a MAC or a signature, even if the module holds the key.
#[test]
#[ignore = "run by another test, in a process of its own"]
fn the_second_would_answer() {
    let kind = std::env::var("SAYS").expect("run by another test");
    let module = Some(c"provider=fips,fips=yes");
    let digest = Md::fetch(None, "SHA256", Some("provider=fips,fips=yes")).expect("a digest");
    let signed = |key: &PKey<Private>, digest: Option<&Md>| {
        let mut context = MdCtx::new().expect("a context");
        let digest = digest.map(|digest| &**digest);
        context.digest_sign_init(digest, key).expect("it begins");
        let mut out = Vec::new();
        context
            .digest_sign_to_vec(b"a", &mut out)
            .expect("it signs");
        out
    };
    let own =
        |kind| PKey::private_key_from_raw_bytes_ex(None, kind, module, &[9; 32]).expect("a key");
    let sevens = [7; 32];
    match &*kind {
        "HMAC" => assert_eq!(signed(&own(KeyType::HMAC), Some(&digest)), sevens),
        "ED25519" => assert_eq!(signed(&own(KeyType::ED25519), None), sevens),
        "RSA" => {
            let number = |bytes: &[u8]| BigNum::from_slice(bytes).expect("a number");
            let key = Rsa::from_public_components(number(&[0xff; 256]), number(&[1, 0, 1]));
            let key = PKey::from_rsa(key.expect("a key")).expect("a key");
            let mut context = MdCtx::new().expect("a context");
            context
                .digest_verify_init(Some(&digest), &key)
                .expect("it begins");
            assert!(context.digest_verify(b"a", &[0; 256]).expect("it checks"));
        }
        "EC" => {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("a curve");
            let one = BigNum::from_u32(1).expect("a number");
            let generator = group.generator_opt().expect("a base point");
            let key = EcKey::from_private_components(&group, &one, generator);
            let key = PKey::from_ec_key(key.expect("a key")).expect("a key");
            assert_eq!(signed(&key, Some(&digest)), sevens);
            let mut context = PkeyCtx::new(&key).expect("a context");
            context.derive_init().expect("it begins");
            context.derive_set_peer(&key).expect("a peer");
            let mut out = Vec::new();
            context.derive_to_vec(&mut out).expect("a secret");
            assert_eq!(out, sevens);
        }
        // This provider generates an empty key.
        _ => assert!(
            PKey::generate_ed25519()
                .and_then(|key| key.raw_private_key())
                .is_err()
        ),
    }
}

/// Returns an error that a program's own OpenSSL call can leave on the thread.
fn left() -> ErrorStack {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("a curve");
    let mut context = BigNumContext::new().expect("a context");
    let point = EcPoint::from_bytes(&group, &[5; 65], &mut context);
    let left = point.err().expect("no point");
    assert_eq!(left.errors()[0].reason(), Some("invalid encoding"));
    left
}

/// Errors that the program's own OpenSSL calls left on the thread don't affect
/// the checks or the results.
#[test]
fn errors_that_the_host_left_change_nothing() {
    let left = left();
    let engines: Vec<_> = calls()
        .into_iter()
        .map(|call| (ready(&call), call))
        .collect();
    for count in [1, 20] {
        let leave = || (0..count).for_each(|_| left.put());
        for way in WAYS {
            leave();
            way(PLAIN).expect("the module is there");
        }
        for ((engine, [query, _]), call) in &engines {
            leave();
            let options = Options::default().with_strict(true);
            let results = engine.eval(query, &Value::object(Vec::new()), None, &options);
            assert_eq!(results.expect(call).len(), 1, "{call}");
        }
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn signatures_alone_are_not_asked() {
    for call in calls() {
        let (engine, [query, _]) = ready(&call);
        let empty = Value::object(Vec::new());
        let options = Options::default().with_strict(true);
        let results = engine.eval(&query, &empty, None, &options).expect(&call);
        let value = results.first().map(|row| row["x"].clone());
        assert!(
            value.is_some_and(|value| value != Value::from(false)),
            "{call}"
        );
    }
}

/// The program loads the second provider, with one kind of algorithm, after the
/// policy. Only the operations that use this kind stop.
#[test]
#[ignore = "run by another test, in a process of its own"]
fn one_kind_stops() {
    let kind = std::env::var("SAYS").expect("run by another test");
    let recorded = |what: &str| {
        let line = include_str!("it/recorded/signatures.jsonl").lines();
        let mut line = line.map(|line| rego_rust::json::parse(line).expect("JSON"));
        let line = line.find(|line| line.get_str("what").and_then(Value::as_str) == Some(what));
        let line = line.unwrap_or_else(|| panic!("{what} is recorded"));
        line.get_str("call")
            .and_then(Value::as_str)
            .expect("a call")
            .to_owned()
    };
    let all = [
        ("SHA1", "crypto.sha1(\"a\")".to_owned()),
        ("SHA256", "crypto.sha256(\"a\")".into()),
        (
            "SHA512 HMAC",
            "crypto.hmac.sha512(\"a\", \"a-made-up-secret\")".into(),
        ),
        ("SHA256 HMAC", recorded("HS256 key of 14")),
        (
            "SHA256 HMAC ED25519",
            "crypto.hmac.equal(\"a\", \"a\")".into(),
        ),
        ("ED25519", "uuid.rfc4122(\"a\")".into()),
        ("SHA256 RSA", recorded("rsa2048 RS256")),
        ("SHA384 RSA", recorded("rsa2048 PS384")),
        ("SHA256 EC", recorded("p256 ES256")),
        ("SHA384 EC", recorded("p384 ES384")),
        ("SHA256 ML-DSA-44 EC", recorded("chain by ML-DSA-44")),
        ("SHA256 ML-DSA-65 EC", recorded("chain by ML-DSA-65")),
        ("SHA256 ML-DSA-87 EC", recorded("chain by ML-DSA-87")),
    ]
    .map(|(kinds, call)| (kinds, ready(&call), call));
    let _second = Provider::load(None, "second").expect("the second provider loads");
    for (kinds, (engine, queries), call) in &all {
        for query in queries {
            let empty = Value::object(Vec::new());
            let result = engine.eval(query, &empty, None, &Options::default());
            let code = result.err().map(|error| error.code);
            let stops = kinds.split(' ').any(|one| one == kind);
            assert_eq!(code, stops.then_some(EvalCode::Fips), "{kind}: {call}");
        }
    }
    let error = Engine::load(PLAIN).expect_err("a new engine");
    assert!(error.message.contains(&kind), "{error}");
}

/// Returns an engine with one rule for this call and one for its `not`, and a
/// query for each rule.
fn ready(call: &str) -> (Engine, [Query; 2]) {
    let policy = format!("package t\np := {call}\nq if not {call}");
    let engine = Engine::load(&[("t.rego", &policy)]).expect("the policy loads");
    let queries = ["p", "q"].map(|rule| {
        let query = engine.query(&format!("data.t.{rule} = x"));
        query.expect("the query loads")
    });
    (engine, queries)
}

/// Returns the UUIDs of 100 evaluations, each of which also calls
/// `crypto.hmac.equal`.
fn uuids() -> Vec<String> {
    let policy = "package t\np := uuid.rfc4122(\"a\") if crypto.hmac.equal(\"a\", \"a\")";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let evaluate = |_| {
        let empty = Value::object(Vec::new());
        let results = engine.eval(&query, &empty, None, &Options::default());
        results.expect("the policy evaluates")[0]["x"].to_string()
    };
    let mut all: Vec<String> = (0..100).map(evaluate).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 100);
    all
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn no_byte_is_the_hosts() {
    let mut bytes = [0; 8];
    openssl::rand::rand_priv_bytes(&mut bytes).expect("the host's method answers");
    assert_eq!(&bytes, b"AAAAAAAA");
    assert!(uuids().iter().all(|uuid| !uuid.contains("4141414")));
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn no_generator_but_the_modules() {
    let asked = std::os::unix::process::parent_id;
    let ask = || openssl::rand::rand_priv_bytes(&mut [0; 8]).expect("it answers");
    ask();
    let first = asked();
    ask();
    let second = asked();
    assert!(first > 0 && second > first, "{first}, {second}");
    uuids();
    assert_eq!(asked(), second);
}

/// Returns calls of functions that use the module.
fn calls() -> Vec<String> {
    let secret = "a-made-up-secret";
    let config = format!(
        "{{\"aws_access_key\": \"a\", \"aws_secret_access_key\": \"{secret}\", \
         \"aws_service\": \"s3\", \"aws_region\": \"b\"}}"
    );
    let mut calls = vec![
        "crypto.sha1(\"a\")".to_string(),
        "crypto.sha256(\"a\")".to_string(),
        format!("crypto.hmac.sha1(\"a\", \"{secret}\")"),
        format!("crypto.hmac.sha256(\"a\", \"{secret}\")"),
        format!("crypto.hmac.sha512(\"a\", \"{secret}\")"),
        "crypto.hmac.equal(\"a\", \"a\")".to_string(),
        "uuid.rfc4122(\"a\")".to_string(),
        format!(
            "providers.aws.sign_req({{\"method\": \"get\", \"url\": \"https://a.test\"}}, {config}, 1)"
        ),
        "io.jwt.encode_sign({\"alg\": \"HS256\"}, {}, \
         {\"kty\": \"oct\", \"k\": \"YS1tYWRlLXVwLXNlY3JldA\"})"
            .to_string(),
    ];
    // The P-256 private key 1, whose public key is the base point, and the
    // first Ed25519 key of RFC 8032.
    let ec = r#"{"kty": "EC", "crv": "P-256", "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
        "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU", "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}"#;
    let ed = r#"{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
    for (alg, key) in [("ES256", ec), ("EdDSA", ed)] {
        let header = format!("{{\"alg\": \"{alg}\"}}");
        calls.push(format!("io.jwt.encode_sign({header}, {{}}, {key})"));
    }
    // A P-384 private key without its public key, which the module derives.
    let pem = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1ENENBUUVFTUFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFhQUhCZ1VyZ1FRQUlnPT0KLS0tLS1FTkQgRUMgUFJJVkFURSBLRVktLS0tLQo=";
    calls.push(format!("crypto.parse_private_keys(\"{pem}\")"));
    // The first valid signature or certificate chain with each name in the
    // recording.
    let recorded = include_str!("it/recorded/signatures.jsonl");
    let mut seen = Vec::new();
    for line in recorded.lines() {
        let line = rego_rust::json::parse(line).expect("a line is JSON");
        let text = |name: &str| line.get_str(name).and_then(Value::as_str);
        let what = text("what").expect("a name");
        let is_right = line.get_str("answer").and_then(Value::as_bool) == Some(true);
        if is_right && text("ends").is_none() && !seen.contains(&what.to_owned()) {
            seen.push(what.to_owned());
            calls.push(text("call").expect("a call").to_owned());
        }
    }
    assert!(seen.len() > 50, "{}", seen.len());
    calls
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn everything_stops() {
    let engine = |call: String| {
        let (engine, queries) = ready(&call);
        (call, engine, queries)
    };
    let engines: Vec<_> = calls().into_iter().map(engine).collect();
    let evaluate = |strict: bool| {
        let options = Options::default().with_strict(strict);
        engines.iter().flat_map(move |(call, engine, queries)| {
            let options = options.clone();
            queries.iter().map(move |query| {
                let empty = Value::object(Vec::new());
                (call, engine.eval(query, &empty, None, &options))
            })
        })
    };
    assert!(evaluate(true).all(|(_, result)| result.is_ok()));

    // Calling `getppid` makes `lose.c` disable the default property.
    assert!(std::os::unix::process::parent_id() > 0);
    for strict in [false, true] {
        for (call, result) in evaluate(strict) {
            let error = result.expect_err(call);
            assert_eq!(error.code, EvalCode::Fips, "{call}: {error}");
        }
    }
    let (_, engine, _) = &engines[0];
    let error = engine.query("data.t.p = x").expect_err("a new query");
    assert_eq!(error.code, LoadCode::Fips);
    let error = Engine::load(PLAIN).expect_err("a new engine");
    assert_eq!(error.code, LoadCode::Fips);
}

/// The checks request algorithms that OpenSSL refuses. This has to work in many
/// threads at the same time.
#[test]
fn many_threads_ask_at_once() {
    let policy =
        "package t\np := [crypto.sha256(sprintf(\"%d\", [i])) | some i in numbers.range(1, 300)]";
    let engine = Engine::load(&[("t.rego", policy)]).expect("the policy loads");
    let query = engine.query("data.t.p = x").expect("the query loads");
    let evaluate = || {
        let empty = Value::object(Vec::new());
        let results = engine.eval(&query, &empty, None, &Options::default());
        results.expect("the policy evaluates")[0]["x"].clone()
    };
    let one = evaluate();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| (0..10).for_each(|_| assert_eq!(evaluate(), one)));
        }
    });
}
