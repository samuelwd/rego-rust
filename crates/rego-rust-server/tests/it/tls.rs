//! TLS and client certificates.

use std::fs::write;
use std::io;
use std::net::TcpStream;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rcgen::ExtendedKeyUsagePurpose::{self, ClientAuth, ServerAuth};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite as suite, default_provider, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned};

use crate::support::{
    ALLOWS, Answer, EMPTY, OPA_LOG, Server, connect, exchange, folder, folder_with, message,
    read_answer, until,
};

pub(crate) type Authority = CertifiedIssuer<'static, KeyPair>;

/// A certificate and its private key, in PEM.
pub(crate) struct Identity {
    pub certificate: String,
    pub key: String,
}

pub(crate) fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().expect("a key")).expect("a CA")
}

pub(crate) fn identity(
    authority: &Authority,
    usage: ExtendedKeyUsagePurpose,
    years: Range<i32>,
) -> Identity {
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("parameters");
    params.extended_key_usages = vec![usage];
    params.not_before = rcgen::date_time_ymd(years.start, 1, 1);
    params.not_after = rcgen::date_time_ymd(years.end, 1, 1);
    sign(authority, params)
}

fn sign(authority: &Authority, params: CertificateParams) -> Identity {
    let key = KeyPair::generate().expect("a key");
    let certificate = params
        .signed_by(&key, authority)
        .expect("a certificate")
        .pem();
    Identity {
        certificate,
        key: key.serialize_pem(),
    }
}

pub(crate) const YEARS: Range<i32> = 2020..4000;

/// Writes the certificate files of a server, and returns the arguments that name them.
fn settings(folder: &Path, server: &Identity, clients: Option<&Authority>) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut add = |setting: &str, text: &str| {
        let path = folder.join(setting);
        write(&path, text).expect("a file");
        arguments.push(format!("--{setting}={}", path.display()));
    };
    add("tls-cert", &server.certificate);
    add("tls-key", &server.key);
    if let Some(clients) = clients {
        add("client-ca", &clients.pem());
    }
    arguments
}

fn start(arguments: &[String]) -> Server {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    Server::start(&folder_with(ALLOWS), &arguments)
}

/// Asks for a decision as a client that trusts the CA `authority`.
fn decide(server: &Server, authority: &Authority, own: Option<&Identity>) -> io::Result<Answer> {
    decide_with(server, authority, own, &[])
}

fn decide_with(
    server: &Server,
    authority: &Authority,
    own: Option<&Identity>,
    headers: &[(&str, &str)],
) -> io::Result<Answer> {
    let mut stream = open(server, &client(authority, own));
    exchange(
        &mut stream,
        &message("POST", "/v1/data/app/allow", headers, EMPTY.as_bytes()),
    )
}

/// Returns the TLS settings of a client. Connections that share them can resume a session.
fn client(authority: &Authority, own: Option<&Identity>) -> Arc<ClientConfig> {
    client_by(default_provider(), authority, own)
}

fn client_by(
    provider: CryptoProvider,
    authority: &Authority,
    own: Option<&Identity>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.der().clone()).expect("a CA");
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
    Arc::new(match own {
        None => builder.with_no_client_auth(),
        Some(own) => {
            let certificate =
                CertificateDer::from_pem_slice(own.certificate.as_bytes()).expect("a certificate");
            let key = PrivateKeyDer::from_pem_slice(own.key.as_bytes()).expect("a key");
            builder
                .with_client_auth_cert(vec![certificate], key)
                .expect("an identity")
        }
    })
}

fn open(server: &Server, client: &Arc<ClientConfig>) -> StreamOwned<ClientConnection, TcpStream> {
    let name = "127.0.0.1".try_into().expect("a name");
    let connection = ClientConnection::new(Arc::clone(client), name).expect("a client");
    StreamOwned::new(connection, connect(server.address))
}

fn permitted(answer: io::Result<Answer>) -> bool {
    answer.is_ok_and(|answer| answer.status == 200 && answer.body.contains("\"result\":true"))
}

#[test]
fn decisions_over_tls() {
    let authority = authority();
    let server = start(&settings(
        &folder(),
        &identity(&authority, ServerAuth, YEARS),
        None,
    ));
    assert!(server.log().contains("https://"));
    assert!(permitted(decide(&server, &authority, None)));
    // A connection without TLS gets no HTTP response, and the admin listener still works
    // without TLS.
    let live = message("GET", "/health", &[], b"");
    let plain = {
        let mut stream = server.connect();
        let _ = io::Write::write_all(&mut stream, &live);
        let mut bytes = Vec::new();
        let _ = io::Read::read_to_end(&mut stream, &mut bytes);
        bytes
    };
    assert!(!plain.starts_with(b"HTTP/"));
    assert_eq!(server.ask(server.admin, "GET", "/health", &[]).status, 200);
}

#[test]
fn only_a_client_with_a_certificate_of_the_ca_is_answered() {
    let (servers, clients, others) = (authority(), authority(), authority());
    let server = start(&settings(
        &folder(),
        &identity(&servers, ServerAuth, YEARS),
        Some(&clients),
    ));
    let good = identity(&clients, ClientAuth, YEARS);
    assert!(permitted(decide(&server, &servers, Some(&good))));
    for (name, bad) in [
        ("none", None),
        ("another CA", Some(identity(&others, ClientAuth, YEARS))),
        (
            "the CA of the server",
            Some(identity(&servers, ClientAuth, YEARS)),
        ),
        ("expired", Some(identity(&clients, ClientAuth, 2020..2021))),
        (
            "not yet valid",
            Some(identity(&clients, ClientAuth, 3999..4000)),
        ),
        ("for servers", Some(identity(&clients, ServerAuth, YEARS))),
        (
            "without a use",
            Some(sign(&clients, CertificateParams::default())),
        ),
    ] {
        assert!(decide(&server, &servers, bad.as_ref()).is_err(), "{name}");
    }
    until("the count", || {
        (server.metric("rego_failed_tls_handshakes_total") == 7).then_some(())
    });
    assert_eq!(server.metric("rego_decisions_total{result=\"defined\"}"), 1);
    assert!(permitted(decide(&server, &servers, Some(&good))));
}

/// Either a certificate or a token is enough, but if one is invalid, the other doesn't make
/// up for it.
#[test]
fn a_certificate_or_a_token() {
    let (servers, clients, others) = (authority(), authority(), authority());
    let folder = folder();
    let token = "0123456789abcdef0123456789abcdef";
    write(folder.join("tokens"), format!("app {token}")).expect("a file");
    let mut arguments = settings(
        &folder,
        &identity(&servers, ServerAuth, YEARS),
        Some(&clients),
    );
    arguments.push(format!("--tokens={}", folder.join("tokens").display()));
    arguments.extend(OPA_LOG.map(str::to_owned));
    let server = start(&arguments);
    let mut params = CertificateParams::new(Vec::new()).expect("parameters");
    params.extended_key_usages = vec![ClientAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, "app \"1\"\nx");
    let (good, bad) = (sign(&clients, params), identity(&others, ClientAuth, YEARS));
    let (right, wrong) = (format!("Bearer {token}"), format!("Bearer {token}0"));
    let ask = |own, token: Option<&str>| {
        let headers: Vec<_> = token
            .iter()
            .map(|token| ("Authorization", *token))
            .collect();
        decide_with(&server, &servers, own, &headers)
    };
    assert!(permitted(ask(Some(&good), None)));
    assert!(permitted(ask(None, Some(&right))));
    assert!(permitted(ask(Some(&good), Some(&right))));
    assert_eq!(ask(None, None).expect("an answer").status, 401);
    assert_eq!(
        ask(Some(&good), Some(&wrong)).expect("an answer").status,
        401
    );
    assert!(ask(Some(&bad), Some(&right)).is_err());
    let lines = server.decisions(3);
    assert!(lines.iter().any(|line| line.contains("CN=")), "{lines:?}");
    assert!(
        lines.iter().any(|line| line.contains("\"app\"")),
        "{lines:?}"
    );
}

/// The handshake identifies the client before it sends any request.
#[test]
fn a_client_with_a_certificate_keeps_its_place() {
    let (servers, clients) = (authority(), authority());
    let mut arguments = settings(
        &folder(),
        &identity(&servers, ServerAuth, YEARS),
        Some(&clients),
    );
    arguments.push("--connections=4".into());
    let settings = client(&servers, Some(&identity(&clients, ClientAuth, YEARS)));
    // Nothing shows when the server has processed the end of the handshake, so the test
    // tries again with a longer wait.
    let keeps = |milliseconds: u64| {
        let server = start(&arguments);
        let mut known = open(&server, &settings);
        while known.conn.is_handshaking() {
            known
                .conn
                .complete_io(&mut known.sock)
                .expect("a handshake");
        }
        std::thread::sleep(Duration::from_millis(milliseconds));
        let _others: Vec<TcpStream> = (0..10).map(|_| connect(server.address)).collect();
        server.wait_for_log("too many connections are open");
        let entry = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
        exchange(&mut known, &entry).is_ok_and(|answer| answer.status == 200)
    };
    assert!([200, 2000, 10_000].into_iter().any(keeps));
}

/// A connection or a TLS session can outlast the certificate that it was opened with.
#[test]
fn a_certificate_that_ends_ends_its_connection() {
    let (servers, clients) = (authority(), authority());
    let server = start(&settings(
        &folder(),
        &identity(&servers, ServerAuth, YEARS),
        Some(&clients),
    ));
    let decision = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    // Tries again with a longer validity if the certificate expired before both connections
    // were open.
    let opened = [4, 16, 64].into_iter().find_map(|seconds| {
        let mut params = CertificateParams::new(Vec::new()).expect("parameters");
        params.extended_key_usages = vec![ClientAuth];
        let end = SystemTime::now() + Duration::from_secs(seconds);
        params.not_after = end.into();
        let client = client(&servers, Some(&sign(&clients, params)));
        let mut both = [open(&server, &client), open(&server, &client)];
        let are_in = both
            .iter_mut()
            .all(|one| exchange(one, &decision).is_ok_and(|answer| answer.status == 200));
        are_in.then_some((end, client, both))
    });
    let (end, client, [mut kept, mut idle]) = opened.expect("both in time");
    // Waits 2 more seconds, because the end of the certificate's validity has a precision
    // of whole seconds.
    std::thread::sleep(
        end.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_secs(2),
    );
    let answer = exchange(&mut kept, &decision).expect("an answer");
    assert_eq!(
        (answer.status, answer.header("connection")),
        (401, Some("close"))
    );
    // A path that needs no authentication can't keep the connection open either.
    let answer = exchange(&mut idle, &message("GET", "/health", &[], b"")).expect("an answer");
    assert_eq!(answer.status, 401);
    assert!(exchange(&mut open(&server, &client), &decision).is_err());
    server.wait_for_log("its certificate expired, or client-ca changed");
}

#[test]
fn a_new_client_ca_ends_the_connections_of_the_old_one() {
    let (servers, old, new, other) = (authority(), authority(), authority(), authority());
    let folder = folder();
    let certificate = identity(&servers, ServerAuth, YEARS);
    let arguments = settings(&folder, &certificate, Some(&old));
    let file = folder.join("client-ca");
    write(&file, old.pem() + &other.pem()).expect("a file");
    let server = start(&arguments);
    let client = client(&servers, Some(&identity(&old, ClientAuth, YEARS)));
    let decision = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    let mut kept = open(&server, &client);
    assert!(permitted(exchange(&mut kept, &decision)));
    // The same CAs in another order aren't a change.
    write(&file, other.pem() + &old.pem()).expect("a file");
    assert_eq!(server.reload().status, 200);
    assert!(permitted(exchange(&mut kept, &decision)));
    // If one of the CAs is removed, certificates must be checked again, so existing
    // connections are refused.
    settings(&folder, &certificate, Some(&old));
    assert_eq!(server.reload().status, 200);
    let answer = exchange(&mut kept, &decision).expect("an answer");
    assert_eq!(answer.status, 401);
    let mut kept = open(&server, &client);
    assert!(permitted(exchange(&mut kept, &decision)));
    // The same CA stays valid, whether the server's certificate changes or not.
    for certificate in [&certificate, &identity(&servers, ServerAuth, YEARS)] {
        settings(&folder, certificate, Some(&old));
        assert_eq!(server.reload().status, 200);
        assert!(permitted(exchange(&mut kept, &decision)));
    }
    // An invalid server private key doesn't prevent the client CA from being reloaded.
    settings(&folder, &certificate, Some(&new));
    write(folder.join("tls-key"), "none").expect("a file");
    let answer = server.reload();
    assert_eq!(answer.status, 500);
    assert!(
        answer.body.contains("server_certificate: reload failed")
            && answer.body.contains("client_ca: loaded 1")
    );
    assert_eq!(
        exchange(&mut kept, &decision).expect("an answer").status,
        401
    );
    assert!(exchange(&mut open(&server, &client), &decision).is_err());
    assert!(permitted(decide(
        &server,
        &servers,
        Some(&identity(&new, ClientAuth, YEARS))
    )));
}

/// With client certificates, a session is never resumed, because that would skip the check
/// of the certificate.
#[test]
fn a_session_is_resumed_only_without_client_certificates() {
    let (servers, clients) = (authority(), authority());
    let certificate = identity(&servers, ServerAuth, YEARS);
    let decision = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    let own = identity(&clients, ClientAuth, YEARS);
    for (ca, kind) in [
        (None, HandshakeKind::Resumed),
        (Some(&clients), HandshakeKind::Full),
    ] {
        let server = start(&settings(&folder(), &certificate, ca));
        let client = client(&servers, ca.map(|_| &own));
        assert!(permitted(exchange(&mut open(&server, &client), &decision)));
        let mut second = open(&server, &client);
        assert!(permitted(exchange(&mut second, &decision)));
        assert_eq!(second.conn.handshake_kind(), Some(kind));
    }
}

#[test]
fn a_reload_takes_new_certificates() {
    let (first, second) = (authority(), authority());
    let folder = folder();
    let server = start(&settings(
        &folder,
        &identity(&first, ServerAuth, YEARS),
        None,
    ));
    settings(&folder, &identity(&second, ServerAuth, YEARS), None);
    assert!(!permitted(decide(&server, &second, None)));
    assert_eq!(server.reload().status, 200);
    assert!(permitted(decide(&server, &second, None)));
    assert!(!permitted(decide(&server, &first, None)));
    // Opening a named pipe would block until something opens it for writing.
    let key = folder.join("tls-key");
    std::fs::remove_file(&key).expect("the file");
    let made = std::process::Command::new("mkfifo").arg(&key).status();
    assert!(made.expect("mkfifo").success());
    let answer = server.reload();
    assert_eq!(answer.status, 500);
    assert!(answer.body.contains("not a file"), "{}", answer.body);
    std::fs::remove_file(&key).expect("the pipe");
    // A key that doesn't match the certificate, and a file without a key.
    for key in [identity(&second, ServerAuth, YEARS).key, "none".into()] {
        write(folder.join("tls-key"), key).expect("a file");
        assert_eq!(server.reload().status, 500);
        assert!(permitted(decide(&server, &second, None)));
    }
}

#[test]
fn a_slow_handshake_ends_the_connection() {
    let authority = authority();
    let mut arguments = settings(&folder(), &identity(&authority, ServerAuth, YEARS), None);
    arguments.extend(["--header-timeout=1".into(), "--connections=1".into()]);
    let server = start(&arguments);
    let mut stream = server.connect();
    assert!(read_answer(&mut stream, false).is_err());
    until("the count", || {
        (server.metric("rego_failed_tls_handshakes_total") == 1).then_some(())
    });
    until("a free place", || {
        permitted(decide(&server, &authority, None)).then_some(())
    });
}

/// Whether the server is a FIPS build.
const IS_FIPS: bool = cfg!(feature = "fips-aws-lc");

/// Tests clients that offer only one group or one cipher suite. In a FIPS build, the
/// server answers only if the module approves that algorithm.
#[test]
fn what_fips_mode_does_not_approve_is_not_negotiated() {
    let authority = authority();
    let own = identity(&authority, ServerAuth, YEARS);
    let server = start(&settings(&folder(), &own, None));
    let groups = [
        (kx_group::X25519MLKEM768, true),
        (kx_group::SECP256R1, true),
        (kx_group::SECP384R1, true),
        (kx_group::X25519, false),
    ];
    let suites = [
        (suite::TLS13_AES_128_GCM_SHA256, true),
        (suite::TLS13_AES_256_GCM_SHA384, true),
        (suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, true),
        (suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, true),
        (suite::TLS13_CHACHA20_POLY1305_SHA256, false),
        (suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, false),
    ];
    let mut providers = Vec::new();
    for (group, is_approved) in groups {
        let mut provider = default_provider();
        provider.kx_groups = vec![group];
        providers.push((format!("{group:?}"), provider, is_approved));
    }
    for (suite, is_approved) in suites {
        let mut provider = default_provider();
        provider.cipher_suites = vec![suite];
        providers.push((format!("{suite:?}"), provider, is_approved));
    }
    for (name, provider, is_approved) in providers {
        let mut stream = open(&server, &client_by(provider, &authority, None));
        let asked = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
        let answer = exchange(&mut stream, &asked);
        assert_eq!(permitted(answer), is_approved || !IS_FIPS, "{name}");
    }
}

/// Returns whether the program `openssl` has the option `-no_ems`, which turns off the
/// extended master secret. OpenSSL 3.0 doesn't have it. Panics in a FIPS build without
/// the option, because the test would then not cover the refusal.
fn can_leave_out_the_extended_master_secret() -> bool {
    let help = std::process::Command::new("openssl")
        .args(["s_client", "-help"])
        .output();
    let help = help.expect("the program `openssl`");
    let can = [help.stdout, help.stderr]
        .iter()
        .any(|text| String::from_utf8_lossy(text).contains("-no_ems"));
    assert!(
        can || !IS_FIPS,
        "this test needs a later version of OpenSSL, such as 3.5"
    );
    can
}

/// Uses `openssl` as the client, because rustls always offers the extended master secret.
#[test]
fn tls_1_2_without_the_extended_master_secret() {
    let authority = authority();
    let own = identity(&authority, ServerAuth, YEARS);
    let server = start(&settings(&folder(), &own, None));
    for (more, is_approved) in [(None, true), (Some("-no_ems"), false)] {
        if more.is_some() && !can_leave_out_the_extended_master_secret() {
            continue;
        }
        let to = server.address.to_string();
        let done = std::process::Command::new("openssl")
            .args(["s_client", "-connect", &to, "-tls1_2"])
            .args(more)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the program `openssl`, version 3 or later");
        assert_eq!(done.status.success(), is_approved || !IS_FIPS, "{more:?}");
    }
}

/// The log and the details of `/health` mention FIPS in a FIPS build, and don't in other
/// builds.
#[test]
fn a_fips_build_says_so() {
    let mut server = start(&["--metrics-listen=127.0.0.1:0".into()]);
    let monitoring = server.logged_address("listening for metrics");
    assert_eq!(server.log().contains("FIPS module"), IS_FIPS);
    let health = server.ask(monitoring, "GET", "/health", &[]);
    assert_eq!(health.body.contains("\"fips\":true"), IS_FIPS);
}
