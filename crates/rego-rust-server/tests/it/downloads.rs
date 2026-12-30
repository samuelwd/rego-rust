//! Bundles that are downloaded from a bundle service.

use std::fs::write;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use crate::signing::{Files, Signer, archive};
use crate::support::{ALLOWED, DENIED, EMPTY, Server, folder, folder_with, run, until};
use crate::tls::{Authority, Identity, YEARS, authority, identity};

/// A response of the service: a head without its final empty line, and a body.
#[derive(Clone, Default)]
pub struct Reply {
    head: String,
    body: Vec<u8>,
    /// Whether the connection stays open after the body is sent.
    hangs: bool,
}

impl Reply {
    pub fn status(status: &str) -> Self {
        Reply {
            head: format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n"),
            ..Reply::default()
        }
    }

    pub fn same() -> Self {
        Reply::status("304 Not Modified")
    }

    /// Returns a response with a body and its `ETag`.
    pub fn of(body: Vec<u8>, tag: &str) -> Self {
        let length = body.len();
        Reply {
            head: format!("HTTP/1.1 200 OK\r\nETag: \"{tag}\"\r\nContent-Length: {length}\r\n"),
            body,
            hangs: false,
        }
    }

    pub fn bundle(files: &Files<'_>, tag: &str) -> Self {
        Reply::of(archive(files), tag)
    }
}

pub fn with_wrong_checksum(mut archive: Vec<u8>) -> Vec<u8> {
    let at = archive.len() - 8;
    archive[at] ^= 1;
    archive
}

/// An HTTP server that answers each request for a bundle with the current reply.
pub struct Service {
    pub address: SocketAddr,
    reply: Arc<Mutex<Reply>>,
    requests: Arc<Mutex<Vec<String>>>,
    pub statuses: Arc<Mutex<Statuses>>,
}

/// The status requests that were received, and whether to refuse new ones.
#[derive(Default)]
pub struct Statuses {
    pub requests: Vec<(String, String)>,
    pub is_refused: bool,
}

impl Service {
    pub fn start(reply: Reply) -> Self {
        Self::start_with(reply, None)
    }

    pub fn start_with(reply: Reply, tls: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let service = Service {
            address: listener.local_addr().expect("its address"),
            reply: Arc::new(Mutex::new(reply)),
            requests: Arc::default(),
            statuses: Arc::default(),
        };
        let statuses = Arc::clone(&service.statuses);
        let (reply, requests) = (Arc::clone(&service.reply), Arc::clone(&service.requests));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream: TcpStream = stream.expect("a connection");
                match &tls {
                    None => serve(stream, &reply, &requests, &statuses),
                    Some(config) => {
                        let tls = ServerConnection::new(Arc::clone(config)).expect("a server");
                        serve(StreamOwned::new(tls, stream), &reply, &requests, &statuses);
                    }
                }
            }
        });
        service
    }

    pub fn sends(&self, reply: Reply) {
        *self.reply.lock().expect("the reply") = reply;
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("the requests").clone()
    }

    pub fn url(&self) -> String {
        format!("http://{}/bundles/", self.address)
    }
}

/// Answers one request. Write errors are ignored, because the client may have
/// disconnected.
fn serve(
    mut stream: impl Read + Write,
    reply: &Mutex<Reply>,
    requests: &Mutex<Vec<String>>,
    statuses: &Mutex<Statuses>,
) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if stream.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).expect("text").to_ascii_lowercase();
    if head.starts_with("post ") {
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "));
        let length = length.expect("a length").parse().expect("a number");
        let mut body = vec![0; length];
        stream.read_exact(&mut body).expect("a body");
        let mut statuses = statuses.lock().expect("the statuses");
        let status = if statuses.is_refused {
            "500 No"
        } else {
            "204 No Content"
        };
        let _ = stream.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes());
        let _ = stream.flush();
        statuses
            .requests
            .push((head, String::from_utf8(body).expect("text")));
        return;
    }
    let reply = reply.lock().expect("the reply").clone();
    let _ = stream.write_all(format!("{}\r\n", reply.head).as_bytes());
    let _ = stream.write_all(&reply.body);
    let _ = stream.flush();
    requests.lock().expect("the requests").push(head);
    if reply.hangs {
        // Waits until the client disconnects.
        let _ = stream.read(&mut [0]);
    }
}

/// Returns the files of a bundle with the rule `allow := <value>`.
pub fn bundle(value: &str) -> Files<'static> {
    Files::from([
        (".manifest", r#"{"roots":["app","list"]}"#.into()),
        ("app/p.rego", format!("package app\nallow := {value}\n")),
        ("list/data.json", format!("[{value}]")),
    ])
}

pub fn start(service: &Service, more: &[&str]) -> Server {
    let url = service.url();
    let mut all = vec![
        "--bundle-service",
        &url,
        "--bundle-download",
        "app=app.tar.gz",
    ];
    all.extend(more);
    Server::start(&folder(), &all)
}

/// Makes the server check for a new bundle, and waits until it has sent the
/// request.
pub fn look(server: &Server, service: &Service) {
    let before = service.requests().len();
    assert_eq!(server.reload().status, 200);
    until("a request for the bundle", || {
        (service.requests().len() > before).then_some(())
    });
}

const FAILED: &str = "rego_bundle_failed_downloads_total{bundle=\"app\"}";
const ACTIVE: &str = "rego_bundle_active{bundle=\"app\"}";

#[test]
fn without_the_bundle_nothing_is_decided() {
    let service = Service::start(Reply::status("404 Not Found"));
    let policy = "package app\nother := true\n";
    let url = service.url();
    let settings = [
        "--bundle-service",
        &url,
        "--bundle-download",
        "app=app.tar.gz",
        "--query-api=on",
    ];
    let server = Server::start(&folder_with("package other\nallow := true\n"), &settings);
    server.wait_for_log("status 404");
    // A missing bundle is no reason to restart the server.
    let check = |what: &str| {
        let admin = server.admin.to_string();
        let check = run(&["--health-check", what, "--admin-listen", &admin], &[]);
        check.status.code()
    };
    assert_eq!((check("live"), check("ready")), (Some(0), Some(1)));
    for path in [
        "/v1/data/app/allow",
        "/v1/data/other/allow",
        "/v1/data",
        "/health",
    ] {
        let answer = server.get(path);
        assert_eq!(answer.status, 503, "{path}");
        assert_eq!(answer.header("retry-after"), Some("1"));
        assert!(!answer.body.contains("result"), "{}", answer.body);
    }
    assert_eq!(server.post("/", &[], b"{}").status, 503);
    assert_eq!(
        server
            .post("/v1/query", &[], b"{\"query\":\"x = 1\"}")
            .status,
        503
    );
    let health = server.ask(server.admin, "GET", "/health", &[]);
    assert_eq!(health.status, 503);
    let want = "\"bundles\":{\"app\":{\"active\":false,\"last_download\":\"failed\"";
    assert!(health.body.contains(want), "{}", health.body);
    assert_eq!(server.metric(ACTIVE), 0);

    service.sends(Reply::bundle(&bundle("true"), "1"));
    until("the bundle", || {
        (server.get("/health").status == 200).then_some(())
    });
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
    assert_eq!(server.ask(server.admin, "GET", "/health", &[]).status, 200);
    assert_eq!(server.metric(ACTIVE), 1);
    server.wait_for_log("can be downloaded again");

    // A policy file whose package is below a root of the bundle prevents the
    // bundle from being used.
    drop(server);
    let server = Server::start(&folder_with(policy), &settings);
    server.wait_for_log("below a root of this bundle");
    assert_eq!(server.decide(EMPTY).status, 503);
}

/// After each failure the server waits twice as long, up to the download
/// interval, instead of asking a broken service every second.
#[test]
fn each_failure_doubles_the_wait() {
    let service = Service::start(Reply::status("500 Internal Server Error"));
    let _server = start(&service, &[]);
    let wait_for = |count: usize| {
        until("the requests", || {
            (service.requests().len() >= count).then_some(Instant::now())
        })
    };
    // The waits are 1, 2, and 4 seconds. The test may notice the first request
    // late, so it accepts half a second less.
    let first = wait_for(1);
    let time = wait_for(4) - first;
    assert!(time > Duration::from_millis(6500), "{time:?}");
}

#[test]
fn a_policy_for_access_waits_for_the_bundle_too() {
    let service = Service::start(Reply::status("500 Internal Server Error"));
    let policy = "package system.authz\nallow if not data.list.closed\n";
    let url = service.url();
    let server = Server::start(
        &folder_with(policy),
        &[
            "--authorization=basic",
            "--bundle-service",
            &url,
            "--bundle-download=app=x",
        ],
    );
    server.wait_for_log("status 500");
    assert_eq!(server.change("PUT", "/v1/data/x", "1").status, 503);
    assert_eq!(server.get("/health").status, 503);
    assert_eq!(server.ask(server.admin, "GET", "/health", &[]).status, 503);
    service.sends(Reply::bundle(&bundle("true"), "1"));
    until("the bundle", || {
        (server.get("/health").status == 200).then_some(())
    });
    assert_eq!(server.change("PUT", "/v1/data/x", "1").status, 204);
}

#[test]
fn a_new_bundle_takes_the_place_of_the_old_one() {
    let service = Service::start(Reply::bundle(&bundle("true"), "1"));
    let token = folder().join("token");
    write(&token, "secret-of-this-server\n").expect("a file");
    let token = token.to_str().expect("a name");
    let server = start(&service, &["--bundle-token", token]);
    until("the bundle", || {
        (server.decide(EMPTY).body == ALLOWED).then_some(())
    });
    let first = &service.requests()[0];
    for line in [
        "get /bundles/app.tar.gz http/1.1\r\n",
        "\r\nauthorization: bearer secret-of-this-server\r\n",
        "\r\naccept-encoding: identity\r\n",
        &format!("\r\nhost: {}\r\n", service.address),
    ] {
        assert!(first.contains(line), "{line}: {first}");
    }
    assert!(!first.contains("if-none-match"), "{first}");

    // Changes by clients stay, except where the new bundle has its own data.
    assert_eq!(server.change("PUT", "/v1/data/mine", "1").status, 204);
    assert_eq!(
        server.change("PUT", "/v1/data/more", "{\"x\":1}").status,
        204
    );
    assert_eq!(server.change("PUT", "/v1/data/list/0", "1").status, 400);
    let mut second = bundle("false");
    second.insert(
        ".manifest",
        r#"{"roots":["app","more"],"revision":"r2"}"#.into(),
    );
    second.remove("list/data.json");
    second.insert("more/data.json", r#"{"y":2}"#.into());
    service.sends(Reply::bundle(&second, "2"));
    look(&server, &service);
    until("the new bundle", || {
        (server.decide(EMPTY).body == DENIED).then_some(())
    });
    assert_eq!(
        server.get("/v1/data").body,
        "{\"result\":{\"app\":{\"allow\":false},\"mine\":1,\"more\":{\"y\":2}}}\n"
    );
    server.wait_for_log("r2");
    assert!(!server.log().contains("secret"));
    let last = service.requests().pop().expect("a request");
    assert!(last.contains("\r\nif-none-match: \"1\"\r\n"), "{last}");

    // Status 304 isn't a failure, and reloading the policies keeps the downloaded
    // bundle.
    service.sends(Reply {
        head: "HTTP/1.1 304 Not Modified\r\n".into(),
        ..Reply::default()
    });
    look(&server, &service);
    look(&server, &service);
    assert_eq!(server.metric(FAILED), 0);
    assert_eq!(server.decide(EMPTY).body, DENIED);
    assert_eq!(server.get("/v1/data/mine").body, "{\"result\":1}\n");
}

#[test]
fn a_bad_answer_leaves_the_bundle_in_use() {
    let service = Service::start(Reply::bundle(&bundle("true"), "1"));
    let server = start(
        &service,
        &[
            "--bundle-timeout=1",
            "--bundle-download-bytes=2000",
            "--log-policy-errors",
        ],
    );
    until("the bundle", || {
        (server.decide(EMPTY).body == ALLOWED).then_some(())
    });
    let good = archive(&bundle("false"));
    let with = |name, text: &str| {
        let mut files = bundle("false");
        files.insert(name, text.into());
        Reply::bundle(&files, "2")
    };
    let elsewhere = Service::start(Reply::bundle(&bundle("false"), "2"));
    let redirect = format!("302 Found\r\nLocation: {}app.tar.gz", elsewhere.url());
    let endless = Reply {
        head: "HTTP/1.1 200 OK\r\n".into(),
        body: vec![0; 10_000],
        hangs: true,
    };
    let slow = Reply {
        hangs: true,
        head: format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", good.len()),
        body: good[..good.len() - 1].to_vec(),
    };
    let cut = Reply {
        hangs: false,
        ..slow.clone()
    };
    for (reply, reason) in [
        (Reply::status("404 Not Found"), "status 404"),
        (Reply::status(&redirect), "no redirect is followed"),
        (Reply::status("204 No Content"), "status 204"),
        (Reply::of(Vec::new(), "2"), "app"),
        (Reply::of(b"<html>".to_vec(), "2"), "app"),
        (Reply::of(good[..good.len() / 2].to_vec(), "2"), "app"),
        (
            Reply::of(with_wrong_checksum(good.clone()), "2"),
            "checksum",
        ),
        (
            Reply::of(vec![0; 2001], "2"),
            "over the limit of 2000 bytes",
        ),
        (endless, "over the limit of 2000 bytes"),
        (slow, "no answer within 1 seconds"),
        (cut, "the connection failed"),
        (Reply::default(), "the connection failed"),
        (
            with("app/p.rego", "package app\nallow :="),
            "rego_parse_error",
        ),
        (with("app/p.rego", "package other\nallow := false"), "root"),
        (with("other/data.json", "1"), "root"),
        (with("list/data.json", "{"), "data.json"),
        (with(".signatures.json", "{}"), "no bundle-verify-key"),
    ] {
        let failed = server.metric(FAILED);
        service.sends(reply);
        look(&server, &service);
        until(reason, || (server.metric(FAILED) > failed).then_some(()));
        until(reason, || {
            let log = server.log();
            let last = log.lines().rfind(|line| line.contains("ERROR"));
            last.is_some_and(|last| last.contains(reason)).then_some(())
        });
        assert_eq!(server.decide(EMPTY).body, ALLOWED, "{reason}");
        assert_eq!(server.get("/health").status, 200);
    }
    assert!(elsewhere.requests().is_empty());
    // The server still sends the `ETag` of the bundle in use.
    let last = service.requests().pop().expect("a request");
    assert!(last.contains("if-none-match: \"1\""), "{last}");
    service.sends(Reply::of(good, "2"));
    look(&server, &service);
    until("the new bundle", || {
        (server.decide(EMPTY).body == DENIED).then_some(())
    });
}

#[test]
fn a_downloaded_bundle_must_be_signed_if_there_is_a_key() {
    let (signer, other) = (Signer::new(), Signer::new());
    let key = folder().join("key.pem");
    write(&key, &signer.public).expect("a file");
    let setting = format!("main={}", key.display());
    let signed = |signer: &Signer, value: &str| {
        let mut files = bundle(value);
        files.insert(".signatures.json", signer.sign(&files, ""));
        files
    };
    let service = Service::start(Reply::bundle(&bundle("true"), "0"));
    let server = start(&service, &["--bundle-verify-key", &setting]);
    server.wait_for_log("isn't signed");
    assert_eq!(server.decide(EMPTY).status, 503);
    service.sends(Reply::bundle(&signed(&signer, "true"), "1"));
    until("the bundle", || {
        (server.decide(EMPTY).body == ALLOWED).then_some(())
    });

    let mut changed = signed(&signer, "true");
    changed.extend(bundle("false"));
    for (files, reason) in [
        (bundle("false"), "isn't signed"),
        (signed(&other, "false"), "isn't one of the key"),
        (changed, "isn't the file that was signed"),
    ] {
        service.sends(Reply::bundle(&files, "2"));
        let failed = server.metric(FAILED);
        look(&server, &service);
        until(reason, || (server.metric(FAILED) > failed).then_some(()));
        // The log line is written after the metric is increased.
        server.wait_for_log(reason);
        assert_eq!(server.decide(EMPTY).body, ALLOWED);
    }

    // After a change of the key, the bundle is requested without `If-None-Match`.
    write(&key, &other.public).expect("a file");
    service.sends(Reply::bundle(&signed(&other, "false"), "3"));
    look(&server, &service);
    until("the new bundle", || {
        (server.decide(EMPTY).body == DENIED).then_some(())
    });
    let last = service.requests().pop().expect("a request");
    assert!(!last.contains("if-none-match"), "{last}");
}

/// Returns the TLS settings of a service that requires a client certificate from
/// its CA.
fn service_config(own: &Identity, authority: &Authority) -> Arc<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.der().clone()).expect("a CA");
    let provider = Arc::new(default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    let certificate = CertificateDer::from_pem_slice(own.certificate.as_bytes());
    let key = PrivateKeyDer::from_pem_slice(own.key.as_bytes()).expect("a key");
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier.build().expect("a verifier"))
        .with_single_cert(vec![certificate.expect("a certificate")], key)
        .expect("an identity");
    Arc::new(config)
}

#[test]
fn the_service_is_checked_by_its_certificate() {
    let (authority, other) = (authority(), authority());
    let own = identity(&authority, ClientAuth, YEARS);
    let folder = folder();
    let file = |name: &str, text: &str| {
        let path = folder.join(name);
        write(&path, text).expect("a file");
        path.to_str().expect("a name").to_owned()
    };
    let (certificate, key) = (file("c.pem", &own.certificate), file("k.pem", &own.key));
    let ca = file("ca.pem", &other.pem());
    let config = service_config(&identity(&authority, ServerAuth, YEARS), &authority);
    let service = Service::start_with(Reply::bundle(&bundle("true"), "1"), Some(config));
    let url = service.url().replace("http:", "https:");
    let settings = [
        "--bundle-service",
        &url,
        "--bundle-download=app=app.tar.gz",
        "--bundle-ca",
        &ca,
        "--bundle-cert",
        &certificate,
        "--bundle-cert-key",
        &key,
    ];
    let server = Server::start(&crate::support::folder(), &settings);
    server.wait_for_log("the TLS handshake failed");
    std::thread::sleep(Duration::from_millis(100));
    assert!(service.requests().is_empty());
    // The certificate files are read again for each attempt.
    file("ca.pem", &authority.pem());
    until("the bundle", || {
        (server.decide(EMPTY).body == ALLOWED).then_some(())
    });
}

/// The status reports the bundle in use and the last failure.
#[test]
fn the_service_gets_the_status() {
    let service = Service::start(Reply::bundle(&bundle("true"), "1"));
    let token = folder().join("token");
    write(&token, "secret-of-bundles").expect("a file");
    let token = token.to_str().expect("a name").to_owned();
    let settings = [
        "--bundle-status",
        "--bundle-token",
        &token,
        "--audit-log=json",
    ];
    let server = start(&service, &settings);
    let last = |want: &str| {
        until(want, || {
            let statuses = service.statuses.lock().expect("the statuses");
            let (head, body) = statuses.requests.last()?;
            assert!(head.starts_with("post /bundles/status http/1.1"), "{head}");
            assert!(
                head.contains("authorization: bearer secret-of-bundles"),
                "{head}"
            );
            assert!(!body.contains("secret-of-bundles"), "{body}");
            body.contains(want).then(|| body.clone())
        })
    };
    let first = last("last_successful_activation");
    assert!(
        first.contains("\"name\":\"app\"") && !first.contains("code"),
        "{first}"
    );
    // Records in the audit log and status events have the same instance ID, so
    // they can be matched.
    let record = &server.decisions(1)[0];
    let instance = record.split("\"instance\":\"").nth(1).expect("an instance");
    let id = instance.split('"').next().expect("an ID");
    assert!(first.contains(&format!("\"id\":\"{id}\"")), "{first}");

    service.sends(Reply::status("404 Not Found"));
    look(&server, &service);
    let failed = last("\"message\":\"status 404\"");
    assert!(
        failed.contains("\"code\":\"bundle_error\"")
            && failed.contains("last_successful_activation")
    );
    assert_eq!(server.metric("rego_bundle_last_status_failed"), 0);

    // If the service refuses a status event, the server sends the status again,
    // as it is at that time.
    service.statuses.lock().expect("the statuses").is_refused = true;
    let mut files = bundle("false");
    files.insert(
        ".manifest",
        r#"{"roots":["app","list"],"revision":"r2"}"#.into(),
    );
    service.sends(Reply::bundle(&files, "2"));
    look(&server, &service);
    server.wait_for_log("the status can't be sent to the bundle service");
    assert_eq!(server.metric("rego_bundle_last_status_failed"), 1);
    assert!(server.decide(EMPTY).body.contains("\"result\":false"));
    service.statuses.lock().expect("the statuses").is_refused = false;
    server.wait_for_log("the status can be sent again");
    assert!(last("\"active_revision\":\"r2\"").find("code").is_none());
}
