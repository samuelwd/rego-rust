//! Listening on Unix sockets.

use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::support::{ALLOWED, ALLOWS, EMPTY, Server, exchange, folder_with, message, run};

fn is_permitted(path: &Path) -> bool {
    let mut stream = UnixStream::connect(path).expect("a connection");
    let message = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    exchange(&mut stream, &message).expect("an answer").body == ALLOWED
}

/// Creates a folder with a short path. The path of the build folder can be too
/// long for a socket.
fn short_folder(name: &str) -> PathBuf {
    let folder =
        std::env::temp_dir().join(format!("rego-rust-server-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    folder
}

#[test]
fn decisions_over_a_unix_socket() {
    let policies = folder_with(ALLOWS);
    let folder = short_folder("one");
    let path = folder.join("opa");
    let listen = format!("unix:{}", path.display());
    let settings = [
        ("REGO_SERVER_POLICIES", policies.to_str().expect("a name")),
        ("REGO_SERVER_LISTEN", &listen),
        ("REGO_SERVER_SOCKET_MODE", "660"),
    ];
    // Leaves a socket file, as a server that didn't shut down properly would.
    drop(UnixListener::bind(&path).expect("a socket"));
    let mut server = Server::start_by_environment(&settings);
    let file = path.symlink_metadata().expect("the socket");
    assert!(file.file_type().is_socket());
    assert_eq!(file.mode() & 0o777, 0o660);
    assert_eq!(std::fs::read_dir(&folder).expect("a folder").count(), 1);
    assert!(is_permitted(&path));
    let asks = |what: &str| {
        let check = run(&["--health-check", what, "--listen", &listen], &[]);
        check.status.code()
    };
    let check = || (asks("live"), asks("ready"));
    assert_eq!(check(), (Some(0), Some(0)));
    // A second server can't take the socket of a running one.
    let second = run(&[], &settings);
    assert_eq!(second.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&second.stderr).contains("can't listen on unix:"));
    assert!(is_permitted(&path));
    server.signal("TERM");
    assert!(server.end().success());
    assert!(!path.exists());
    assert_eq!(check(), (Some(1), Some(1)));
    // A file that isn't a socket isn't replaced either.
    std::fs::write(&path, "text").expect("a file");
    assert_eq!(run(&[], &settings).status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&path).expect("the file"), "text");
    std::fs::remove_dir_all(&folder).expect("the folder");
}

/// The two sockets have separate modes, so clients that may ask for decisions
/// don't get access to the admin socket.
#[test]
fn the_admin_socket_has_a_mode_of_its_own() {
    let policies = folder_with(ALLOWS);
    let folder = short_folder("two");
    let (listen, admin) = (folder.join("opa"), folder.join("admin"));
    let (listen_at, admin_at) = (
        format!("unix:{}", listen.display()),
        format!("unix:{}", admin.display()),
    );
    let settings = [
        ("REGO_SERVER_POLICIES", policies.to_str().expect("a name")),
        ("REGO_SERVER_LISTEN", listen_at.as_str()),
        ("REGO_SERVER_ADMIN_LISTEN", admin_at.as_str()),
        ("REGO_SERVER_SOCKET_MODE", "666"),
    ];
    for (more, expected) in [
        (None, 0o600),
        (Some(("REGO_SERVER_ADMIN_SOCKET_MODE", "660")), 0o660),
    ] {
        let settings: Vec<_> = settings.into_iter().chain(more).collect();
        let mut server = Server::start_by_environment(&settings);
        server.wait_for_log("listening for admin");
        let mode = |path: &Path| path.metadata().expect("the socket").mode() & 0o777;
        assert_eq!((mode(&listen), mode(&admin)), (0o666, expected));
        // On a Unix socket, any host name is accepted, because browsers can't
        // reach the socket.
        let mut stream = UnixStream::connect(&admin).expect("a connection");
        let message = b"GET /health HTTP/1.1\r\nHost: opa.example\r\n\r\n";
        assert_eq!(
            exchange(&mut stream, message).expect("an answer").status,
            200
        );
        server.signal("TERM");
        assert!(server.end().success());
    }
    std::fs::remove_dir_all(&folder).expect("the folder");
}

#[test]
fn a_socket_in_use_is_not_replaced() {
    let policies = folder_with(ALLOWS);
    let folder = short_folder("three");
    let path = folder.join("other");
    // This datagram socket belongs to another program, and refuses stream
    // connections.
    let other = UnixDatagram::bind(&path).expect("a socket");
    let listen = format!("unix:{}", path.display());
    let start = || {
        run(
            &[
                "--policies",
                policies.to_str().expect("a name"),
                "--listen",
                &listen,
            ],
            &[],
        )
    };
    let output = start();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("may be in use"),
        "{output:?}"
    );
    let sender = UnixDatagram::unbound().expect("a socket");
    sender.send_to(b"x", &path).expect("it still has its path");
    drop(other);
    std::fs::remove_dir_all(&folder).expect("the folder");
}
