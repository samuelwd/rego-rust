//! Reloading policies, tokens, and data while the server runs.

use std::fs::{Permissions, create_dir, remove_file, rename, set_permissions, write};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{
    ALLOWED, ALLOWS, DENIED, DENIES, EMPTY, Over, Server, exchange, folder, folder_with, message,
    until,
};

fn is_allowed(server: &Server) -> bool {
    let answer = server.decide(EMPTY);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert!(
        [ALLOWED, DENIED].contains(&answer.body.as_str()),
        "{}",
        answer.body
    );
    answer.body == ALLOWED
}

#[test]
fn the_endpoint_and_the_signal_reload() {
    let folder = folder_with(ALLOWS);
    let server = Server::start(&folder, &[]);
    assert!(is_allowed(&server));
    write(folder.join("a.rego"), DENIES).expect("a file");
    assert!(is_allowed(&server));
    let answer = server.reload();
    assert_eq!(
        (answer.status, answer.body.as_str()),
        (200, "policies: loaded policies=1 data_files=0 bundles=0\n")
    );
    assert!(!is_allowed(&server));
    write(folder.join("a.rego"), ALLOWS).expect("a file");
    server.signal("HUP");
    until("the new policy", || is_allowed(&server).then_some(()));
}

/// A web page in a browser on the same machine could otherwise send this
/// request to the loopback address.
#[test]
fn a_web_page_cannot_reload() {
    let server = Server::start(&folder_with(ALLOWS), &[]);
    assert_eq!(
        server
            .ask(
                server.admin,
                "POST",
                "/reload",
                &[("Origin", "https://example.com")]
            )
            .status,
        403
    );
}

#[test]
fn a_failed_reload_keeps_the_policies_and_is_reported() {
    let folder = folder_with(ALLOWS);
    let server = Server::start(&folder, &[]);
    let ready = |address| server.ask(address, "GET", "/health", &[]);
    assert!(ready(server.admin).body.contains("\"last_reload\":\"ok\""));
    let secret = "secret_name";
    let unknown = format!("package app\nallow if {secret}");
    for (number, broken) in [Some("package".to_owned()), Some(unknown), None]
        .into_iter()
        .enumerate()
    {
        match broken {
            Some(text) => write(folder.join("a.rego"), text).expect("a file"),
            None => {
                write(folder.join("a.rego"), ALLOWS).expect("a file");
                write(folder.join("b.json"), "{\"app\":{\"allow\":1").expect("a file");
            }
        }
        let answer = server.reload();
        assert_eq!(answer.status, 500);
        assert!(
            answer
                .body
                .starts_with("policies: reload failed, and what was in use stays: ")
                && !answer.body.contains(secret),
            "{}",
            answer.body
        );
        let reason = answer
            .body
            .split_once("stays: ")
            .expect("a reason")
            .1
            .trim();
        server.wait_for_log(&format!(
            "ERROR reload failed, and what was in use stays part=\"policies\" reason={reason:?}"
        ));
        assert!(!server.log().contains(secret));
        // The server still makes decisions, so it reports that it's ready.
        let answer = ready(server.admin);
        assert_eq!(answer.status, 200);
        assert!(
            answer
                .body
                .contains("\"last_reload\":\"failed\",\"last_reload_failed_at\":"),
            "{}",
            answer.body
        );
        // A client that can only ask for decisions isn't told that a new policy
        // may not be in effect yet.
        let answer = ready(server.address);
        assert_eq!((answer.status, answer.body.as_str()), (200, "{}\n"));
        assert!(is_allowed(&server));
        assert_eq!(
            server.metric("rego_failed_loads_total{part=\"policies\"}"),
            number as u64 + 1
        );
        assert_eq!(server.metric("rego_last_load_failed{part=\"policies\"}"), 1);
    }
    remove_file(folder.join("b.json")).expect("the file");
    write(folder.join("a.rego"), DENIES).expect("a file");
    assert_eq!(server.reload().status, 200);
    assert_eq!(server.metric("rego_last_load_failed{part=\"policies\"}"), 0);
    assert!(ready(server.admin).body.contains("\"last_reload\":\"ok\""));
    assert!(!is_allowed(&server));
}

/// Simulates a mounted Kubernetes volume, whose files are links through
/// `..data`. An update replaces that link with one to another folder.
#[test]
fn a_change_is_noticed_if_the_settings_ask_for_it() {
    let folder = folder();
    let publish = |version: &str, text: &str| {
        create_dir(folder.join(version)).expect("a folder");
        write(folder.join(version).join("a.rego"), text).expect("a file");
        let _ = remove_file(folder.join("..new"));
        symlink(version, folder.join("..new")).expect("a link");
        rename(folder.join("..new"), folder.join("..data")).expect("the link in place");
    };
    publish("..1", ALLOWS);
    symlink("..data/a.rego", folder.join("a.rego")).expect("a link");
    let server = Server::start(&folder, &["--watch-interval", "1"]);
    let still = Server::start(&folder, &[]);
    assert!(is_allowed(&server));
    publish("..2", DENIES);
    until("the new policy", || (!is_allowed(&server)).then_some(()));
    publish("..3", "package");
    until("the failure", || {
        (server.metric("rego_last_load_failed{part=\"policies\"}") == 1).then_some(())
    });
    assert!(!is_allowed(&server));
    publish("..4", ALLOWS);
    until("the next policy", || is_allowed(&server).then_some(()));
    // Without a change, the files are loaded again only after a failure.
    assert_eq!(server.metric("rego_last_load_failed{part=\"policies\"}"), 0);
    // The log line is written after the load.
    let loads = |server: &Server| server.log().matches("policies: loaded").count();
    until("the third load", || (loads(&server) >= 3).then_some(()));
    assert_eq!((loads(&server), loads(&still)), (3, 1));
}

/// The policies and the token file may be maintained by different people, so an
/// error in a policy must not delay the removal of a token.
#[test]
fn a_wrong_policy_does_not_keep_a_revoked_token() {
    let (stolen, good) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
    );
    let tokens = folder().join("tokens");
    write(&tokens, format!("stolen {stolen}\napp {good}")).expect("a file");
    let policies = folder_with(ALLOWS);
    let server = Server::start(&policies, &["--tokens", tokens.to_str().expect("a name")]);
    let status = |token: &str| {
        let authorization = format!("Bearer {token}");
        server
            .post(
                "/v1/data/app/allow",
                &[("Authorization", &authorization)],
                b"{}",
            )
            .status
    };
    assert_eq!((status(stolen), status(good)), (200, 200));
    write(&tokens, format!("app {good}")).expect("a file");
    write(policies.join("b.rego"), "x").expect("a file");
    let answer = server.reload();
    assert_eq!(answer.status, 500);
    assert!(
        answer
            .body
            .starts_with("tokens: loaded 1\npolicies: reload failed"),
        "{}",
        answer.body
    );
    assert_eq!((status(stolen), status(good)), (401, 200));
    let ready = server.ask(server.admin, "GET", "/health", &[]).body;
    let (tokens_state, policies_state) = ready.split_once("\"policies\"").expect("both parts");
    assert!(
        tokens_state.contains("\"tokens\"") && tokens_state.contains("\"last_reload\":\"ok\""),
        "{ready}"
    );
    assert!(
        policies_state.contains("\"last_reload\":\"failed\""),
        "{ready}"
    );
    let failed = |part: &str| server.metric(&format!("rego_last_load_failed{{part=\"{part}\"}}"));
    assert_eq!((failed("tokens"), failed("policies")), (0, 1));
    // An error in the token file doesn't prevent new policies from being loaded
    // either.
    remove_file(policies.join("b.rego")).expect("the file");
    write(policies.join("a.rego"), DENIES).expect("a file");
    write(&tokens, "app").expect("a file");
    let answer = server.reload();
    assert!(
        answer.status == 500 && answer.body.contains("policies: loaded"),
        "{}",
        answer.body
    );
    assert_eq!((status(stolen), status(good)), (401, 200));
    assert_eq!((failed("tokens"), failed("policies")), (1, 0));
}

/// Someone who can write a data file can't use constant changes to put off a
/// new policy forever.
#[test]
fn files_that_never_rest_are_loaded_too() {
    let policies = folder_with(ALLOWS);
    let note = folder().join("note.json");
    write(&note, "{}").expect("a file");
    let arguments = [
        "--watch-interval",
        "1",
        "--policy",
        note.to_str().expect("a name"),
    ];
    let server = Server::start(&policies, &arguments);
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _over = Over(&is_over);
        scope.spawn(|| {
            for round in 0.. {
                if is_over.load(Ordering::Relaxed) {
                    break;
                }
                // Names that start with a dot, and the modification time of a
                // folder, don't count as changes.
                write(policies.join(".note"), "").expect("a file");
                remove_file(policies.join(".note")).expect("the file");
                write(&note, format!("{{}}{}", " ".repeat(round % 97))).expect("a file");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        write(policies.join("a.rego"), DENIES).expect("a file");
        until("the new policy", || (!is_allowed(&server)).then_some(()));
        server.wait_for_log("the files keep changing");
    });
}

#[test]
fn a_dot_file_is_no_change() {
    let policies = folder_with(ALLOWS);
    let server = Server::start(&policies, &["--watch-interval", "1"]);
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _over = Over(&is_over);
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                write(policies.join(".note"), "").expect("a file");
                remove_file(policies.join(".note")).expect("the file");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        write(policies.join("a.rego"), DENIES).expect("a file");
        until("the new policy", || (!is_allowed(&server)).then_some(()));
    });
    // The new policy was loaded as soon as two checks in a row saw the same
    // files.
    assert!(!server.log().contains("keep changing"), "{}", server.log());
}

/// Files can be unreadable for a while, such as on a disconnected network
/// folder.
#[test]
fn a_failed_load_is_tried_again_without_a_change() {
    let policies = folder_with(ALLOWS);
    let server = Server::start(&policies, &["--watch-interval", "1"]);
    let root = policies.join("a.rego");
    write(&root, DENIES).expect("a file");
    // The mode of a file isn't part of the comparison, so changing it doesn't
    // count as a change.
    set_permissions(&root, Permissions::from_mode(0o000)).expect("a mode");
    until("the failure", || {
        server.log().contains("reload failed").then_some(())
    });
    set_permissions(&root, Permissions::from_mode(0o600)).expect("a mode");
    until("the new policy", || (!is_allowed(&server)).then_some(()));
}

/// Each request is answered with either the old or the new policies.
#[test]
fn no_request_fails_during_reloads() {
    let folder = folder_with(ALLOWS);
    let server = Server::start(&folder, &[]);
    let is_over = AtomicBool::new(false);
    let message = message("POST", "/v1/data/app/allow", &[], EMPTY.as_bytes());
    let ask = || {
        let mut stream = server.connect();
        let mut seen = [0, 0];
        while !is_over.load(Ordering::Relaxed) {
            let answer = exchange(&mut stream, &message).expect("an answer");
            assert_eq!(answer.status, 200);
            if answer.body == ALLOWED {
                seen[0] += 1;
            } else {
                assert_eq!(answer.body, DENIED);
                seen[1] += 1;
            }
        }
        seen
    };
    std::thread::scope(|scope| {
        let clients: Vec<_> = (0..4).map(|_| scope.spawn(ask)).collect();
        for round in 0..60 {
            let text = [ALLOWS, DENIES, "package"][round % 3];
            write(folder.join("a.rego"), text).expect("a file");
            assert_eq!(
                server.reload().status,
                if round % 3 == 2 { 500 } else { 200 }
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        is_over.store(true, Ordering::Relaxed);
        for client in clients {
            let seen = client.join().expect("no failed request");
            assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
        }
    });
}
