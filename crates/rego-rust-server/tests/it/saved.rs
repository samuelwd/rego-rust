//! Saved copies of downloaded bundles, which let a server start without the bundle
//! service.

use std::fs::{self, Permissions, hard_link, metadata, read, rename, set_permissions, write};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use crate::downloads::{Reply, Service, bundle, look, start, with_wrong_checksum};
use crate::signing::{Files, Signer, archive};
use crate::support::{ALLOWED, DENIED, EMPTY, Server, folder, folder_with, until};

const DOWN: &str = "500 Internal Server Error";
const IN_USE: &str = "rego_bundle_saved_copy_in_use{bundle=\"app\"}";
const SAVED_AT: &str = "rego_bundle_saved_copy_timestamp_seconds{bundle=\"app\"}";
const UNSAVED: &str = "rego_bundle_last_save_failed{bundle=\"app\"}";

fn persist(folder: &Path) -> String {
    format!("--bundle-persist={}", folder.display())
}

/// Waits until a decision has this result. Only the result is compared, because the
/// response also has a decision ID if there's an audit log.
fn wait_for(server: &Server, body: &str) {
    let result = body.trim_matches(['{', '}', '\n']);
    until("the bundle", || {
        (server.decide(EMPTY).body.contains(result)).then_some(())
    });
}

fn wait_for_file(file: &Path, bytes: &[u8]) {
    until("the copy", || {
        read(file).is_ok_and(|now| now == bytes).then_some(())
    });
}

/// Writes a copy with the same mode as the server does.
fn put(file: &Path, bytes: &[u8]) {
    let _ = fs::remove_file(file);
    write(file, bytes).expect("a file");
    set_permissions(file, Permissions::from_mode(0o600)).expect("its mode");
}

#[test]
fn a_start_without_the_service_uses_the_copy() {
    let mut first = bundle("true");
    first.insert(
        ".manifest",
        r#"{"roots":["app","list"],"revision":"r1"}"#.into(),
    );
    let service = Service::start(Reply::bundle(&first, "1"));
    // The server creates the folder if it doesn't exist.
    let saved = folder().join("a/b");
    let persist = persist(&saved);
    let file = saved.join("app.tar.gz");
    let server = start(&service, &[&persist]);
    wait_for(&server, ALLOWED);
    wait_for_file(&file, &archive(&first));
    assert_eq!(server.metric(IN_USE), 0);
    let mode = |path: &Path| metadata(path).expect("it's there").permissions().mode() & 0o777;
    assert_eq!((mode(&saved), mode(&file)), (0o700, 0o600));
    drop(server);

    service.sends(Reply::status(DOWN));
    let more = [
        &*persist,
        "--bundle-status",
        "--audit-log=json",
        "--audit-include=/decision",
    ];
    let server = start(&service, &more);
    wait_for(&server, ALLOWED);
    assert_eq!(server.get("/health").status, 200);
    server.wait_for_log("the saved copy of the bundle is in use");
    let at = metadata(&file).expect("the copy").modified().expect("time");
    let at = at.duration_since(std::time::UNIX_EPOCH).expect("a time");
    until("the metric", || (server.metric(IN_USE) == 1).then_some(()));
    assert_eq!(server.metric(SAVED_AT), at.as_secs());
    let health = server.ask(server.admin, "GET", "/health", &[]);
    let want = format!(",\"saved_copy_at\":{}}}", at.as_secs());
    assert!(
        health.body.contains("\"last_download\":\"failed\"") && health.body.contains(&want),
        "{}",
        health.body
    );
    until("the status with the copy", || {
        let statuses = service.statuses.lock().expect("the statuses");
        let last = &statuses.requests.last()?.1;
        (last.contains("\"saved_copy_at\":\"20") && last.contains("\"active_revision\":\"r1\""))
            .then_some(())
    });
    let has_copy = |line: &String| line.contains("\"saved:app\"");
    until("the record", || {
        server.decisions(1).iter().any(has_copy).then_some(())
    });

    // The service is available again.
    service.sends(Reply::bundle(&bundle("false"), "2"));
    look(&server, &service);
    wait_for(&server, DENIED);
    wait_for_file(&file, &archive(&bundle("false")));
    assert_eq!((server.metric(IN_USE), server.metric(SAVED_AT)), (0, 0));
    let health = server.ask(server.admin, "GET", "/health", &[]);
    assert!(!health.body.contains("saved_copy_at"), "{}", health.body);
}

#[test]
fn a_bundle_of_the_service_goes_before_the_copy() {
    let service = Service::start(Reply::bundle(&bundle("false"), "1"));
    let saved = folder();
    put(&saved.join("app.tar.gz"), &archive(&bundle("true")));
    let server = start(&service, &[&persist(&saved)]);
    until("a decision", || {
        let answer = server.decide(EMPTY);
        assert_ne!(answer.body, ALLOWED);
        (answer.body == DENIED).then_some(())
    });
    assert!(!server.log().contains("saved copy"), "{}", server.log());
}

#[test]
fn a_bundle_that_cannot_be_used_is_not_saved() {
    let service = Service::start(Reply::bundle(&bundle("true"), "1"));
    let saved = folder();
    let file = saved.join("app.tar.gz");
    let server = start(&service, &[&persist(&saved)]);
    wait_for_file(&file, &archive(&bundle("true")));
    let mut wrong = bundle("false");
    wrong.insert("app/p.rego", "package app\nallow :=".into());
    service.sends(Reply::bundle(&wrong, "2"));
    look(&server, &service);
    server.wait_for_log("what was in use stays");
    // The next usable bundle is saved, and the unusable one never is.
    service.sends(Reply::bundle(&bundle("false"), "3"));
    until("the next copy", || {
        let now = read(&file).expect("the copy");
        assert!(now != archive(&wrong));
        (now == archive(&bundle("false"))).then_some(())
    });
}

#[test]
fn a_copy_goes_through_all_that_a_download_goes_through() {
    let (signer, other) = (Signer::new(), Signer::new());
    let key = folder().join("key.pem");
    write(&key, &signer.public).expect("a file");
    let key = format!("--bundle-verify-key=main={}", key.display());
    let signed = |signer: &Signer, more: &str, files: &Files<'static>| {
        let mut files = files.clone();
        files.insert(".signatures.json", signer.sign(&files, more));
        archive(&files)
    };
    let own = bundle("true");
    let good = signed(&signer, "", &own);
    let mut changed = own.clone();
    changed.insert(".signatures.json", signer.sign(&own, ""));
    changed.insert("list/data.json", "[1]".into());
    let mut outside = own.clone();
    outside.insert("other/data.json", "1".into());
    let mut large = own.clone();
    large.insert(
        "app/large.rego",
        format!("package app\n#{}", "a".repeat(3000)),
    );
    let service = Service::start(Reply::status(DOWN));
    let policy = folder_with("package other\nallow := true\n");
    for (bytes, more, reason) in [
        (archive(&own), "", "isn't signed"),
        (signed(&other, "", &own), "", "isn't one of the key"),
        (archive(&changed), "", "isn't the file that was signed"),
        (signed(&signer, "\"exp\":1,", &own), "", "expired"),
        (signed(&signer, "\"scope\":\"x\",", &own), "", "scope"),
        (signed(&signer, "", &outside), "", "root"),
        (good[..good.len() / 2].to_vec(), "", "app"),
        (Vec::new(), "", "app"),
        (with_wrong_checksum(good.clone()), "", "checksum"),
        (
            good.clone(),
            "--bundle-download-bytes=100",
            "the limit of 100",
        ),
        (
            signed(&signer, "", &large),
            "--policy-bytes=2000",
            "2000 bytes",
        ),
        (good.clone(), "--data-bytes=1", "over the size limit"),
        (good.clone(), "", ""),
    ] {
        let saved = folder();
        put(&saved.join("app.tar.gz"), &bytes);
        let url = service.url();
        let persist = persist(&saved);
        let mut all = vec![
            "--bundle-service",
            &url,
            "--bundle-download=app=app.tar.gz",
            &persist,
            &key,
        ];
        all.extend((!more.is_empty()).then_some(more));
        let folder = if more.is_empty() { &policy } else { &folder() };
        let server = Server::start(folder, &all);
        if reason.is_empty() {
            wait_for(&server, ALLOWED);
            continue;
        }
        server.wait_for_log("the saved copy of the bundle can't be used");
        let log = server.log();
        let line = log.lines().find(|line| line.contains("can't be used"));
        let line = line.expect("the line");
        assert!(line.contains(reason), "{reason}: {line}");
        assert_eq!(server.decide(EMPTY).status, 503, "{reason}");
        assert_eq!(server.metric(IN_USE), 0);
        // The copy isn't changed, so that the reason can be investigated.
        assert_eq!(read(saved.join("app.tar.gz")).expect("the copy"), bytes);
    }
}

#[test]
fn a_copy_that_others_have_a_hand_in_is_refused() {
    let service = Service::start(Reply::status(DOWN));
    let good = archive(&bundle("true"));
    type Change = fn(&Path);
    let changes: [(Change, &str); 5] = [
        (
            |file| set_permissions(file, Permissions::from_mode(0o620)).expect("a mode"),
            "its group or others can write it",
        ),
        (
            |file| set_permissions(file, Permissions::from_mode(0o602)).expect("a mode"),
            "its group or others can write it",
        ),
        (
            |file| hard_link(file, file.with_extension("other")).expect("a link"),
            "it has another hard link",
        ),
        (
            |file| {
                let other = file.with_extension("other");
                rename(file, &other).expect("a new name");
                symlink(other, file).expect("a link");
            },
            "it isn't a regular file",
        ),
        (
            |file| {
                fs::remove_file(file).expect("no file");
                fs::create_dir(file).expect("a folder");
            },
            "it isn't a regular file",
        ),
    ];
    for (change, reason) in changes {
        let saved = folder();
        let file = saved.join("app.tar.gz");
        put(&file, &good);
        change(&file);
        let server = start(&service, &[&persist(&saved)]);
        server.wait_for_log(reason);
        assert_eq!(server.decide(EMPTY).status, 503, "{reason}");
    }
}

/// Anyone who can write to a folder without the sticky bit could put an old copy back
/// in place.
#[test]
fn a_folder_that_others_can_write_is_refused() {
    let good = archive(&bundle("true"));
    let warning = "can bring back an old one";
    for (mode, is_used, is_warned) in [
        (0o700, true, false),
        (0o755, true, false),
        (0o770, true, true),
        (0o1777, true, false),
        (0o777, false, false),
        (0o702, false, false),
    ] {
        let saved = folder();
        put(&saved.join("app.tar.gz"), &good);
        set_permissions(&saved, Permissions::from_mode(mode)).expect("a mode");
        let service = Service::start(Reply::status(DOWN));
        let server = start(&service, &[&persist(&saved)]);
        if is_used {
            wait_for(&server, ALLOWED);
        } else {
            server.wait_for_log("others can write to the folder");
            assert_eq!(server.decide(EMPTY).status, 503, "{mode:o}");
        }
        // The server doesn't write a copy to a refused folder either.
        service.sends(Reply::bundle(&bundle("false"), "2"));
        look(&server, &service);
        wait_for(&server, DENIED);
        if is_used {
            wait_for_file(&saved.join("app.tar.gz"), &archive(&bundle("false")));
        } else {
            server.wait_for_log("the bundle can't be saved");
            assert_eq!(read(saved.join("app.tar.gz")).expect("the copy"), good);
        }
        if is_warned {
            server.wait_for_log(warning);
        } else {
            assert!(!server.log().contains(warning), "{mode:o}");
        }
    }
}

#[test]
fn a_disk_that_cannot_be_written_stops_nothing() {
    let service = Service::start(Reply::bundle(&bundle("true"), "1"));
    // A file is at the path where the folder should be.
    let saved = folder().join("saved");
    write(&saved, "").expect("a file");
    let server = start(&service, &[&persist(&saved), "--bundle-interval=1"]);
    wait_for(&server, ALLOWED);
    server.wait_for_log("the bundle can't be saved");
    until("the metric", || (server.metric(UNSAVED) == 1).then_some(()));
    service.sends(Reply::bundle(&bundle("false"), "2"));
    look(&server, &service);
    wait_for(&server, DENIED);
    assert_eq!(server.get("/health").status, 200);

    // Saving is retried without a new bundle, and incomplete files that a server left
    // are removed.
    service.sends(Reply::same());
    fs::remove_file(&saved).expect("no file");
    fs::create_dir(&saved).expect("a folder");
    let half = saved.join(format!("app.tar.gz.{:032x}.new", 7));
    let other = saved.join("app.tar.gz.new");
    write(&half, "half").expect("a file");
    write(&other, "not ours").expect("a file");
    wait_for_file(&saved.join("app.tar.gz"), &archive(&bundle("false")));
    server.wait_for_log("the bundle can be saved again");
    until("the metric", || (server.metric(UNSAVED) == 0).then_some(()));
    assert!(!half.exists() && other.exists());
    let errors = server.log().matches("the bundle can't be saved").count();
    assert_eq!(errors, 1, "{}", server.log());
}
