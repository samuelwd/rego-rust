//! Bundles from files and folders.

use std::fs::{create_dir_all, write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;

use crate::signing::{Files, Signer};
use crate::support::{ALLOWED, DENIED, EMPTY, JSON, Server, folder, folder_with, run, until};

/// Writes a bundle with files given by name and text.
fn archive(files: &[(&str, &str)]) -> PathBuf {
    let path = folder().join("bundle.tar.gz");
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (name, text) in files {
        let mut header = tar::Header::new_gnu();
        // The name is written directly, because `set_path` refuses names that lead out of
        // the folder.
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(text.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        tar.append(&header, text.as_bytes()).expect("a file");
    }
    write(
        &path,
        tar.into_inner()
            .expect("the end")
            .finish()
            .expect("the end"),
    )
    .expect("a file");
    path
}

const MANIFEST: (&str, &str) = (".manifest", "{\"revision\":\"r1\",\"roots\":[\"app\"]}");
const POLICY: (&str, &str) = ("app/a.rego", "package app\nallow := data.app.open\n");
const DATA: (&str, &str) = ("app/data.json", "{\"open\":true}");

/// Runs the program with settings that it must refuse, and returns its log.
fn refusal(arguments: &[&str]) -> String {
    let output = run(
        &[
            arguments,
            &["--listen", "127.0.0.1:0", "--log-policy-errors"],
        ]
        .concat(),
        &[],
    );
    assert_eq!(output.status.code(), Some(1), "{arguments:?}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a name")
}

#[test]
fn an_archive_and_a_folder_are_the_same() {
    // The last file isn't one of the kinds that a bundle can have, so it isn't read.
    let files = [MANIFEST, POLICY, DATA, ("app/other.json", "{")];
    let archived = archive(&files);
    let unpacked = folder();
    for (name, contents) in files {
        create_dir_all(unpacked.join(name).parent().expect("a folder")).expect("a folder");
        write(unpacked.join(name), contents).expect("a file");
    }
    for path in [&archived, &unpacked] {
        let server = Server::start(&folder(), &["--bundle", text(path)]);
        assert_eq!(server.decide(EMPTY).body, ALLOWED);
        let answer = server.get("/v1/data/app/allow?provenance");
        assert!(
            answer.body.contains("\"revision\":\"r1\""),
            "{}",
            answer.body
        );
        // Clients can't change the data below the roots of the bundle.
        for path in ["/v1/data/app/open", "/v1/data/app", "/v1/data/app/new/x"] {
            let answer = server.change("PUT", path, "false");
            assert!(
                answer.status == 400 && answer.body.contains("owned by bundle"),
                "{path}: {}",
                answer.body
            );
        }
        assert_eq!(server.change("PUT", "/v1/data/other", "1").status, 204);
        assert_eq!(server.post("/v1/data/other", &[JSON], b"").status, 200);
    }
}

#[test]
fn what_cannot_be_checked_is_refused() {
    for (files, reason) in [
        (
            &[MANIFEST, POLICY, (".signatures.json", "{}")][..],
            "the bundle is signed",
        ),
        (&[MANIFEST, ("policy.wasm", "x")], "WebAssembly"),
        (&[MANIFEST, ("patch.json", "{}")], "delta bundles"),
        (
            &[(".manifest", "{\"rego_version\":0}"), POLICY],
            "only Rego v1",
        ),
        (&[MANIFEST, ("b.rego", "package other")], "roots"),
        (&[MANIFEST, ("data.json", "{\"other\":1}")], "roots"),
        (
            &[MANIFEST, ("../app/a.rego", "package app")],
            "has .. in it",
        ),
        (&[MANIFEST, POLICY, POLICY], "is there twice"),
        (
            &[(".manifest", "{\"roots\":[\"app\"]"), POLICY],
            ".manifest",
        ),
        (
            &[MANIFEST, ("app/a.rego", "package app\nallow if")],
            "rego_parse_error",
        ),
    ] {
        let log = refusal(&["--bundle", text(&archive(files))]);
        assert!(log.contains(reason), "{reason}: {log}");
    }
    let truncated = archive(&[MANIFEST, POLICY, DATA]);
    let bytes = std::fs::read(&truncated).expect("the file");
    write(&truncated, &bytes[..bytes.len() / 2]).expect("a file");
    refusal(&["--bundle", text(&truncated)]);
    let one = archive(&[MANIFEST, POLICY, DATA]);
    let other = archive(&[(".manifest", "{\"roots\":[\"app/x\"]}")]);
    let renamed = other.with_file_name("other.tar.gz");
    std::fs::rename(&other, &renamed).expect("the file");
    let log = refusal(&["--bundle", text(&one), "--bundle", text(&renamed)]);
    assert!(log.contains("overlaps"), "{log}");
}

/// A compressed megabyte can unpack to a thousand.
#[test]
fn an_archive_that_grows_is_refused() {
    let large = format!("{{\"open\":\"{}\"}}", " ".repeat(20_000_000));
    let path = archive(&[MANIFEST, POLICY, ("app/data.json", &large)]);
    assert!(std::fs::metadata(&path).expect("the file").len() < 200_000);
    assert!(
        refusal(&["--bundle", text(&path), "--data-bytes", "1000000"])
            .contains("over the size limit")
    );
}

/// The limit is for the manifest and all data files together, in an archive and in a
/// folder.
#[test]
fn the_data_files_of_a_bundle_share_one_limit() {
    let data = |name: &str| format!("{{\"{name}\":1}}{}", " ".repeat(5_000));
    let (one, two) = (data("one"), data("two"));
    let files = [
        MANIFEST,
        POLICY,
        ("app/a/data.json", &*one),
        ("app/b/data.json", &*two),
    ];
    let folder = folder();
    for (name, contents) in files {
        let path = folder.join(name);
        create_dir_all(path.parent().expect("a folder")).expect("a folder");
        write(path, contents).expect("a file");
    }
    let sum = MANIFEST.1.len() + one.len() + two.len();
    for path in [archive(&files), folder] {
        let settings = |most: usize| {
            ["--bundle", text(&path), "--data-bytes", &most.to_string()].map(str::to_owned)
        };
        let log = refusal(&settings(sum - 1).each_ref().map(String::as_str));
        assert!(
            log.contains("b/data.json") && log.contains("over the"),
            "{log}"
        );
        let whole = settings(sum);
        Server::start(
            &folder_with("package other"),
            &whole.each_ref().map(String::as_str),
        );
    }
}

/// Files, bundles, and uploads share one limit on the size of all policies, which is checked
/// before they are compiled. A single policy over the limit isn't even parsed.
#[test]
fn all_policies_have_one_limit() {
    let policy = |package: &str| format!("package {package}\n# {}\n", "x".repeat(600));
    let limit = ["--policy-bytes", "1000"];
    let why = "1000 bytes that policy-bytes allows";
    // The text isn't valid Rego. The error is still about the size, because the text is
    // never parsed.
    let long = format!("{}{{", policy("b").repeat(2));
    let bundle = |text: &str| archive(&[(".manifest", r#"{"roots":["b"]}"#), ("b.rego", text)]);
    let folder = folder_with(&policy("a"));
    let second = bundle(&policy("b"));
    let of_bundle = [&limit[..], &["--bundle", text(&second)]].concat();
    assert!(refusal(&[&of_bundle[..], &["--policies", text(&folder)]].concat()).contains(why));
    assert!(refusal(&[&limit[..], &["--bundle", text(&bundle(&long))]].concat()).contains(why));
    let unpacked = folder_with(&policy("b"));
    write(unpacked.join("b.rego"), &long).expect("a file");
    for option in ["--bundle", "--policies"] {
        assert!(refusal(&[&limit[..], &[option, text(&unpacked)]].concat()).contains(why));
    }
    let server = Server::start(&folder, &limit);
    for text in [&policy("b"), &long] {
        let answer = server.change("PUT", "/v1/policies/b", text);
        assert!(
            answer.status == 400 && answer.body.contains(why),
            "{}",
            answer.body
        );
    }
    assert_eq!(
        server.change("PUT", "/v1/policies/b", "package b\n").status,
        200
    );
    write(folder.join("c.rego"), policy("c")).expect("a file");
    assert_eq!(server.reload().status, 500);
    server.wait_for_log(why);
}

#[test]
fn with_a_key_a_bundle_must_be_signed() {
    let signer = Signer::new();
    let (bundle, key) = (folder(), folder().join("key.pem"));
    write(&key, &signer.public).expect("a file");
    let key = format!("main={}", text(&key));
    let mut files = Files::from([
        (".manifest", r#"{"roots":["app"]}"#.into()),
        ("p.rego", "package app\nallow := true\n".into()),
    ]);
    let put = |files: &Files<'_>| {
        for (name, contents) in files {
            write(bundle.join(name), contents).expect("a file");
        }
    };
    put(&files);
    let settings = ["--bundle", text(&bundle), "--bundle-verify-key", &key];
    let unsigned = refusal(&settings);
    assert!(unsigned.contains("isn't signed"), "{unsigned}");

    put(&[(".signatures.json", signer.sign(&files, ""))].into());
    let without_key = refusal(&settings[..2]);
    assert!(
        without_key.contains("no bundle-verify-key"),
        "{without_key}"
    );
    let mut all = settings.to_vec();
    all.extend(["--watch-interval", "1"]);
    let server = Server::start(&folder(), &all);
    assert_eq!(server.decide(EMPTY).body, ALLOWED);

    // An unsigned change isn't loaded, and the last valid bundle stays in use.
    files.insert("p.rego", "package app\nallow := false\n".into());
    put(&files);
    assert_eq!(server.reload().status, 500);
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
    put(&[(".signatures.json", signer.sign(&files, ""))].into());
    until("the signed policy", || {
        (server.decide(EMPTY).body == DENIED).then_some(())
    });
}

/// However a package is written, the check of the roots uses the same package as the engine.
#[test]
fn no_spelling_of_a_package_leads_out_of_the_roots() {
    let outside = [
        "package system[`authz`]",
        "package system[\"auth\\u007a\"]",
        "package system[ # c\n\"authz\"]",
        "package # c\n system.authz",
        "package data.app",
        "package data[`app`]",
    ];
    for package in outside {
        let policy = format!("{package}\nallow := true\n");
        let path = archive(&[MANIFEST, ("app/a.rego", &policy)]);
        let error = refusal(&["--bundle", text(&path)]);
        assert!(error.contains("outside the roots"), "{package}: {error}");
    }
    // A policy from a folder can't have a package below a root of a bundle either.
    let folder = folder_with("package app[`more`]\nx := 1\n");
    let path = archive(&[MANIFEST, POLICY]);
    let error = refusal(&["--bundle", text(&path), "--policies", text(&folder)]);
    assert!(error.contains("is below a root of this bundle"), "{error}");
}
