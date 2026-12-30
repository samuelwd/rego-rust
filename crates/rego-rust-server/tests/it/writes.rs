//! Changes of the data by clients.

use std::fs::write;

use crate::support::{Answer, JSON, Server, folder, folder_with};

const POLICY: &str = "package app\nallow if input.user in data.admins\n";

fn start(more: &[&str]) -> (std::path::PathBuf, Server) {
    let policies = folder();
    write(policies.join("app.rego"), POLICY).expect("a file");
    write(policies.join("data.json"), "{\"admins\":[\"alice\"]}").expect("a file");
    let server = Server::start(&policies, more);
    (policies, server)
}

fn is_allowed(server: &Server, user: &str) -> bool {
    server
        .decide(&format!("{{\"input\":{{\"user\":\"{user}\"}}}}"))
        .body
        .contains("true")
}

#[test]
fn a_client_of_decisions_cannot_change_data() {
    let (_, server) = start(&[]);
    for method in ["PUT", "PATCH", "DELETE"] {
        let answer = server.send(method, "/v1/data/admins", &[JSON], b"[]");
        assert_eq!(answer.status, 403, "{method}: {}", answer.body);
    }
    assert!(is_allowed(&server, "alice"));
    // Clients of the admin listener can change data.
    assert_eq!(
        server.change("PUT", "/v1/data/admins", "[\"bob\"]").status,
        204
    );
    assert!(!is_allowed(&server, "alice") && is_allowed(&server, "bob"));
    server.wait_for_log("data changed");
    let (_, server) = start(&["--data-writes"]);
    assert_eq!(
        server
            .send("PUT", "/v1/data/admins", &[JSON], b"[\"bob\"]")
            .status,
        204
    );
    assert!(is_allowed(&server, "bob"));
}

/// Clients can't change the package `system`, which controls the server itself.
#[test]
fn no_request_changes_the_package_system() {
    let folder = folder_with("package app\nallow := true\n");
    let system = r#"{"system":{"log":{"mask":["/input/a"]}},"other":1}"#;
    write(folder.join("data.json"), system).expect("a file");
    let server = Server::start(&folder, &["--data-writes"]);
    let patch = r#"[{"op":"add","path":"/system/log/drop","value":true}]"#;
    let replace = r#"[{"op":"replace","path":"","value":{}}]"#;
    for (method, path, body) in [
        ("PUT", "/v1/data/system", "{}"),
        ("PUT", "/v1/data/system/log/drop", "true"),
        ("PUT", "/v1/data/syste%6d/log/drop", "true"),
        ("PUT", "/v1/data", r#"{"other":2}"#),
        ("PUT", "/v1/data", r#"{"system":{"log":{"drop":true}}}"#),
        ("PATCH", "/v1/data", patch),
        ("PATCH", "/v1/data", replace),
        (
            "PATCH",
            "/v1/data/system",
            r#"[{"op":"remove","path":"/log"}]"#,
        ),
        ("DELETE", "/v1/data/system/log/mask", ""),
        ("DELETE", "/v1/data/system", ""),
    ] {
        for change in [
            Server::send as fn(&Server, &str, &str, &[(&str, &str)], &[u8]) -> Answer,
            |server, method, path, _, body| {
                server.change(method, path, std::str::from_utf8(body).expect("text"))
            },
        ] {
            let answer = change(&server, method, path, &[JSON], body.as_bytes());
            assert_eq!(
                answer.status, 403,
                "{method} {path} {body}: {}",
                answer.body
            );
        }
    }
    let changed = system.replace("\"other\":1", "\"other\":2");
    assert_eq!(server.change("PUT", "/v1/data", &changed).status, 204);
    assert_eq!(server.get("/v1/data/other").body, "{\"result\":2}\n");
}

/// The limit applies to memory. In a list, an empty array takes about 40 times
/// the length of its JSON, `[],`.
#[test]
fn small_values_count_for_their_memory() {
    let arrays = |count: usize| format!("[{}0]", "[],".repeat(count));
    let limit = "--data-bytes=1000000";
    let (folder, server) = start(&[limit]);
    let put = |at: &str, body: &str| server.change("PUT", &format!("/v1/data/{at}"), body);
    assert_eq!(put("a", &arrays(5000)).status, 204);
    let answer = put("b", &arrays(5000));
    assert!(
        answer.body.contains("1000000 bytes of memory"),
        "{}",
        answer.body
    );
    // An object with a repeated member takes no more memory than one with a
    // single member.
    let twice = format!("{{{}\"a\":0}}", "\"a\":0,".repeat(9000));
    for at in 0..30 {
        assert_eq!(put(&format!("c/{at}"), &twice).status, 204);
    }
    write(
        folder.join("data.json"),
        format!("{{\"a\":{}}}", arrays(9000)),
    )
    .expect("a file");
    let answer = server.reload();
    assert_eq!(answer.status, 500, "{}", answer.body);
    server.wait_for_log("the data takes more memory than data-bytes allows");
}

/// `system.authz` sees the text of a path, so each array item must have only
/// one valid path.
#[test]
fn an_item_has_one_path() {
    let folder = folder_with("package app\nallow := true\n");
    write(folder.join("data.json"), "{\"l\":[1,2],\"o\":{\"7\":7}}").expect("a file");
    let server = Server::start(&folder, &["--data-writes"]);
    assert_eq!(server.get("/v1/data/l/1").body, "{\"result\":2}\n");
    assert_eq!(server.get("/v1/data/o/7").body, "{\"result\":7}\n");
    for path in ["l/01", "l/+1", "l/1.0", "l/-0", "o/07", "o/+7"] {
        let path = format!("/v1/data/{path}");
        assert_eq!(server.get(&path).body, "{}\n", "{path}");
        assert_eq!(server.change("DELETE", &path, "").status, 404, "{path}");
    }
}

#[test]
fn a_change_that_fails_changes_nothing() {
    let (_, server) = start(&[]);
    let patch = "[{\"op\":\"replace\",\"path\":\"/admins\",\"value\":[\"bob\"]},{\"op\":\"remove\",\"path\":\"/none\"}]";
    assert_eq!(server.change("PATCH", "/v1/data", patch).status, 404);
    // Data at the path of a rule would conflict with the rule.
    let answer = server.change("PUT", "/v1/data/app/allow", "true");
    assert_eq!(answer.status, 400, "{}", answer.body);
    assert!(is_allowed(&server, "alice") && !is_allowed(&server, "bob"));
}

/// Changes last until the files have new content, which then replaces them.
#[test]
fn changes_last_until_the_files_change() {
    let (policies, server) = start(&[]);
    assert_eq!(
        server.change("PUT", "/v1/data/admins", "[\"bob\"]").status,
        204
    );
    assert_eq!(server.reload().status, 200);
    assert!(is_allowed(&server, "bob"));
    write(policies.join("data.json"), "{\"admins\":[\"carol\"]}").expect("a file");
    assert_eq!(server.reload().status, 200);
    assert!(is_allowed(&server, "carol") && !is_allowed(&server, "bob"));
    server.wait_for_log("what clients had changed in the data is gone");
}

#[test]
fn all_data_together_has_a_limit() {
    let (_, server) = start(&["--data-bytes", "100000"]);
    let large = format!("\"{}\"", "a".repeat(30_000));
    let put = |at: usize| {
        server
            .change("PUT", &format!("/v1/data/large/{at}"), &large)
            .status
    };
    assert_eq!([put(0), put(1), put(2)], [204; 3]);
    let answer = server.change("PUT", "/v1/data/large/3", &large);
    assert!(
        answer.status == 400 && answer.body.contains("more than 100000 bytes"),
        "{}",
        answer.body
    );
    // Replaced and removed values no longer count.
    for _ in 0..20 {
        assert_eq!(put(1), 204);
    }
    assert_eq!(server.change("DELETE", "/v1/data/large/0", "").status, 204);
    assert_eq!(put(3), 204);
}

/// No concurrent change is lost, although each one builds on the data before
/// it.
#[test]
fn changes_at_once_are_all_made() {
    let (_, server) = start(&["--data-writes", "--connections-per-address=256"]);
    assert_eq!(
        server.send("PUT", "/v1/data/list", &[JSON], b"[]").status,
        204
    );
    std::thread::scope(|scope| {
        for client in 0..8 {
            let server = &server;
            scope.spawn(move || {
                for at in 0..25 {
                    let patch = format!(
                        "[{{\"op\":\"add\",\"path\":\"/-\",\"value\":{}}}]",
                        client * 100 + at
                    );
                    assert_eq!(
                        server
                            .send("PATCH", "/v1/data/list", &[JSON], patch.as_bytes())
                            .status,
                        204
                    );
                }
            });
        }
    });
    let answer = server.get("/v1/data/list");
    let count = answer.body.split(',').count();
    assert!(count == 200, "{}", answer.body);
}

#[test]
fn a_patch_without_an_operation_is_no_change() {
    let (_, server) = start(&[]);
    assert_eq!(server.change("PATCH", "/v1/data", "[]").status, 204);
    assert_eq!(server.change("PUT", "/v1/data/other", "1").status, 204);
    server.wait_for_log("data changed");
    assert_eq!(server.log().matches("data changed").count(), 1);
}
