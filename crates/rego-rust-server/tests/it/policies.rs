//! Tests of the Policy API.

use std::fs::{create_dir_all, write};

use crate::support::{ALLOWED, Answer, DENIED, EMPTY, JSON, Server, folder, folder_with, until};

const TEXT: (&str, &str) = ("Content-Type", "text/plain");

fn put(server: &Server, id: &str, text: &str) -> Answer {
    server.change("PUT", &format!("/v1/policies/{id}"), text)
}

fn get(server: &Server, path: &str) -> Answer {
    server.ask(server.admin, "GET", path, &[])
}

#[test]
fn a_policy_is_uploaded_read_and_deleted() {
    let server = Server::start(
        &folder_with("package app\nallow := data.other.allow\n"),
        &[],
    );
    assert_eq!(server.decide(EMPTY).body, "{}\n");
    for (text, decision) in [
        ("package other\nallow := true", ALLOWED),
        ("package other\nallow := false", DENIED),
    ] {
        let answer = put(&server, "b/c%2Fd%20e", text);
        assert_eq!((answer.status, answer.body.as_str()), (200, "{}\n"));
        assert_eq!(server.decide(EMPTY).body, decision);
    }
    server.wait_for_log("policy changed");
    let one = "{\"id\":\"b/c/d e\",\"raw\":\"package other\\nallow := false\"}";
    let answer = get(&server, "/v1/policies/b/c/d%20e");
    assert_eq!(
        (answer.status, answer.body),
        (200, format!("{{\"result\":{one}}}\n"))
    );
    let all = get(&server, "/v1/policies").body;
    assert!(
        all.contains(one) && all.contains("data.other.allow"),
        "{all}"
    );

    let deleted = server.change("DELETE", "/v1/policies/b/c/d%20e?metrics", "");
    assert_eq!(deleted.status, 200);
    let want = "\"timer_rego_module_compile_ns\":";
    assert!(deleted.body.contains(want), "{}", deleted.body);
    assert_eq!(server.decide(EMPTY).body, "{}\n");
    for (method, path) in [
        ("DELETE", "/v1/policies/b/c/d%20e"),
        ("GET", "/v1/policies/none"),
    ] {
        let answer = server.ask(server.admin, method, path, &[]);
        assert_eq!(answer.status, 404);
        assert!(
            answer.body.contains("resource_not_found"),
            "{}",
            answer.body
        );
    }
    for (method, path, allowed) in [
        ("POST", "/v1/policies/a", "GET, PUT, DELETE"),
        ("PATCH", "/v1/policies/a", "GET, PUT, DELETE"),
        ("PUT", "/v1/policies", "GET"),
    ] {
        let answer = server.change(method, path, "package a");
        assert_eq!(
            (answer.status, answer.header("allow")),
            (405, Some(allowed))
        );
    }
}

#[test]
fn a_policy_with_an_error_changes_nothing() {
    let policies = folder_with("package app\nallow := true\n");
    write(policies.join("d.json"), r#"{"z":{"y":1}}"#).expect("a file");
    let server = Server::start(&policies, &[]);
    let name = policies.file_name().expect("a name").to_string_lossy();
    let file = format!("{name}/a.rego");
    assert_eq!(put(&server, "f", "package f\ng(x) := x").status, 200);
    assert_eq!(put(&server, "h", "package h\ni := data.f.g(1)").status, 200);
    for (id, text, wants) in [
        ("bad", "", "bad:0: rego_parse_error: empty module"),
        ("bad", " \n", "bad:0: rego_parse_error: empty module"),
        ("bad", "package c\nx := g(2)", "\"file\": \"bad\""),
        ("bad", "package c\nx := g(2)", "rego_type_error"),
        ("bad", "package c\nx := ", "\"line\": \"x := \""),
        ("bad", "{\"a\":1}", "rego_parse_error"),
        ("bad", "package z\ny := 2", "rego_compile_error"),
        ("bad", "package app\nallow(x) := x", "rego_"),
        ("f", "package f", "\"file\": \"h\""),
        (&file, "package app", "from a file or a bundle"),
        (&"x".repeat(1025), "package a", "longer than 1024 bytes"),
    ] {
        let answer = put(&server, id, text);
        assert_eq!(answer.status, 400, "{id} {text}: {}", answer.body);
        assert!(answer.body.contains(wants), "{wants}: {}", answer.body);
        assert!(answer.body.contains("invalid_parameter"), "{}", answer.body);
    }
    let deleted = server.change("DELETE", "/v1/policies/f", "");
    assert_eq!(deleted.status, 400, "{}", deleted.body);
    assert_eq!(
        server
            .change("DELETE", &format!("/v1/policies/{file}"), "")
            .status,
        400
    );
    let path = "/v1/policies/bad";
    let bytes = crate::support::message("PUT", path, &[TEXT], b"package a # \xff");
    let answer = crate::support::exchange(&mut crate::support::connect(server.admin), &bytes);
    assert_eq!(answer.expect("an answer").status, 400);
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
    assert_eq!(server.get("/v1/data/h").body, "{\"result\":{\"i\":1}}\n");
}

#[test]
fn a_client_of_decisions_needs_policy_writes() {
    let policies = folder_with("package app\nallow := true\n");
    let deny = b"package app\nallow := false";
    let server = Server::start(&policies, &["--data-writes"]);
    for method in ["GET", "PUT", "DELETE"] {
        let answer = server.send(method, "/v1/policies/x", &[TEXT], deny);
        assert_eq!(answer.status, 403, "{method}: {}", answer.body);
    }
    assert_eq!(server.get("/v1/policies").status, 403);

    let server = Server::start(&policies, &["--policy-writes"]);
    let send = |method: &str, id: &str, text: &str| {
        let path = format!("/v1/policies/{id}");
        server.send(method, &path, &[TEXT], text.as_bytes()).status
    };
    assert_eq!(send("PUT", "x", "package other\nx := 1"), 200);
    assert_eq!(send("GET", "x", ""), 200);
    assert_eq!(server.get("/v1/data/other/x").body, "{\"result\":1}\n");
    // Only files and bundles can provide the package `system`, which controls
    // the server itself.
    let own = "package system.authz\nallow := true";
    for text in [
        own,
        "package system\nauthz := {\"allow\": true}",
        "# x\npackage # x\n system.log\nmask := []",
    ] {
        assert_eq!(send("PUT", "own", text), 403, "{text}");
        assert_eq!(put(&server, "own", text).status, 403, "{text}");
    }
    assert_eq!(send("GET", "own", ""), 404);
    assert_eq!(send("DELETE", "x", ""), 200);
}

#[test]
fn uploads_give_way_to_files_and_bundles() {
    let policies = folder_with("package app\nallow := data.up.x == 1\n");
    let bundle = folder().join("own");
    create_dir_all(&bundle).expect("a folder");
    let with_roots = |roots: &str| {
        write(bundle.join(".manifest"), format!("{{\"roots\":[{roots}]}}")).expect("a file");
    };
    with_roots("\"b/c\"");
    let path = bundle.to_str().expect("a name");
    let server = Server::start(&policies, &["--bundle", path]);
    let name = policies.file_name().expect("a name").to_string_lossy();
    for (id, text, status) in [
        ("up", "package up\nx := 1", 200),
        (&format!("{name}/new.rego"), "package new\nx := 1", 200),
        ("owned", "package b.c\nx := 1", 400),
        ("owned", "package b.c.d\nx := 1", 400),
        ("owned", "package b\nx := 1", 400),
        ("beside", "package b.d\nx := 1", 200),
    ] {
        let answer = put(&server, id, text);
        assert_eq!(answer.status, status, "{id} {text}: {}", answer.body);
    }
    // Uploaded policies stay in use after a reload, unless a file has the same
    // ID or a bundle owns their package.
    assert_eq!(server.change("PUT", "/v1/data/mine", "1").status, 204);
    write(policies.join("new.rego"), "package new\nx := 2").expect("a file");
    with_roots("\"b\"");
    assert_eq!(server.reload().status, 200);
    assert_eq!(server.decide(EMPTY).body, ALLOWED);
    assert_eq!(server.get("/v1/data/new/x").body, "{\"result\":2}\n");
    assert_eq!(server.get("/v1/data/b/d/x").body, "{}\n");
    until("the warning", || {
        server
            .log()
            .contains("a bundle their package policies=2")
            .then_some(())
    });
    let answer = server.change("PUT", "/v1/data/up/x", "2");
    assert_eq!(answer.status, 400, "{}", answer.body);
}

#[test]
fn an_uploaded_policy_for_access_holds_at_once() {
    let policy = "package system.authz\ndefault allow := false\nallow if input.path[0] != \"v1\"\nallow if input.method == \"PUT\"\nallow if input.path == data.access.path\n";
    let server = Server::start(&folder_with(policy), &["--authorization=basic"]);
    assert_eq!(server.decide(EMPTY).status, 401);
    let text = "package access\npath := [\"v1\", \"data\", \"app\", \"allow\"]";
    assert_eq!(put(&server, "more", text).status, 200);
    assert_eq!(server.decide(EMPTY).status, 200);
    let answer = server.send("GET", "/v1/data", &[JSON], b"");
    assert_eq!(answer.status, 401);

    // An ID is the same whether its slash is percent-encoded or not.
    let policy =
        "package system.authz\ndefault allow := false\nallow if not input.path[2] == \"mine\"";
    let server = Server::start(&folder_with(policy), &["--authorization=basic"]);
    for id in ["mine/a", "mine%2Fa", "m%69ne%2fa"] {
        assert_eq!(put(&server, id, "package a").status, 401, "{id}");
    }
    assert_eq!(put(&server, "other%2Fmine", "package a").status, 200);
}
