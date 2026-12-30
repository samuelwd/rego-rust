//! Runs the cases of `rego-rust-server-suite`, whose expected responses come from
//! OPA 1.22.2.

use std::collections::BTreeMap;

use rego_rust_server_suite::case::{Area, Folder, Kind, read};
use rego_rust_server_suite::run::{Judged, Options, Outcome, Servers, run};
use rego_rust_server_suite::{cases, folders};

use crate::support::{Server, folder};

/// The cases that this server doesn't pass. `docs/server.md` explains each of them.
const KNOWN: [&str; 6] = [
    // A parameter that the server uses can't be repeated.
    "get-input-twice",
    // Requests can't change `data.system`.
    "put-system",
    // OPA reports all query errors and includes more detail for type errors.
    // rego-rust reports the first error with its code, message, and location.
    "query-get-syntax",
    "query-get-unsafe",
    "query-get-type",
    // JSON text can have at most 1,000 nested levels, and this body has one more.
    "post-deep",
];

/// Cases where OPA responds with 405, but the admin listener responds with 404
/// because it doesn't have the paths for decisions.
const KNOWN_OF_ADMIN: [&str; 3] = ["route-methods", "v0-get", "default-other-methods"];

/// Returns whether a difference is expected for every request on the admin listener,
/// which closes each connection after its response.
fn is_close(difference: &str) -> bool {
    difference.contains("header connection is \"close\"")
        || difference.contains("closed the connection")
}

const HOSTS: [&str; 4] = ["--allowed-host", "a", "--allowed-host", "example.com"];

/// Starts a server for each folder, with settings that match OPA's in
/// `folders/configured.yaml`.
fn start(more: &[&str]) -> (Vec<(Folder, Server)>, Servers) {
    let started: Vec<(Folder, Server)> = Folder::ALL
        .into_iter()
        .map(|kind| {
            let settings: &[&str] = match kind {
                Folder::Main | Folder::Bare => &[],
                Folder::Configured => &[
                    "--default-decision=app/decision",
                    "--audit-log=opa",
                    "--request-bytes=1000",
                    "--gzip-request-bytes=2000",
                    "--gzip-response-bytes=50",
                ],
            };
            // Git doesn't store empty folders, so this one is created.
            let policies = if kind == Folder::Bare {
                folder()
            } else {
                folders().join(kind.name())
            };
            (
                kind,
                Server::start(&policies, &[&HOSTS, settings, more].concat()),
            )
        })
        .collect();
    let servers = Servers {
        folders: started
            .iter()
            .map(|(kind, server)| (*kind, server.address.to_string()))
            .collect(),
        admin: BTreeMap::new(),
    };
    (started, servers)
}

fn areas() -> Vec<Area> {
    read(&cases()).expect("the cases")
}

/// Counts the outcomes, and fails if any case has an unexpected one.
fn judge(judged: &[Judged<'_>], is_admin: bool) {
    let mut counts = BTreeMap::new();
    let mut wrong = Vec::new();
    for one in judged {
        let name = one.case.name.as_str();
        let is_known = KNOWN.contains(&name) || is_admin && KNOWN_OF_ADMIN.contains(&name);
        let only_closes = |found: &[String]| is_admin && found.iter().all(|one| is_close(one));
        let outcome = match (&one.outcome, one.case.kind) {
            (Outcome::Same, _) => "same",
            (Outcome::Allowed, _) => "allowed",
            (Outcome::Refused, _) => "refused",
            (Outcome::Skipped, _) => "skipped",
            (Outcome::Differs(found), _) if only_closes(found) => "same, but closed",
            (Outcome::Differs(_), Kind::Documents) => "documented",
            (Outcome::Differs(_), _) => "different",
        };
        *counts.entry(outcome).or_insert(0) += 1;
        if outcome != "same, but closed" && one.fails(false) != is_known {
            wrong.push(format!("{}/{}: {:?}", one.area, one.case.name, one.outcome));
        }
        if let (Outcome::Differs(found), Kind::Documents) = (&one.outcome, one.case.kind) {
            println!("documented {}/{}: {found:?}", one.area, one.case.name);
        }
    }
    println!("{counts:?} of {}", judged.len());
    assert!(!counts.contains_key("skipped"));
    assert!(
        wrong.is_empty(),
        "{} of {} cases:\n{}",
        wrong.len(),
        judged.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_cases_have_the_answers_of_opa() {
    let (_started, servers) = start(&["--data-writes", "--policy-writes", "--query-api=on"]);
    judge(&run(&areas(), &servers, &Options::default()), false);
}

/// Changes are sent to the admin listener, which accepts them without `data-writes`.
#[test]
fn changes_by_the_admin_listener_have_the_answers_of_opa() {
    let (started, mut servers) = start(&["--query-api=on"]);
    servers.admin = started
        .iter()
        .map(|(kind, server)| (*kind, server.admin.to_string()))
        .collect();
    judge(
        &run(
            &areas(),
            &servers,
            &Options {
                seed: Some(7),
                ..Options::default()
            },
        ),
        true,
    );
}
