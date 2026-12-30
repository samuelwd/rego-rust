//! The case files follow the rules of their format.

use rego_rust_server_suite::case::{Body, Case, HEADERS, Kind, read, write};
use rego_rust_server_suite::run::{Options, order};
use rego_rust_server_suite::{cases, folders, http};
use std::collections::BTreeSet;
use std::{env, fs};

fn all() -> Vec<Case> {
    read(&cases())
        .unwrap()
        .into_iter()
        .flat_map(|area| area.cases)
        .collect()
}

#[test]
fn every_step_has_an_answer() {
    for case in all() {
        for step in &case.steps {
            let wanted = step.raw.as_ref().map_or(1, |raw| raw.methods.len());
            assert_eq!(step.answers.len(), wanted, "{}", case.name);
            assert!(
                step.raw.as_ref().is_none_or(|raw| raw.closes.is_some()),
                "{}",
                case.name
            );
            for name in step.answers.iter().flat_map(|a| a.headers.keys()) {
                assert!(HEADERS.contains(&name.as_str()), "{}: {name}", case.name);
            }
        }
    }
}

/// The files have the format in which the program writes them, so recording OPA
/// again changes only what differs.
#[test]
fn files_are_as_the_program_writes_them() {
    let folder = env::temp_dir().join(format!("rego-rust-server-suite-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    for mut area in read(&cases()).unwrap() {
        let before = fs::read_to_string(&area.path).unwrap();
        area.path = folder.join("again.json");
        write(&area).unwrap();
        assert!(
            before == fs::read_to_string(&area.path).unwrap(),
            "{} was edited",
            area.name
        );
    }
    fs::remove_dir_all(&folder).unwrap();
}

/// A case that writes puts back what other cases read, or runs alone. Cases
/// that don't run alone write to different places under `/v1/data/store`,
/// except for `kept`. This isn't checked for `ByDesign` cases.
#[test]
fn writes_stay_in_their_own_place() {
    let mut places = BTreeSet::new();
    for case in all()
        .iter()
        .filter(|c| !c.alone && c.kind != Kind::ByDesign)
    {
        let mut own = BTreeSet::new();
        for request in case.steps.iter().filter_map(|step| step.request.as_ref()) {
            let writes = ["PUT", "PATCH", "DELETE"].contains(&request.method.as_str());
            let Some(path) = request.target.strip_prefix("/v1/data/store/") else {
                continue;
            };
            if writes {
                own.insert(
                    path.split(['/', '?'])
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                );
            }
        }
        for place in own {
            assert!(
                places.insert(place.clone()) || place == "kept",
                "{}: {place}",
                case.name
            );
        }
    }
    assert!(places.len() > 50);
}

#[test]
fn a_seed_shuffles_all_but_the_dependent_cases() {
    let areas = read(&cases()).unwrap();
    let names = |seed| -> Vec<_> {
        let options = Options {
            seed,
            ..Options::default()
        };
        order(&areas, &options)
            .into_iter()
            .map(|(_, case)| case.name.clone())
            .collect()
    };
    let (plain, one, two) = (names(None), names(Some(1)), names(Some(2)));
    let alone = areas
        .iter()
        .flat_map(|a| &a.cases)
        .filter(|c| c.alone)
        .count();
    assert!(alone > 0 && plain != one && one != two && one == names(Some(1)));
    assert_eq!(plain[plain.len() - alone..], one[one.len() - alone..]);
    let set = |names: Vec<String>| names.into_iter().collect::<BTreeSet<_>>();
    assert_eq!(set(plain), set(one));
}

/// The folders have the files that the cases need. A missing file would
/// otherwise look like a fault of the server.
#[test]
fn folders_are_there() {
    for path in [
        "main/data.json",
        "main/app/app.rego",
        "bare",
        "configured/app.rego",
    ] {
        assert!(folders().join(path).exists(), "{path}");
    }
    assert!(folders().join("configured.yaml").exists());
}

#[test]
fn a_file_with_a_mistake_is_refused() {
    let good = r#"[{"name": "n", "about": "a", "source": "seen", "kind": "exact",
        "steps": [{"request": {"method": "GET", "target": "/"}}]}]"#;
    let request = r#""request": {"method": "GET", "target": "/"}"#;
    let raw = r#""raw": {"text": "x", "methods": ["GET"]}"#;
    let both = format!("{request}, {raw}");
    let raw_at_once = format!(r#"{raw}, "at_once": {{"connections": 1, "times": 1}}"#);
    let at_once_none = format!(r#"{request}, "at_once": {{"connections": 0, "times": 1}}"#);
    let mistakes: [(&str, &str, &str); 11] = [
        (
            r#""name": "n""#,
            r#""name": "n", "nmae": 1"#,
            "unknown field",
        ),
        (r#""seen""#, r#""https://example.com/""#, "neither a page"),
        (r#""exact""#, r#""by-design""#, "`why` and `allow`"),
        (
            r#""exact""#,
            r#""by-design", "why": "w", "allow": "lacking""#,
            "`may_lack`",
        ),
        (
            r#""exact""#,
            r#""exact", "allow": "refusal""#,
            "`why` and `allow`",
        ),
        (request, "", "either a `request` or a `raw`"),
        (request, &both, "either a `request` or a `raw`"),
        (request, &raw_at_once, "goes with"),
        (request, &at_once_none, "nothing"),
        (r#""steps": [{"#, r#""steps": [], "x": [{"#, "unknown field"),
        ("}]}]", r#"}]}, {"name": "n"}]"#, "missing field"),
    ];
    let folder = env::temp_dir().join(format!("rego-rust-server-suite-bad-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    assert!(read(&folder).unwrap_err().contains("no case files"));
    fs::write(folder.join("one.json"), good).unwrap();
    assert_eq!(read(&folder).unwrap()[0].name, "one");
    for (from, to, wanted) in mistakes {
        fs::write(folder.join("one.json"), good.replace(from, to)).unwrap();
        let error = read(&folder).unwrap_err();
        assert!(error.contains(wanted), "{to}: {error}");
    }
    fs::write(folder.join("one.json"), good).unwrap();
    fs::write(folder.join("two.json"), good).unwrap();
    assert!(read(&folder).unwrap_err().contains("two cases are named n"));
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn bodies_are_sent_as_the_case_says() {
    let send = |body: &str, chunked: bool| {
        let body: Body = serde_json::from_str(body).unwrap();
        let request = rego_rust_server_suite::case::Request {
            method: "POST".into(),
            target: "/x".into(),
            headers: vec!["A: b".into()],
            body: Some(body),
            chunked,
        };
        String::from_utf8_lossy(&http::bytes(&request, "h:1").unwrap()).into_owned()
    };
    let head = "POST /x HTTP/1.1\r\nHost: h:1\r\nA: b\r\n";
    assert_eq!(
        send(r#"{"json": {"n": 1.0}}"#, false),
        format!("{head}Content-Length: 9\r\n\r\n{{\"n\":1.0}}")
    );
    assert_eq!(
        send(r#"{"hex": "4142"}"#, false),
        format!("{head}Content-Length: 2\r\n\r\nAB")
    );
    let filled = r#"{"filled": {"before": "<", "unit": "ab", "times": 2, "after": ">"}}"#;
    assert_eq!(
        send(filled, true),
        format!("{head}Transfer-Encoding: chunked\r\n\r\n6\r\n<abab>\r\n0\r\n\r\n")
    );
    assert!(send(r#"{"gzip": "abc"}"#, false).contains("Content-Length: 26\r\n"));
}
