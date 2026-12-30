//! The answers that each kind of case allows, and the answers that still fail
//! it.

use crate::replay::{Fault, play};
use rego_rust_server_suite::case::{Allow, Answer, Case, Kind, Request, Step, read};
use rego_rust_server_suite::cases;
use rego_rust_server_suite::compare::{differences, recorded, without_lacking};
use rego_rust_server_suite::http::Received;
use rego_rust_server_suite::run::{Options, Outcome};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn received(status: u16, body: &Value) -> Received {
    let headers = BTreeMap::from([("content-type".into(), "application/json".into())]);
    Received {
        status,
        headers,
        body: body.to_string().into_bytes(),
        ends: false,
    }
}

/// Judges a case whose recorded answer is `expected`, while the server answers
/// with `given`. Returns the outcome, and whether it counts as a failure.
fn judged(
    kind: Kind,
    allow: Option<Allow>,
    expected: &Value,
    given: (u16, &Value),
) -> (Outcome, bool) {
    let request = Request {
        method: "GET".into(),
        target: "/x".into(),
        ..Request::default()
    };
    let answer = |status: u16, body: &Value| received(status, body).answer(false);
    let case = |answer: Answer| Case {
        name: "n".into(),
        about: "a".into(),
        source: "seen".into(),
        kind,
        why: None,
        allow,
        may_lack: if allow == Some(Allow::Lacking) {
            vec!["/metrics".into()]
        } else {
            Vec::new()
        },
        server: rego_rust_server_suite::case::Folder::Main,
        alone: false,
        varying: BTreeMap::new(),
        wording: Vec::new(),
        steps: vec![Step {
            request: Some(request.clone()),
            answers: vec![answer],
            ..Step::default()
        }],
    };
    // The server plays back a case with the answer `given`, and the suite
    // judges with the case that expects `expected`. The requests of both cases
    // are the same.
    let served = case(answer(given.0, given.1));
    let asked = case(answer(200, expected));
    crate::replay::play_other(&served, &asked, &Options::default(), |j| {
        (j.outcome.clone(), j.fails(false))
    })
}

#[test]
fn an_exact_case_allows_nothing_else() {
    let refusal = json!({"code": "x", "message": "no"});
    let (outcome, fails) = judged(Kind::Exact, None, &json!({"result": 1}), (404, &refusal));
    assert!(matches!(outcome, Outcome::Differs(_)) && fails);
}

#[test]
fn a_documenting_case_never_fails() {
    let (outcome, fails) = judged(
        Kind::Documents,
        None,
        &json!({"result": 1}),
        (500, &json!(1)),
    );
    assert!(matches!(outcome, Outcome::Differs(_)) && !fails);
}

#[test]
fn a_refusal_needs_a_status_a_code_and_a_message() {
    let judge = |status, body: &Value| {
        judged(
            Kind::ByDesign,
            Some(Allow::Refusal),
            &json!({"result": 1}),
            (status, body),
        )
    };
    let refusal = json!({"code": "x", "message": "no"});
    for status in [400, 403, 404, 405, 499, 501] {
        assert_eq!(
            judge(status, &refusal),
            (Outcome::Refused, false),
            "{status}"
        );
    }
    for status in [200, 201, 304, 500, 503] {
        assert!(judge(status, &refusal).1, "{status}");
    }
    for body in [
        json!({"code": "x"}),
        json!({"message": "no"}),
        json!({}),
        json!(1),
    ] {
        assert!(judge(404, &body).1, "{body}");
    }
    assert!(judge(404, &json!({"code": "", "message": "no"})).1);
    assert_eq!(judge(200, &json!({"result": 1})), (Outcome::Same, false));
}

#[test]
fn a_refusal_hides_no_wrong_answer_before_it() {
    let areas = read(&cases()).unwrap();
    let mut all = areas.iter().flat_map(|area| &area.cases);
    let asked = all.find(|case| case.name == "pipelined-write").unwrap();
    let judge = |served: &Case| {
        crate::replay::play_other(served, asked, &Options::default(), |j| {
            (j.outcome.clone(), j.fails(false))
        })
    };
    let mut served = asked.clone();
    let refusal = json!({"code": "x", "message": "no"});
    served.steps[1].answers[1] = received(405, &refusal).answer(false);
    assert_eq!(judge(&served), (Outcome::Refused, false));
    served.steps[1].answers[0].json = Some(json!({"result": "WRONG"}));
    let (outcome, fails) = judge(&served);
    assert!(
        matches!(outcome, Outcome::Differs(_)) && fails,
        "{outcome:?}"
    );
}

#[test]
fn a_run_without_a_case_does_not_pass() {
    // No server listens at this address, and the program sends nothing.
    let server = ["--main", "http://127.0.0.1:1"];
    for options in [
        &["--only", "no-such-case"][..],
        &["--only", "pipelined-write", "--rounds", "0"],
        // The case belongs to a folder that has no server.
        &["--only", "bare"],
    ] {
        let program = env!("CARGO_BIN_EXE_rego-rust-server-suite");
        let mut run = std::process::Command::new(program);
        let done = run.arg("run").args(server).args(options).output().unwrap();
        assert_eq!(done.status.code(), Some(2), "{options:?}");
    }
}

#[test]
fn only_the_named_members_may_be_lacking() {
    let expected = json!({"result": 1, "metrics": {"a": 1}});
    let judge = |body: &Value| judged(Kind::ByDesign, Some(Allow::Lacking), &expected, (200, body));
    assert_eq!(judge(&expected), (Outcome::Same, false));
    assert_eq!(judge(&json!({"result": 1})), (Outcome::Allowed, false));
    assert!(judge(&json!({"metrics": {"a": 1}})).1);
    assert!(judge(&json!({"result": 2})).1);
    assert!(judge(&json!({"result": 1, "metrics": {}})).1);
    assert!(judge(&json!({"result": 1, "other": 1})).1);
    let got = received(200, &json!({"result": 1}));
    let expected = received(200, &expected).answer(false);
    assert_eq!(
        without_lacking(&expected, &got, &["/metrics".into()]),
        got.answer(false)
    );
}

#[test]
fn members_deep_in_an_answer_may_be_lacking() {
    let expected = json!({"errors": [{"code": "a", "stack": [1]}, {"code": "b", "stack": [2]}]});
    let expected = received(200, &expected).answer(false);
    let lacking = ["/errors/*/stack".to_string()];
    let is_allowed = |body: Value| {
        let got = received(200, &body);
        without_lacking(&expected, &got, &lacking) == got.answer(false)
    };
    assert!(is_allowed(
        json!({"errors": [{"code": "a"}, {"code": "b"}]})
    ));
    assert!(is_allowed(
        json!({"errors": [{"code": "a", "stack": [1]}, {"code": "b"}]})
    ));
    assert!(!is_allowed(json!({"errors": [{"code": "a"}]})));
    assert!(!is_allowed(
        json!({"errors": [{"stack": [1]}, {"code": "b"}]})
    ));
    assert!(!is_allowed(json!({"errors": 1})));
}

#[test]
fn a_body_of_its_own_needs_the_same_status() {
    let judge = |status, body: &Value| {
        judged(
            Kind::ByDesign,
            Some(Allow::Status),
            &json!("page"),
            (status, body),
        )
    };
    assert_eq!(judge(200, &json!({"other": 1})), (Outcome::Allowed, false));
    assert!(judge(404, &json!("page")).1);
}

/// The wording of messages counts only in strict mode, which is for OPA itself.
/// Another server may word them differently.
#[test]
fn wording_counts_for_opa_alone() {
    let mut seen = 0;
    for case in read(&cases()).unwrap().iter().flat_map(|area| &area.cases) {
        let places = case.steps.iter().map(|step| step.answers.len()).sum();
        for place in 0..places {
            let fault = Some((place, Fault::OtherWording));
            let loose = play(case, fault, &Options::default(), |j| j.outcome.clone());
            let Some(loose) = loose else { continue };
            assert_eq!(loose, Outcome::Same, "{}", case.name);
            let strict = Options {
                strict: true,
                ..Options::default()
            };
            let strict = play(case, fault, &strict, |j| j.outcome.clone());
            assert!(matches!(strict, Some(Outcome::Differs(_))), "{}", case.name);
            seen += 1;
        }
    }
    assert!(seen > 20, "{seen}");
}

#[test]
fn what_varies_is_recorded_as_its_type() {
    let mut case = read(&cases()).unwrap().remove(0).cases.remove(0);
    case.varying = BTreeMap::from([
        ("/metrics".into(), vec!["a".into()]),
        ("/list/*/n".into(), vec![]),
        ("/id".into(), vec![]),
    ]);
    case.wording = vec!["/errors/0/message".into()];
    let first = json!({
        "metrics": {"a": 1, "b": 2}, "list": [{"n": 1}, {"n": 2}], "id": "x",
        "errors": [{"message": "m"}, {"message": "m"}],
    });
    let expected = recorded(&case, &received(200, &first), false).unwrap();
    assert_eq!(
        expected.json,
        Some(json!({
            "metrics": {"$kind": "object", "$has": {"a": {"$kind": "number"}}},
            "list": [{"n": {"$kind": "number"}}, {"n": {"$kind": "number"}}],
            "id": {"$kind": "string"},
            "errors": [{"message": {"$kind": "string", "$seen": "m"}}, {"message": "m"}],
        }))
    );
    let again = |from: &str, to: Value| {
        let mut body = first.clone();
        *body.pointer_mut(from).unwrap() = to;
        differences(&expected, &received(200, &body), false)
    };
    assert_eq!(
        again("/metrics", json!({"a": 5, "c": 1})),
        Vec::<String>::new()
    );
    assert_eq!(again("/id", json!("y")), Vec::<String>::new());
    assert_eq!(again("/metrics", json!({"b": 5})), ["/metrics has no a"]);
    assert_eq!(
        again("/metrics", json!([])),
        [
            "/metrics is [], expected any \"object\"",
            "/metrics has no a"
        ]
    );
    assert_eq!(
        again("/list/1/n", json!("x")),
        ["/list/1/n is \"x\", expected any \"number\""]
    );
    assert_eq!(again("/errors/0/message", json!(1)).len(), 1);
    assert_eq!(again("/errors/1/message", json!("other")).len(), 1);
    // Recording fails if a member that the case requires is missing.
    case.varying = BTreeMap::from([("/metrics".into(), vec!["z".into()])]);
    assert!(recorded(&case, &received(200, &first), false).is_err());
}
