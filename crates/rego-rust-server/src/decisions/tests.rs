use rego_rust::Engine;

use super::*;
use crate::connections::Connections;
use crate::server::{Peer, Side};
use crate::texts::{Module, Texts};
use crate::world::{Counts, Policies};

fn world(policy: &str) -> World {
    let engine = Engine::load(&[("a.rego", policy)]).unwrap();
    let texts = Texts::new(vec![Module::new("a.rego", policy)]);
    let policies = Policies::new(engine, Arc::new(texts), Vec::new(), Counts::default()).unwrap();
    World {
        policies: Arc::new(policies),
        data: json::parse("{}").unwrap(),
        bytes: 0,
    }
}

fn peer() -> Peer {
    let connections = Connections::new(1, None, 2);
    Peer {
        side: Side::Main,
        address: "192.0.2.1:5".into(),
        ip: None,
        certificate: None,
        place: connections.enter(None).place.unwrap(),
    }
}

fn decision<'t>(path: &'t [String], peer: &'t Peer) -> Decision<'t> {
    Decision {
        id: RecordId::from_bytes([7; 16]),
        caller: Caller {
            peer,
            client: None,
            headers: None,
        },
        payer: Payer::Admin,
        request: 7,
        asked: Asked::Path(path),
        told: None,
        input: Some(
            json::parse(r#"{"password":"p","card":"c","a/b":1,"l":[1,{"s":2},3]}"#).unwrap(),
        ),
        result: Some(json::parse(r#"{"secret":1,"open":2}"#).unwrap()),
        error: None,
        bundles: vec![("b", Some("r1")), ("c", None)],
        metrics: vec![("timer_rego_query_eval_ns", 5)],
        at: UNIX_EPOCH + Duration::new(1_798_156_800, 5),
        erased: Vec::new(),
        masked: Vec::new(),
    }
}

/// Returns the remaining input and result with the lists of paths, and whether there is a
/// record.
fn masked(policy: &str) -> (String, bool) {
    let path = ["app".to_owned(), "x".to_owned()];
    let peer = peer();
    let mut decision = decision(&path, &peer);
    let is_kept = decision.mask(
        &world(policy),
        &Value::object(Vec::new()),
        &Options::default(),
        true,
    );
    let show = |value: &Option<Value>| value.as_ref().map_or("-".into(), json::to_json);
    let text = format!(
        "{} {} {:?} {:?}",
        show(&decision.input),
        show(&decision.result),
        decision.erased,
        decision.masked
    );
    (text, is_kept)
}

#[test]
fn a_policy_masks_the_record() {
    let policy = r#"package system.log
        mask contains "/input/password"
        mask contains "/result/secret"
        mask contains "/input/missing"
        mask contains {"op": "upsert", "path": "/input/card", "value": "***"} if input.path == "app/x"
        mask contains {"op": "remove", "path": "/input/a~1b"}
        mask contains "/input/l/0"
        mask contains "/input/l/1/s""#;
    let (text, is_kept) = masked(policy);
    assert!(is_kept);
    assert!(
        text.starts_with(r#"{"card":"***","l":[null,{},3]} {"open":2} "#),
        "{text}"
    );
    assert!(
        text.ends_with(r#"["/input/card"]"#) && !text.contains("missing"),
        "{text}"
    );
    let (text, _) = masked(
        "package system.log\nmask := [\"/input\", {\"op\": \"upsert\", \"path\": \"/result/new/n\", \"value\": 1}]",
    );
    assert!(
        text.starts_with(r#"- {"new":{"n":1},"open":2,"secret":1} "#),
        "{text}"
    );
}

#[test]
fn a_mask_that_fails_takes_all() {
    for policy in [
        "mask := 1",
        "mask := [1]",
        "mask := [\"input/a\"]",
        "mask := [\"/labels/id\"]",
        "mask := [{\"op\": \"move\", \"path\": \"/input/a\"}]",
        "mask := 1 if input.input\nmask := 2 if input.input",
        "mask := [\"/input/password\", \"other\"]",
    ] {
        let (text, is_kept) = masked(&format!("package system.log\n{policy}"));
        assert!(is_kept);
        assert_eq!(text, r#"- - ["/input", "/result"] []"#, "{policy}");
    }
}

#[test]
fn a_policy_can_drop_the_record() {
    assert!(!masked("package system.log\ndrop if input.path == \"app/x\"").1);
    assert!(masked("package system.log\ndrop if input.path == \"other\"").1);
    // Rules below `mask` or `drop` are neither masks nor drops. Their purpose is unknown,
    // so the record stays without its input and result.
    for wrong in [
        "package system.log.mask\nmask contains \"/input/card\"",
        "package system.log.mask.a\nx := 1",
        "package system.log\nmask.a := \"/input/card\"",
        "package system\nlog.mask.a.b if false",
        "package system.log.drop\ndrop if true",
    ] {
        let (text, is_kept) = masked(wrong);
        assert!(is_kept);
        assert_eq!(text, r#"- - ["/input", "/result"] []"#, "{wrong}");
    }
    // If the result of `drop` isn't a boolean, or if the rule fails, the record stays
    // without its input and result, because some of them may be private.
    for wrong in [
        "drop := \"yes\"",
        "drop := 1 if input.input\ndrop := 2 if input.input",
    ] {
        let (text, is_kept) = masked(&format!("package system.log\n{wrong}"));
        assert!(is_kept);
        assert_eq!(text, r#"- - ["/input", "/result"] []"#, "{wrong}");
    }
}

#[test]
fn times_are_written_in_utc() {
    for (seconds, want) in [
        (0, "1970-01-01T00:00:00.000000005Z"),
        (951_782_400, "2000-02-29T00:00:00.000000005Z"),
        (951_868_800, "2000-03-01T00:00:00.000000005Z"),
        (1_798_156_799, "2026-12-24T23:59:59.000000005Z"),
        (4_107_542_400, "2100-03-01T00:00:00.000000005Z"),
    ] {
        assert_eq!(timestamp(UNIX_EPOCH + Duration::new(seconds, 5)), want);
    }
}

#[test]
fn an_event_has_opas_members() {
    let (path, peer) = (["app".to_owned(), "x".to_owned()], peer());
    let labels = json::parse(r#"{"id":"i","version":"v"}"#).unwrap();
    let event = decision(&path, &peer).event(&labels);
    assert_eq!(
        json::to_json(&event),
        r#"{"bundles":{"b":{"revision":"r1"},"c":{}},"decision_id":"07070707-0707-0707-0707-070707070707","input":{"a/b":1,"card":"c","l":[1,{"s":2},3],"password":"p"},"labels":{"id":"i","version":"v"},"metrics":{"timer_rego_query_eval_ns":5},"path":"app/x","req_id":7,"requested_by":"192.0.2.1:5","result":{"open":2,"secret":1},"timestamp":"2026-12-25T00:00:00.000000005Z"}"#
    );
}

#[test]
fn an_effect_says_what_the_policies_said() {
    for (text, of_rule, of_authzen) in [
        ("true", (Effect::Permit, None), (Effect::Permit, None)),
        ("false", (Effect::Deny, None), (Effect::Deny, None)),
        (
            r#"{"decision":true}"#,
            (Effect::Other, None),
            (Effect::Permit, None),
        ),
        (
            r#"{"decision":false}"#,
            (Effect::Other, None),
            (Effect::Deny, None),
        ),
        (
            r#"{"decision":"true"}"#,
            (Effect::Other, None),
            (Effect::Other, Some("not_a_decision")),
        ),
        (
            "1",
            (Effect::Other, None),
            (Effect::Other, Some("not_a_decision")),
        ),
    ] {
        let value = json::parse(text).unwrap();
        for (is_authzen, (want, reason)) in [(false, of_rule), (true, of_authzen)] {
            let found = effect(&Ok(Some(&value)), is_authzen);
            assert_eq!(found, (want, reason.map(str::to_owned)), "{text}");
        }
    }
    let undefined = (Effect::Undefined, Some("undefined".to_owned()));
    assert_eq!(effect(&Ok(None), true), undefined);
    assert_eq!(effect(&Ok(None), false), (Effect::Undefined, None));
    let error = json::parse(r#"{"code":"eval_timeout"}"#).unwrap();
    let failed = (Effect::Indeterminate, Some("eval_timeout".to_owned()));
    assert_eq!(effect(&Err(error), false), failed);
}

#[test]
fn a_value_is_the_same_in_the_log() {
    let engine = Engine::load(&[(
        "a.rego",
        "package a\nx := {\"s\": {2, 1}, \"k\": {[1]: null, 2.50: true}, \"n\": [12345678901234567890.10, 1e+400, -0]}",
    )])
    .unwrap();
    let query = engine.query("x = data.a.x").unwrap();
    let rows = engine
        .eval(
            &query,
            &json::parse("{}").unwrap(),
            None,
            &Options::default(),
        )
        .unwrap();
    let value = rows.into_iter().next().unwrap().remove("x").unwrap();
    let text = serde_json::to_string(&converted(&value, 0)).unwrap();
    assert_eq!(text, json::to_json(&value));
    // A value that is nested too deeply becomes null, so that it can't overflow the stack
    // of the log's thread.
    let deep = format!("{}{}", "[".repeat(900), "]".repeat(900));
    let deep = converted(&json::parse(&deep).unwrap(), 0);
    assert!(serde_json::to_string(&deep).unwrap().contains("[null]"));
}

/// Both keys are written the same, so a mask with that name applies to both.
#[test]
fn a_mask_takes_out_all_keys_with_its_name() {
    let both = || {
        Value::object(vec![
            (json::parse("1").unwrap(), "secret".into()),
            ("1".into(), "secret".into()),
            ("2".into(), "shown".into()),
        ])
    };
    let mut value = both();
    assert!(remove(&mut value, &["1"]));
    assert_eq!(json::to_json(&value), r#"{"2":"shown"}"#);
    let mut value = both();
    assert!(put(&mut value, &["1"], &"new".into()));
    assert!(!json::to_json(&value).contains("secret"));
}
