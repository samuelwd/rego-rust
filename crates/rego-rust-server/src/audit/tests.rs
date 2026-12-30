use super::*;

#[test]
fn the_catalog_holds_together() {
    catalog().expect("a catalog");
}

#[test]
fn a_long_text_is_cut_and_shows_it() {
    assert_eq!(beginning("abc", 1), "abc");
    let cut = beginning("aaaaaaaaaaaaaaaaaaaa", 2);
    assert_eq!(cut.len(), 10);
    // The text is never cut within a character.
    assert_eq!(
        beginning("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}", 1).len(),
        8
    );
}

#[test]
fn a_request_id_is_short_and_visible() {
    let id = |bytes: &[u8]| {
        let value = hyper::header::HeaderValue::from_bytes(bytes).expect("a value");
        request_id(&HeaderMap::from_iter([(
            hyper::header::HeaderName::from_static("x-request-id"),
            value,
        )]))
    };
    assert_eq!(id(b"a-1").as_deref(), Some("a-1"));
    for bad in [&b""[..], &[0xe9], &[b'a'; 257]] {
        assert_eq!(id(bad), None);
    }
}

#[test]
fn only_what_the_settings_name_is_wanted() {
    let wants = |include: &[&str]| {
        let include = include.iter().map(|path| (*path).into()).collect();
        let source = Source::Stdout("json".into(), include);
        Wants::of(&source.settings().expect("settings"))
    };
    assert!(!wants(&[]).is_any() && !wants(&["/actor", "/details/revision"]).is_any());
    let one = wants(&["/decision/subject/id"]);
    assert!(one.is_any() && one.subject && !one.resource && !one.input);
    assert!(wants(&["/details/error"]).error && wants(&["/details/query"]).is_any());
}

#[test]
fn a_kind_of_error_has_a_code() {
    assert_eq!(code("SpoolFull"), "spool_full");
    assert_eq!(code("Tls"), "tls");
}
