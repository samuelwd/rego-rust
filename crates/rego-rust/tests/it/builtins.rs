//! Cases of the built-in functions that are easy to get wrong. The expected
//! results are those of OPA 1.22.2, unless a comment says otherwise.
//! `crates/rego-rust-bench` compares many more.

use crate::{p, p_with};

#[test]
fn a_failed_built_in_has_no_value() {
    assert_eq!(p("p := 1 / 0"), "undefined");
    assert_eq!(p("p := x if x := to_number(\"no\")"), "undefined");
    assert_eq!(p("p if not to_number(\"no\")"), "true");
}

#[test]
fn patterns_are_gos() {
    assert_eq!(p(r"p := regex.match(`^\d+$`, `٣`)"), "false");
    assert_eq!(p(r"p := regex.match(`^[[a]$`, `[`)"), "true");
    assert_eq!(p(r"p := regex.match(`a{,2}`, `a{,2}`)"), "true");
    assert_eq!(p(r"p := regex.is_valid(`a**`)"), "false");
    assert_eq!(
        p(r"p := regex.split(`,\s*`, `a, b,c`)"),
        r#"["a", "b", "c"]"#
    );
}

#[test]
fn globs_stop_at_their_delimiters() {
    assert_eq!(p("p := glob.match(\"*.com\", [], \"a.b.com\")"), "false");
    assert_eq!(p("p := glob.match(\"**.com\", [], \"a.b.com\")"), "true");
    assert_eq!(p("p := glob.match(\"*.com\", null, \"a.b.com\")"), "true");
    assert_eq!(p("p := glob.match(\"a:*\", [\":\"], \"a:b:c\")"), "false");
}

#[test]
fn networks_hold_addresses() {
    assert_eq!(
        p("p := net.cidr_contains(\"10.0.0.0/8\", \"10.1.2.3\")"),
        "true"
    );
    assert_eq!(p("p := net.cidr_contains(\"::/0\", \"10.1.2.3\")"), "false");
    assert_eq!(
        p("p := net.cidr_merge([\"10.0.0.0/25\", \"10.0.0.128/25\"])"),
        r#"{"10.0.0.0/24"}"#
    );
}

#[test]
fn times_are_nanoseconds() {
    assert_eq!(
        p("p := time.parse_rfc3339_ns(\"1970-01-01T00:00:01Z\")"),
        "1000000000"
    );
    assert_eq!(
        p("p := time.date([0, \"America/New_York\"])"),
        "[1969, 12, 31]"
    );
    assert_eq!(p("p := time.add_date(0, 0, 1, 30)"), "5270400000000000");
    assert_eq!(p("p := time.now_ns() - time.now_ns()"), "0");
}

#[test]
fn json_is_written_as_go_writes_it() {
    assert_eq!(
        p("p := json.marshal({\"b\": {2, 1}, \"a\": \"<\"})"),
        r#""{\"a\":\"\\u003c\",\"b\":[1,2]}""#
    );
}

#[test]
fn walk_gives_every_path() {
    let policy = "p contains path if walk(input, [path, \"x\"])";
    assert_eq!(
        p_with(policy, r#"{"a": ["x", {"b": "x"}]}"#),
        r#"{["a", 0], ["a", 1, "b"]}"#
    );
}

/// OPA's results, including numbers beyond 64 bits. Of the number of bits to
/// shift by, only the low 64 bits count.
#[test]
fn whole_parts_and_shifts_are_opas() {
    for (call, answer) in [
        (
            "array.slice([1, 2, 3], 0, 99900000000000000.0)",
            "[1, 2, 3]",
        ),
        (
            "array.slice([1, 2, 3], 0, 99900000000000000.00)",
            "undefined",
        ),
        ("array.slice([1, 2, 3], -9223372036854775807, 1)", "[1]"),
        (
            r#"format_int(5555555555e10, 10)"#,
            "\"55555555550000000000\"",
        ),
        (
            r#"format_int(1.23456789012345678901234e30, 10)"#,
            "\"1234567890123456789016398004224\"",
        ),
        (
            r#"format_int(18446744073709551617, 16)"#,
            "\"10000000000000001\"",
        ),
        (r#"format_int(-15.9, 16)"#, "\"-f\""),
        ("bits.rsh(10, 1e30)", "0"),
        ("bits.rsh(10, 18446744073709551616)", "10"),
        ("bits.lsh(10, 18446744073709551617)", "20"),
        ("count(sprintf(\"%v\", [bits.lsh(1, 200000)]))", "60206"),
        ("ceil(-0.4)", "1"),
        ("round(9223372036854775809)", "9223372036854775810"),
    ] {
        assert_eq!(super::p(&format!("p := {call}")), answer, "{call}");
    }
}

/// Tests whether an array contains every member of a set. An item that occurs
/// twice counts once, so `["a", "a"]` doesn't contain `{"a", "b"}`. As values of
/// two objects, an array and a set are only compared, and never equal.
#[test]
fn an_array_contains_every_member_of_a_set() {
    for (call, answer) in [
        (r#"object.subset(["a", "a"], {"a", "b"})"#, "false"),
        (r#"object.subset(["c", "a", "a"], {"a", "b"})"#, "false"),
        (r#"object.subset(["a", "a"], {"a", "b", "c"})"#, "false"),
        (r#"object.subset(["a", "c"], {"a", "b"})"#, "false"),
        (r#"object.subset(["a", "a", "b"], {"a", "b"})"#, "true"),
        ("object.subset([1.0], {1})", "true"),
        ("object.subset([1], set())", "true"),
        ("object.subset([], set())", "false"),
        (r#"object.subset({"x": ["a", "b"]}, {"x": {"a"}})"#, "false"),
        (r#"object.subset({"x": ["a", "b"]}, {"x": ["a"]})"#, "true"),
        (r#"object.subset({"x": {"a", "b"}}, {"x": {"a"}})"#, "true"),
    ] {
        assert_eq!(super::p(&format!("p := {call}")), answer, "{call}");
    }
}

/// Neither the machine's time zone nor its time zone files affect a result.
#[test]
fn time_zones_come_from_no_file_and_no_variable() {
    const INSIDE: &str = "REGO_RUST_TEST_ZONES";
    if std::env::var_os(INSIDE).is_none() {
        // The variables are read when a process starts, so the test runs itself
        // again.
        let zones = std::env::temp_dir().join(format!("rego-rust-zones-{}", std::process::id()));
        std::fs::create_dir_all(zones.join("Fake")).unwrap();
        let mut zone = b"TZif".to_vec();
        zone.extend([0; 16]);
        // A time zone file with one zone, `A`, which is one hour ahead of UTC.
        for count in [0_u32, 0, 0, 0, 1, 2] {
            zone.extend(count.to_be_bytes());
        }
        zone.extend([0, 0, 14, 16, 0, 0, b'A', 0]);
        std::fs::write(zones.join("Fake/Zone"), zone).unwrap();
        let name = "builtins::time_zones_come_from_no_file_and_no_variable";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(INSIDE, "1")
            .env("TZ", "Asia/Tokyo")
            .env("TZDIR", &zones)
            .output();
        std::fs::remove_dir_all(&zones).unwrap();
        let run = run.unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stdout)
        );
        assert!(String::from_utf8_lossy(&run.stdout).contains("1 passed"));
        return;
    }
    assert_eq!(p("p := time.clock([0, \"Local\"])"), "[0, 0, 0]");
    assert_eq!(p("p := time.clock([0, \"Asia/Tokyo\"])"), "[9, 0, 0]");
    assert_eq!(p("p := time.clock([0, \"Fake/Zone\"])"), "undefined");
    assert_eq!(p("p := time.clock([0, \"../Asia/Tokyo\"])"), "undefined");
}
