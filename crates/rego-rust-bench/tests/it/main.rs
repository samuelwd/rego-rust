//! This project's own cases, in the format of OPA's cases: `cases/ours`. They
//! run here as part of the branch checks, and also in the conformance runner
//! together with OPA's cases.

mod groups;
mod joins;
mod known;

use rego_rust_bench::cases::{load, ours_dir};
use rego_rust_bench::engines::{Verdict, judge, ours};

#[test]
fn every_case_of_ours_passes() {
    let cases = load(&ours_dir()).expect("our cases are read");
    assert!(!cases.is_empty());
    for case in &cases {
        assert!(
            case.note.starts_with("RR-"),
            "{}: {} is not marked as ours",
            case.id,
            case.note
        );
        let answer = ours(case);
        assert_eq!(
            judge(case, &answer, true),
            Verdict::Passed,
            "{}: {answer:?}",
            case.note
        );
    }
}

/// Checks that the policies in the fuzz targets load. The branch checks only
/// compile these targets. With a policy that doesn't load, a target would stop
/// before its first input.
#[test]
fn the_policies_of_the_fuzz_targets_load() {
    let target = include_str!("../../../../fuzz/fuzz_targets/builtins.rs");
    let policy = |name: &str| {
        let start = format!("const {name}: &str = \"");
        let text = target.split_once(&start).expect("the policy").1;
        let text = text.split_once("\";\n").expect("its end").0;
        text.replace("\\\"", "\"")
    };
    let (rules, fixed) = (policy("POLICY"), policy("FIXED"));
    rego_rust::Engine::load(&[("fuzz.rego", &rules), ("fixed.rego", &fixed)]).expect("they load");
}
