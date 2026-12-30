//! The rule index changes no answer. The test evaluates made-up policies with
//! many rules of one name, with and without the index, in strict mode and not.

use rego_rust_bench::calls::Draw;
use rego_rust_bench::groups::made;
use rego_rust_bench::indexed::{Counts, check};

#[test]
fn the_index_changes_no_answer() {
    let mut counts = Counts::default();
    for seed in 1..=8 {
        let mut draw = Draw::new(seed);
        for _ in 0..100 {
            check(&made(&mut draw), &mut counts);
        }
    }
    println!("{counts}");
    // `check` has printed each difference with its policy and input.
    assert_eq!(counts.differ, 0, "{counts}");
    // Policies that never use the index would prove nothing. Some never do,
    // because the index doesn't use a reference with a key such as `1e0`.
    assert!(counts.refused * 10 < counts.policies, "{counts}");
    assert!(counts.indexed * 10 > counts.policies * 7, "{counts}");
    assert!(counts.shorter * 10 > counts.evaluations / 7, "{counts}");
}
