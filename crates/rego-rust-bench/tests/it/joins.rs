//! The evaluator uses lookup tables for some loops. Here it evaluates made-up
//! loops repeatedly on the same data. Each evaluation must end exactly as the
//! plain loop does: with the same values, written the same way and in the same
//! order, or with the same error, and after the same number of steps.

use rego_rust::{Engine, Limits, Options, Value, json};
use rego_rust_bench::calls::Draw;
use rego_rust_bench::joins::{BASE, documents, end, rule};

const SEEDS: u64 = 80;
const RULES: usize = 40;

fn plain(options: &Options) -> Options {
    options.clone().with_plain(true)
}

/// Returns the smallest step limit at which the evaluation doesn't end with
/// `budget_exceeded`.
fn steps(run: impl Fn(u64) -> String) -> u64 {
    let (mut low, mut high) = (0, 10_000_000);
    while low < high {
        let middle = u64::midpoint(low, high);
        if run(middle).starts_with("budget_exceeded") {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

#[test]
fn a_lookup_ends_as_the_plain_loop_does() {
    let (mut loaded, mut answered, mut failed, mut tables) = (0, 0, 0, 0);
    for seed in 1..=SEEDS {
        let mut draw = Draw::new(seed);
        let (data_text, input_text) = documents(&mut draw);
        let data = json::parse(&data_text).expect("the data is JSON");
        let input = json::parse(&input_text).expect("the input is JSON");
        for at in 0..RULES {
            let policy = format!("package calls\n\n{}", rule("r", &mut draw));
            let modules = [("base.rego", BASE), ("rule.rego", &*policy)];
            let Ok(engine) = Engine::load(&modules) else {
                continue;
            };
            let query = engine.query("x = data.calls.r").expect("the query loads");
            loaded += 1;
            for strict in [false, true] {
                let options = Options::default().with_strict(strict);
                let want = end(&engine, &query, &data, &input, &plain(&options));
                let is_error = want.starts_with("eval_");
                failed += usize::from(is_error);
                let is_empty = ["", "[]", "set()"].contains(&&*want);
                answered += usize::from(!is_error && !is_empty);
                for time in 0..12 {
                    let got = end(&engine, &query, &data, &input, &options);
                    assert!(
                        got == want,
                        "seed {seed}, rule {at}, time {time}, strict {strict}\n{policy}\ninput {input_text}\ndata {data_text}\nplain: {want}\nquick: {got}"
                    );
                }
                if at % 4 == 0 {
                    let limited = |steps: u64, plain: bool| {
                        let options = options
                            .clone()
                            .with_limits(Limits::default().with_steps(steps))
                            .with_plain(plain);
                        end(&engine, &query, &data, &input, &options)
                    };
                    let enough = steps(|steps| limited(steps, true));
                    for steps in [enough, enough.saturating_sub(1), enough / 2] {
                        assert_eq!(
                            limited(steps, false),
                            limited(steps, true),
                            "seed {seed}, rule {at}, {steps} steps\n{policy}"
                        );
                    }
                }
            }
        }
        tables += usize::from(data.lookup_bytes() > 0);
    }
    // If most rules were refused or had no answer, the test would prove
    // nothing.
    println!("{loaded} rules, {answered} with an answer, {failed} with an error");
    assert!(loaded > 2000 && answered > 1200 && failed > 50);
    assert_eq!(tables, usize::try_from(SEEDS).unwrap_or(0));
}

/// Many evaluations run at the same time on one value that has no lookup table
/// yet.
#[test]
fn evaluations_at_once_share_a_table() {
    let mut draw = Draw::new(77);
    for _ in 0..20 {
        let (data, input) = documents(&mut draw);
        let input = json::parse(&input).expect("the input is JSON");
        let policy = format!("{BASE}\nr := [i | some i, row in data.base.rows; row.f == input.x]");
        let engine = Engine::load(&[("base.rego", &policy)]).expect("the policy loads");
        let query = engine.query("x = data.calls.r").expect("the query loads");
        let read = || -> Value { json::parse(&data).expect("the data is JSON") };
        let (options, shared) = (Options::default(), read());
        let want = end(&engine, &query, &read(), &input, &plain(&options));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..30 {
                        assert_eq!(end(&engine, &query, &shared, &input, &options), want);
                    }
                });
            }
        });
        assert!(shared.lookup_bytes() > 0);
    }
}
