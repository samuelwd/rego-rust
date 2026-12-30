//! Tests of how many steps the type check counts and which results it caches.
//! No policy shows either directly.

use super::form::{Former, Head, Term};
use super::*;
use crate::error::Location;
use crate::ir;

const MANY: u64 = 1 << 40;

/// Returns how many steps the meter counts while `run` runs.
fn steps<T>(run: impl FnOnce(&Meter) -> T) -> u64 {
    let meter = Meter::of(MANY);
    run(&meter);
    MANY - meter.left()
}

fn number(n: usize) -> Value {
    Value::from(i64::try_from(n).expect("a small number"))
}

/// Returns a new array of `n` numbers, which shares no storage with other
/// values.
fn long(n: usize) -> Value {
    Value::array((0..n).map(number).collect())
}

fn keyed(meter: &Meter, key: Value) -> Type {
    Type::object(meter, vec![(key, Some(Type::Number))], None)
}

/// A key can be as long as the source. Creating, comparing, or finding a key
/// counts steps in proportion to its length.
#[test]
fn a_key_counts_by_its_length() {
    const LONG: usize = 100_000;
    type Work = fn(&Meter, usize);
    let all: [(&str, Work); 10] = [
        ("made, of a set", |meter, n| {
            let set = Value::set((0..n).map(number).collect());
            as_key(meter, &set);
        }),
        ("looked at, of an array", |meter, n| {
            as_key(meter, &long(n));
        }),
        ("made, of a term", |meter, n| {
            let items = (0..n).map(|n| Term::Const(number(n))).collect();
            check::constant(meter, &Term::Array(items));
        }),
        ("made, of long terms", |meter, n| {
            let items = vec![Term::Const(long(n)), Term::Const(long(n))];
            check::constant(meter, &Term::Set(items));
        }),
        ("of a type", |meter, n| drop(keyed(meter, long(n)))),
        ("compared", |meter, n| {
            let free = Meter::of(MANY);
            let (a, b) = (keyed(&free, long(n)), keyed(&free, long(n)));
            assert!(compare(meter, Some(&a), Some(&b)).is_eq());
        }),
        ("looked for", |meter, n| {
            let object = keyed(&Meter::of(MANY), long(n));
            assert!(select(meter, &object, &long(n)).is_some());
        }),
        ("looked for in one of several", |meter, n| {
            let free = Meter::of(MANY);
            let each = |at| Some(keyed(&free, number(at)));
            let mut of = Some(keyed(&free, long(n)));
            for at in 0..20 {
                of = or(&free, of, each(at));
            }
            assert!(select(meter, &of.expect("a type"), &long(n)).is_some());
        }),
        ("unified", |meter, n| {
            let free = Meter::of(MANY);
            let (a, b) = (keyed(&free, long(n)), keyed(&free, long(n)));
            assert!(unifies(meter, Some(&a), Some(&b)));
        }),
        ("on a path", |meter, n| {
            let mut tree = Tree::default();
            tree.put(meter, Head::Data, &[long(n)], Type::Number);
            assert!(tree.at(meter, Head::Data, &[long(n)]).is_some());
        }),
    ];
    for (what, work) in all {
        let (few, once, twice) = (
            steps(|meter| work(meter, 10)),
            steps(|meter| work(meter, LONG)),
            steps(|meter| work(meter, 2 * LONG)),
        );
        // One step covers at most a few dozen numbers.
        assert!(once > few + LONG as u64 / 100, "{what}: {few}, {once}");
        assert!(twice > once + LONG as u64 / 100, "{what}: {once}, {twice}");
    }
}

/// The arguments are formed again for each `else`. Forming a term counts more
/// steps than reading it.
#[test]
fn each_else_counts_its_arguments() {
    const TERMS: usize = 1000;
    let formed = |elses: usize| {
        let one = || ir::Term::Const(number(1));
        let branch = |_| ir::Branch {
            at: 0,
            value: one(),
            stmts: Vec::new(),
        };
        let rule = ir::Rule {
            location: Location::default(),
            tail: Vec::new(),
            member: None,
            args: vec![ir::Term::Array((0..TERMS).map(|_| one()).collect())],
            branches: (0..=elses).map(branch).collect(),
        };
        steps(|meter| {
            Former::new(meter, &[], &[], 0, true).rule(rule, Vec::new(), Vec::new());
        })
    };
    let (few, many) = (formed(10), formed(20));
    assert!(many - few > 10 * 4 * TERMS as u64, "{few}, {many}");
}

/// Listing the parts of a term counts steps for each part, every time it is
/// done.
#[test]
fn parts_count_by_how_many_they_are() {
    let of = |n: usize| steps(|meter| check::listed(meter, 0..n));
    assert!(of(200_000) > of(100_000) + 10_000);
}

/// Each statement here needs the variable that the next statement defines.
/// Every pass over the remaining statements therefore places only the last of
/// them, and the count grows with the square of their number.
#[test]
fn statements_that_wait_count_each_time() {
    let ordered = |n: usize| {
        let var = |at: usize| ir::Term::Var(at.try_into().expect("a small number"));
        let abs = crate::builtins::find("abs").expect("a function");
        let one = |at: usize| ir::Stmt {
            location: Location::default(),
            with: Vec::new(),
            kind: ir::Kind::Assign(
                var(at),
                match at + 1 == n {
                    true => ir::Term::Const(number(1)),
                    false => ir::Term::Call(ir::Callee::Builtin(abs), vec![var(at + 1)], 0),
                },
            ),
        };
        steps(|meter| Former::new(meter, &[], &[], n, false).query((0..n).map(one).collect()))
    };
    let (few, many) = (ordered(200), ordered(400));
    assert!(many > 3 * few, "{few}, {many}");
}

/// A type caches answers about its parts, and an engine's queries share the
/// types of its policy. An answer that was computed after the meter ran out may
/// be wrong, so it must not be cached for later callers.
#[test]
fn an_answer_of_a_spent_check_is_not_kept() {
    let free = Meter::of(MANY);
    let text = |n: usize| Value::string(format!("k{n}"));
    // The type at position `n`: a number up to 37, a string at 38, and a
    // boolean at 39. An answer that stops early can lack the last types.
    let one = |n: usize| match n {
        38 => Some(Type::String),
        39 => Some(Type::Boolean),
        _ => Some(Type::Number),
    };
    let array = || Type::array(&free, (0..40).map(one).collect(), None);
    let object = || Type::object(&free, (0..40).map(|n| (text(n), one(n))).collect(), None);
    let either = || {
        let each = |n| Type::object(&free, vec![(text(n % 20), one(n))], None);
        (0..40).fold(None, |all, n| or(&free, all, Some(each(n))))
    };
    type Ask = fn(&Meter, &Type) -> Known;
    let asks: [(&str, Type, Ask); 5] = [
        ("an array's items", array(), values),
        ("an object's values", object(), values),
        ("an object's keys", object(), keys),
        ("the values of several", either().expect("a type"), values),
        (
            "what a key finds",
            either().expect("a type"),
            |meter, of| select(meter, of, &Value::string("k19")),
        ),
    ];
    let fresh = |of: &Type| match of {
        Type::Array(_) => array(),
        Type::Object(_) => object(),
        _ => either().expect("a type"),
    };
    let shown = |of: &Known| write::short(of.as_ref());
    for (what, of, ask) in &asks {
        let right = shown(&ask(&free, of));
        assert_ne!(right, "unknown", "{what}");
        let all = steps(|meter| ask(meter, &fresh(of)));
        for left in 0..=all {
            let shared = fresh(of);
            ask(&Meter::of(left), &shared);
            assert_eq!(
                shown(&ask(&free, &shared)),
                right,
                "{what}, {left} of {all}"
            );
        }
    }
    // The types of all rules as one object type.
    let tree = || {
        let mut tree = Tree::default();
        for n in 0..40 {
            let kind = one(n).expect("a type");
            tree.insert(&free, &[text(n % 8), text(n)], kind);
        }
        tree
    };
    let all_of = |meter: &Meter, tree: &Tree| {
        let start = tree.start(Head::Data).expect("a rule");
        tree.all(meter, start).to_string()
    };
    let right = all_of(&free, &tree());
    assert!(right.contains("boolean"), "{right}");
    for left in 0..=steps(|meter| all_of(meter, &tree())) {
        let shared = tree();
        all_of(&Meter::of(left), &shared);
        assert_eq!(all_of(&free, &shared), right, "{left}");
    }
}
