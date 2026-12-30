//! Made-up policies whose rules may or may not exist, load, or hold. For an
//! authorization policy, the most serious fault is a rule that holds here while
//! OPA refuses the policy or gives the rule no value.

mod functions;
mod heads;
mod mocks;
mod safety;
mod scopes;

use crate::calls::Draw;

/// A policy with the questions about it.
pub struct Case {
    /// The policy's modules. The first one is `package t`.
    pub modules: Vec<String>,
    pub data: &'static str,
    pub input: &'static str,
    /// Paths, such as `data.t.p`.
    pub asked: Vec<String>,
}

type Maker = fn(&mut Draw) -> Case;

/// The kinds of policies. Each has the letter that starts its cases' names, and
/// the function that makes a case.
pub const KINDS: [(char, Maker); 5] = [
    ('h', heads::case),
    ('s', safety::case),
    ('f', functions::case),
    ('n', scopes::case),
    ('w', mocks::case),
];

impl Draw {
    /// Returns `true` with a probability of `of_100` percent.
    fn chance(&mut self, of_100: usize) -> bool {
        self.below(100) < of_100
    }

    /// Returns up to `count` different members of a list, in random order.
    fn some_of<'t>(&mut self, list: &[&'t str], count: usize) -> Vec<&'t str> {
        let mut left = list.to_vec();
        let taken = count.min(left.len());
        (0..taken)
            .map(|_| left.swap_remove(self.below(left.len())))
            .collect()
    }
}

/// Adds the rules `q0`, `q1`, and so on to the policy, or to a package of their
/// own if `apart` is true. Then puts the policy first in the modules.
fn ask(
    questions: Vec<String>,
    apart: bool,
    lines: &mut Vec<String>,
    asked: &mut Vec<String>,
    modules: &mut Vec<String>,
) {
    let package = if apart { "q" } else { "t" };
    asked.extend((0..questions.len()).map(|at| format!("data.{package}.q{at}")));
    if apart {
        modules.push(format!("package q\n{}\n", questions.join("\n")));
    } else {
        lines.extend(questions);
    }
    modules.insert(0, lines.join("\n") + "\n");
}
