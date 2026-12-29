//! Made-up policies whose rules may or may not exist, load or hold: what a
//! policy says about who may do what goes wrong first where a rule holds that
//! OPA refuses or gives no value.

mod functions;
mod heads;
mod mocks;
mod safety;
mod scopes;

use crate::calls::Draw;

/// A policy with what is asked of it.
pub struct Case {
    /// The first is `package t`.
    pub modules: Vec<String>,
    pub data: &'static str,
    pub input: &'static str,
    /// Paths, such as `data.t.p`.
    pub asked: Vec<String>,
}

type Maker = fn(&mut Draw) -> Case;

/// The kinds of policies: the letter a case's name starts with, and its maker.
pub const KINDS: [(char, Maker); 5] = [
    ('h', heads::case),
    ('s', safety::case),
    ('f', functions::case),
    ('n', scopes::case),
    ('w', mocks::case),
];

impl Draw {
    /// Whether something happens that does so many times in a hundred.
    fn chance(&mut self, of_100: usize) -> bool {
        self.below(100) < of_100
    }

    /// So many different members of a list, in any order.
    fn some_of<'t>(&mut self, list: &[&'t str], count: usize) -> Vec<&'t str> {
        let mut left = list.to_vec();
        let taken = count.min(left.len());
        (0..taken)
            .map(|_| left.swap_remove(self.below(left.len())))
            .collect()
    }
}

/// Adds rules `q0`, `q1` and so on, to the policy or `apart` from it, and the
/// policy to the modules.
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
