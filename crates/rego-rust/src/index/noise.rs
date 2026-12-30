//! Determines how evaluating a part of the plan can be noticed even if the part is
//! undefined: by an error that ends the evaluation, or by a message of `print`. This is
//! called the part's noise. The index can use a condition to skip a rule only if
//! earlier steps can't produce an error or a message in the current mode. Outside
//! strict mode, an earlier step with `Noise::Strict` is harmless.
//!
//! In doubt, the answer is more noise, never less. Errors from exceeded limits don't
//! count as noise, because the limits depend on the work that is actually done.

use crate::ir::Callee;
use crate::plan::{Expr, Group, Iter, Key, Node, Pattern, Root, Rule, Step, may_clash};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Noise {
    /// No error is possible.
    None,
    /// An error is possible only in strict mode, because a built-in function can fail.
    Strict,
    /// An error or a `print` message is possible in either mode, or the noise
    /// is unknown.
    #[default]
    Any,
}

/// The maximum nesting depth to which expressions, and rules that read other rules, are
/// followed. Anything deeper counts as [`Noise::Any`].
const DEEPEST: u32 = 200;

/// Built-in functions that never fail.
const SILENT: &[&str] = &[
    "internal.member_2",
    "internal.member_3",
    "is_array",
    "is_boolean",
    "is_null",
    "is_number",
    "is_object",
    "is_set",
    "is_string",
    "type_name",
];

/// Built-in functions whose failures are errors only in strict mode. Functions that can
/// also fail with an error of this engine's own are left out: `replace`, the decoders,
/// `walk`, and the functions that compile a pattern.
const STRICT: &[&str] = &[
    "plus",
    "minus",
    "mul",
    "div",
    "rem",
    "abs",
    "ceil",
    "floor",
    "round",
    "to_number",
    "format_int",
    "count",
    "sum",
    "product",
    "max",
    "min",
    "sort",
    "and",
    "or",
    "union",
    "intersection",
    "array.concat",
    "array.reverse",
    "array.slice",
    "object.get",
    "object.keys",
    "concat",
    "contains",
    "startswith",
    "endswith",
    "indexof",
    "lower",
    "upper",
    "split",
    "substring",
    "sprintf",
    "trim",
    "trim_left",
    "trim_right",
    "trim_prefix",
    "trim_suffix",
    "trim_space",
];

/// Returns whether a built-in function never fails.
pub fn is_silent(builtin: &str) -> bool {
    SILENT.contains(&builtin)
}

/// Determines the noise of parts of the plan, and remembers the noise of groups.
pub struct Listener<'p> {
    pub nodes: &'p [Node],
    pub groups: &'p [Group],
    pub functions: &'p [Group],
    /// The noise of each group, if already determined, followed by that of each
    /// function.
    known: Vec<Option<Noise>>,
    depth: u32,
}

impl<'p> Listener<'p> {
    pub fn new(nodes: &'p [Node], groups: &'p [Group], functions: &'p [Group]) -> Listener<'p> {
        Listener {
            nodes,
            groups,
            functions,
            known: vec![None; groups.len() + functions.len()],
            depth: 0,
        }
    }

    /// Returns the noise of evaluating the whole value of a group of rules or of a
    /// function. `at` is a position in `known`.
    fn group(&mut self, at: usize) -> Noise {
        if let Some(known) = self.known[at] {
            return known;
        }
        let group = match at.checked_sub(self.groups.len()) {
            Some(function) => &self.functions[function],
            None => &self.groups[at],
        };
        let noise = if self.agrees(group) {
            self.rules(group)
        } else {
            Noise::Any
        };
        // The result is final: recursive rules are rejected when the policy loads, so
        // this group can't depend on itself.
        self.known[at] = Some(noise);
        noise
    }

    /// Returns the noise of evaluating every rule of the group. Conflicts between the
    /// values of the rules aren't included.
    pub fn rules(&mut self, group: &Group) -> Noise {
        let mut noise = Noise::None;
        for rule in group.rules.iter().chain(&group.default) {
            noise = noise.max(self.rule(rule));
            if noise == Noise::Any {
                break;
            }
        }
        noise
    }

    /// Returns whether the rules can never conflict, that is, give two values where only
    /// one is allowed.
    fn agrees(&self, group: &Group) -> bool {
        if group.partial {
            // Members of a set can't conflict. An object can get two values for a key.
            return group.set && self.nodes[group.node].children.is_empty();
        }
        if group.same.is_some() || group.rules.is_empty() {
            return true;
        }
        // A single rule has only one value if there is only one path through its body
        // and through each `else`.
        let [rule] = group.rules.as_slice() else {
            return false;
        };
        let many = |step: &Step| matches!(step, Step::Iter(_) | Step::Walk(..) | Step::With(..));
        !rule.branches.iter().any(|b| b.steps.iter().any(many))
    }

    fn rule(&mut self, rule: &Rule) -> Noise {
        let mut noise = Noise::None;
        for arg in &rule.args {
            noise = noise.max(self.pattern(arg));
        }
        for branch in &rule.branches {
            noise = noise.max(self.steps(&branch.steps));
            noise = noise.max(self.exprs(&branch.tail));
            noise = noise.max(self.expr(&branch.value));
        }
        noise
    }

    fn steps(&mut self, steps: &[Step]) -> Noise {
        let mut noise = Noise::None;
        for step in steps {
            noise = noise.max(self.step(step));
            if noise == Noise::Any {
                break;
            }
        }
        noise
    }

    pub fn step(&mut self, step: &Step) -> Noise {
        self.deeper(|l| match step {
            Step::Test(expr) | Step::Defined(expr) => l.expr(expr),
            Step::Match(pattern, expr) | Step::Walk(expr, pattern) => {
                l.expr(expr).max(l.pattern(pattern))
            }
            Step::Iter(iter) => l.iter(iter),
            Step::Every(every) => l.expr(&every.domain).max(l.steps(&every.steps)),
            Step::Not(steps) | Step::Once(steps) => l.steps(steps),
            Step::Or(a, b) => l.steps(a).max(l.steps(b)),
            // `with` can replace a function with any other one.
            Step::With(..) => Noise::Any,
            // The host receives the message, so a skipped call would be noticed.
            Step::Print(_) => Noise::Any,
            Step::Fail => Noise::None,
        })
    }

    fn iter(&mut self, iter: &Iter) -> Noise {
        // `find` isn't read, because what it looks up is also in the guards, `out`, or
        // the steps that follow. If it looks up the value of a rule (`Late`), that rule
        // is in the next step. The lookup evaluates the rule only if a member passes the
        // whole iteration, which is also when the next step would evaluate it.
        let Iter {
            root,
            path,
            out,
            guards,
            find: _,
        } = iter;
        let mut noise = self.root(root).max(self.pattern(out));
        for key in path {
            noise = noise.max(match key {
                Key::At(expr) => self.expr(expr),
                Key::Each(pattern) => self.pattern(pattern),
            });
        }
        for guard in guards {
            noise = noise.max(self.expr(&guard.other));
        }
        noise
    }

    fn root(&mut self, root: &Root) -> Noise {
        match root {
            Root::Input | Root::Data | Root::Slot(_) => Noise::None,
            Root::Expr(expr) => self.expr(expr),
            Root::Node(node) => {
                let node = &self.nodes[*node];
                match node.rules {
                    Some(group) if node.children.is_empty() => self.deeper(|l| l.group(group)),
                    // The value of a package contains the values of all rules in it.
                    _ => Noise::Any,
                }
            }
        }
    }

    pub fn pattern(&mut self, pattern: &Pattern) -> Noise {
        self.deeper(|l| match pattern {
            Pattern::Any | Pattern::Bind(_) => Noise::None,
            Pattern::Eq(expr) => l.expr(expr),
            Pattern::Array(items) => l.most(items, Self::pattern),
            // Two key expressions that resolve to the same object key cause an error.
            Pattern::Object(entries) if pattern.may_repeat_a_key() => {
                l.most(entries, |l, (key, value)| l.expr(key).max(l.pattern(value)));
                Noise::Any
            }
            Pattern::Object(entries) => {
                l.most(entries, |l, (key, value)| l.expr(key).max(l.pattern(value)))
            }
        })
    }

    fn exprs(&mut self, exprs: &[Expr]) -> Noise {
        self.most(exprs, Self::expr)
    }

    fn most<T>(&mut self, list: &[T], of: impl Fn(&mut Self, &T) -> Noise) -> Noise {
        list.iter()
            .fold(Noise::None, |noise, item| noise.max(of(self, item)))
    }

    pub fn expr(&mut self, expr: &Expr) -> Noise {
        self.deeper(|l| match expr {
            Expr::Const(_) | Expr::Slot(_) => Noise::None,
            Expr::Ref(reference) => l.root(&reference.0).max(l.exprs(&reference.1)),
            Expr::Array(items) | Expr::Set(items) => l.exprs(items),
            Expr::Object(entries) if may_clash(entries) => Noise::Any,
            Expr::Object(entries) => {
                l.most(entries, |l, (key, value)| l.expr(key).max(l.expr(value)))
            }
            Expr::ArrayCompr(compr) | Expr::SetCompr(compr) => {
                l.steps(&compr.steps).max(l.expr(&compr.head))
            }
            // These fail if a key, or a part of the template string, gets two values.
            Expr::ObjectCompr(_) | Expr::Template(_) => Noise::Any,
            Expr::Compare(_, sides) => l.expr(&sides.0).max(l.expr(&sides.1)),
            Expr::Call(call) => l.exprs(&call.args).max(match call.callee {
                Callee::Func(id) => l.group(l.groups.len() + id),
                Callee::Builtin(builtin) if is_silent(builtin.name) => Noise::None,
                Callee::Builtin(builtin) if STRICT.contains(&builtin.name) => Noise::Strict,
                Callee::Builtin(_) | Callee::Custom(_) => Noise::Any,
            }),
        })
    }

    fn deeper(&mut self, of: impl FnOnce(&mut Self) -> Noise) -> Noise {
        if self.depth == DEEPEST {
            return Noise::Any;
        }
        self.depth += 1;
        let noise = of(self);
        self.depth -= 1;
        noise
    }
}

#[cfg(test)]
mod tests {
    use super::{SILENT, STRICT};
    use crate::builtins;

    /// A built-in function without a `raw` version ends the evaluation if an argument
    /// has a string that isn't UTF-8. If such a function were in one of these lists, the
    /// index could hide that error.
    #[test]
    fn what_is_said_to_be_quiet_reads_any_string() {
        for name in SILENT.iter().chain(STRICT) {
            let builtin = builtins::find(name).unwrap_or_else(|| panic!("no built-in {name}"));
            assert!(builtin.raw.is_some(), "{name}");
        }
    }
}
