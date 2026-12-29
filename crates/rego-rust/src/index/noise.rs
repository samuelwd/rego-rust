//! Whether evaluating something could be noticed when it gives no value: by an
//! error that ends the evaluation. What comes before the condition a rule is
//! passed over by must make no noise, or the index would hide the error.
//!
//! The answers err on the loud side. The limits are left out: they count the
//! work that is done.

use crate::ir::Callee;
use crate::plan::{Expr, Group, Iter, Key, Node, Pattern, Root, Rule, Step, may_clash};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Noise {
    None,
    /// An error in strict mode alone: a built-in fails.
    Strict,
    /// An error in either mode, or it is not known.
    #[default]
    Any,
}

/// How deep expressions, and rules that read other rules, are followed.
const DEEPEST: u32 = 200;

/// Built-ins that never fail.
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

/// Built-ins whose every failure is an error of strict mode alone. Left out are
/// those with an error of this engine's own: `replace`, the decoders, `walk`
/// and what compiles a pattern.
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

/// Whether a built-in never fails.
pub fn is_silent(builtin: &str) -> bool {
    SILENT.contains(&builtin)
}

pub struct Listener<'p> {
    pub nodes: &'p [Node],
    pub groups: &'p [Group],
    pub functions: &'p [Group],
    /// What is known of each group, and after them of each function.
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

    /// Of a rule's or a function's whole value.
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
        // Refused at load: no rule reads itself, so nothing changes this later.
        self.known[at] = Some(noise);
        noise
    }

    /// Of evaluating every rule, whatever their values are.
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

    /// Whether the rules can never give two values where one is wanted.
    fn agrees(&self, group: &Group) -> bool {
        if group.partial {
            // A set takes any member. An object may get two values for a key.
            return group.set && self.nodes[group.node].children.is_empty();
        }
        if group.same.is_some() || group.rules.is_empty() {
            return true;
        }
        // One rule with one way through each body has one value.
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
            // It may put anything in a function's place.
            Step::With(..) => Noise::Any,
            // Whoever gets the messages can tell.
            Step::Print(_) => Noise::Any,
            Step::Fail => Noise::None,
        })
    }

    fn iter(&mut self, iter: &Iter) -> Noise {
        // What is looked up stands in the guards, in `out` or in the steps
        // behind too, and is listened to there. A rule's value among it is
        // that of the very next step, and is asked for when a member comes
        // through all of the iteration, as there.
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
                    // A package's value is that of everything in it.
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
            // Two keys that come out equal are an error.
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
            // Two values for one key, or for one part of a text.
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

    /// One that read no string that is not UTF-8 would end the evaluation, and
    /// the index could hide that.
    #[test]
    fn what_is_said_to_be_quiet_reads_any_string() {
        for name in SILENT.iter().chain(STRICT) {
            let builtin = builtins::find(name).unwrap_or_else(|| panic!("no built-in {name}"));
            assert!(builtin.raw.is_some(), "{name}");
        }
    }
}
