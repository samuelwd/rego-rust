//! The compiled form of a policy, which the evaluator runs. The steps are in the order in
//! which they run, every variable is a slot, and every reference to a rule is a node in
//! the tree of rules.
//!
//! Because the steps are ordered, the compiler knows at each step whether a variable has
//! a value. A step therefore either reads a slot or writes it. Going back to try another
//! value requires no undo: the step writes the slot again.

use crate::error::{At, Location};
use crate::index::{Index, Noise};
use crate::ir::Callee;
use crate::value::{Source, Value};
use std::cmp::Ordering;

pub type Slot = u32;
pub type NodeId = usize;
pub type GroupId = usize;

/// An expression, which has one value or is undefined.
#[derive(Clone, Debug)]
pub enum Expr {
    Const(Value),
    Slot(Slot),
    /// A reference whose keys all have a known value when it is evaluated.
    Ref(Box<(Root, Vec<Expr>)>),
    Array(Vec<Expr>),
    Set(Vec<Expr>),
    Object(Vec<(Expr, Expr)>),
    ArrayCompr(Box<Compr>),
    SetCompr(Box<Compr>),
    ObjectCompr(Box<Compr>),
    Compare(Op, Box<(Expr, Expr)>),
    Call(Box<Call>),
    Template(Vec<TextPart>),
}

#[derive(Clone, Debug)]
pub struct Call {
    pub callee: Callee,
    pub args: Box<[Expr]>,
    pub at: At,
}

/// Returns whether two entries of an object can have the same key at evaluation time,
/// which is an error if their values differ.
pub fn may_clash(entries: &[(Expr, Expr)]) -> bool {
    entries.len() > 1 && !entries.iter().all(|(key, _)| matches!(key, Expr::Const(_)))
}

#[derive(Clone, Debug)]
pub struct Compr {
    pub steps: Box<[Step]>,
    /// The key of an object comprehension. `None` for other comprehensions.
    pub key: Option<Expr>,
    pub head: Expr,
    /// The source location for errors in the comprehension's result, such as conflicting
    /// values for the same object key.
    pub at: At,
}

#[derive(Clone, Debug)]
pub enum TextPart {
    Text(String),
    Term(Compr),
}

/// Where a reference starts.
#[derive(Clone, Debug)]
pub enum Root {
    Input,
    /// The data given to the evaluation, for a path that has no rule at it, above it, or
    /// below it.
    Data,
    /// A node in the tree of rules, combined with the data given at the same path.
    Node(NodeId),
    Slot(Slot),
    Expr(Expr),
}

impl Root {
    /// Returns how the first key after the root is looked up. This doesn't apply to
    /// `Root::Node`, where the answer depends on the place in the tree of rules.
    pub fn source(&self) -> Source {
        match self {
            Root::Data => Source::Data,
            _ => Source::Value,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    pub fn of(builtin: &str) -> Option<Op> {
        Some(match builtin {
            "equal" => Op::Eq,
            "neq" => Op::Ne,
            "lt" => Op::Lt,
            "lte" => Op::Le,
            "gt" => Op::Gt,
            "gte" => Op::Ge,
            _ => return None,
        })
    }

    /// Returns whether the comparison holds for two values whose order is `order`.
    pub fn fits(self, order: Ordering) -> bool {
        match self {
            Op::Eq => order == Ordering::Equal,
            Op::Ne => order != Ordering::Equal,
            Op::Lt => order == Ordering::Less,
            Op::Le => order != Ordering::Greater,
            Op::Gt => order == Ordering::Greater,
            Op::Ge => order != Ordering::Less,
        }
    }

    pub fn holds(self, a: &Value, b: &Value) -> bool {
        match self {
            Op::Eq => a == b,
            Op::Ne => a != b,
            Op::Lt => a.cmp(b) == Ordering::Less,
            Op::Le => a.cmp(b) != Ordering::Greater,
            Op::Gt => a.cmp(b) == Ordering::Greater,
            Op::Ge => a.cmp(b) != Ordering::Less,
        }
    }

    /// Returns the steps to count before the two values are compared.
    #[inline]
    pub fn steps(self, a: &Value, b: &Value) -> u64 {
        match self {
            Op::Eq | Op::Ne => a.equating(b),
            Op::Lt | Op::Le | Op::Gt | Op::Ge => a.comparing(b),
        }
    }

    /// Returns the operator that gives the same result with the sides exchanged.
    pub fn mirrored(self) -> Op {
        match self {
            Op::Lt => Op::Gt,
            Op::Le => Op::Ge,
            Op::Gt => Op::Lt,
            Op::Ge => Op::Le,
            same => same,
        }
    }
}

/// A pattern to match a value against. Matching can write slots.
#[derive(Clone, Debug)]
pub enum Pattern {
    Any,
    Bind(Slot),
    Eq(Expr),
    Array(Vec<Pattern>),
    Object(Vec<(Expr, Pattern)>),
}

/// One key of a reference that can have several values.
#[derive(Clone, Debug)]
pub enum Key {
    /// A key with a known value, which is looked up.
    At(Expr),
    /// An unknown key: the iteration goes through every key that matches the pattern.
    Each(Pattern),
}

/// A test that an iteration makes on each value in place, before the value is copied.
#[derive(Clone, Debug)]
pub struct Guard {
    /// The constant keys that lead from the value to its tested part.
    pub path: Vec<Value>,
    pub op: Op,
    /// The other side of the comparison, whose value is known before the iteration
    /// starts.
    pub other: Expr,
}

#[derive(Clone, Debug)]
pub enum Step {
    /// The expression has a value other than `false`.
    Test(Expr),
    /// The expression has a value.
    Defined(Expr),
    /// The expression's value matches the pattern.
    Match(Pattern, Expr),
    /// Goes through every value of the reference.
    Iter(Box<Iter>),
    /// Goes through every path and value in the expression's value (`walk`).
    Walk(Expr, Pattern),
    Every(Box<Every>),
    /// Holds if these steps have no solution.
    Not(Vec<Step>),
    /// Holds once if these steps have at least one solution.
    Once(Vec<Step>),
    /// Holds once if the first steps have a solution or, failing that, the second steps
    /// have one.
    Or(Vec<Step>, Vec<Step>),
    With(Vec<Change>, Vec<Step>),
    /// Calls `print`. This step always holds.
    Print(Box<Print>),
    Fail,
}

/// A call of `print`, for a host that receives the messages.
#[derive(Clone, Debug)]
pub struct Print {
    pub location: Location,
    /// The arguments. An argument can have several values or none.
    pub args: Vec<Compr>,
}

#[derive(Clone, Debug)]
pub struct Iter {
    pub root: Root,
    pub path: Vec<Key>,
    pub guards: Vec<Guard>,
    pub out: Pattern,
    /// The equality tests that a table can look up, if there are any.
    pub find: Option<crate::lookup::Find>,
}

impl Iter {
    /// Returns whether iterating over the reference only reads values, without evaluating
    /// a call or a rule.
    pub fn only_reads(&self) -> bool {
        let known = |key: &Key| match key {
            Key::At(expr) => expr.is_plain(),
            Key::Each(pattern) => matches!(pattern, Pattern::Any | Pattern::Bind(_)),
        };
        matches!(self.root, Root::Input | Root::Data | Root::Slot(_)) && self.path.iter().all(known)
    }
}

#[derive(Clone, Debug)]
pub struct Every {
    pub domain: Expr,
    pub key: Option<Slot>,
    pub value: Option<Slot>,
    pub steps: Vec<Step>,
}

/// One `with` modifier.
#[derive(Clone, Debug)]
pub enum Change {
    Input(Vec<Value>, Expr),
    Data(Vec<Value>, Expr),
    /// Replaces a built-in function or a policy's function with another function or a
    /// value.
    Call(Callee, CallBy),
}

#[derive(Clone, Debug)]
pub enum CallBy {
    Call(Callee),
    /// A value that is evaluated once, before the statement's `with` takes effect.
    Value(Expr),
    /// A rule or package of the policy, which is evaluated at each call, with the
    /// replacements that are in effect there.
    Late(Expr),
}

#[derive(Debug)]
pub struct Rule {
    pub slots: usize,
    pub args: Vec<Pattern>,
    pub branches: Vec<Branch>,
}

/// A rule's body, or one of its `else`s, with its value.
#[derive(Debug)]
pub struct Branch {
    pub steps: Vec<Step>,
    /// The keys of the head, starting with the first key that isn't a constant.
    pub tail: Vec<Expr>,
    /// The location of the rule or `else`.
    pub at: At,
    /// Whether the value is a member of a set rather than the value itself.
    pub member: bool,
    pub value: Expr,
}

/// All rules with the same name (or the same path of constant keys), or all definitions
/// of a function.
#[derive(Debug, Default)]
pub struct Group {
    pub name: String,
    /// The group's node in the tree of rules.
    pub node: NodeId,
    pub rules: Vec<Rule>,
    pub default: Option<Rule>,
    /// Whether the rules are partial: each adds members to one set or object.
    pub partial: bool,
    /// Whether the partial rules define a set.
    pub set: bool,
    pub arity: usize,
    /// The constant value, if every rule has the same one. The evaluation of the group can
    /// then stop at the first rule that holds.
    pub same: Option<Value>,
    /// Whether evaluating the rules can end the evaluation with an error or write a
    /// message: never, only in strict mode, or in both modes.
    pub noise: Noise,
    /// Whether evaluating the rules twice can give different values.
    pub varies: bool,
    /// Finds the rules that might hold for an input. If `None`, no rule is ruled out
    /// beforehand.
    pub index: Option<Index>,
}

/// A place in `data` at which there is a rule or a package, or that leads to one.
#[derive(Debug, Default)]
pub struct Node {
    pub path: Vec<Value>,
    pub children: std::collections::BTreeMap<Value, NodeId>,
    pub rules: Option<GroupId>,
    /// Whether this is the name of a function. Such a node isn't a document: it has no
    /// value and no children.
    pub function: bool,
    pub package: bool,
    /// The children that are a rule or function, or have one below them, in the order of
    /// their keys.
    pub leading: Vec<(Value, NodeId)>,
    /// Whether the node is a rule or function, or has one below it that is reached
    /// through string keys only.
    pub named: bool,
}

impl Pattern {
    /// Adds the slots that the pattern writes to `out`.
    pub fn binds(&self, out: &mut Vec<Slot>) {
        match self {
            Pattern::Bind(slot) => out.push(*slot),
            Pattern::Array(items) => items.iter().for_each(|i| i.binds(out)),
            Pattern::Object(entries) => entries.iter().for_each(|(_, v)| v.binds(out)),
            Pattern::Any | Pattern::Eq(_) => {}
        }
    }

    /// Returns the steps to count for matching a value, without the steps of nested
    /// patterns. A short pattern counts none. It is part of the step that tests it, so a
    /// lookup, which skips members that such a pattern refuses, still counts the same
    /// steps as the loop.
    pub fn steps(&self) -> u64 {
        const SHORT: usize = 8;
        let nested = |part: &Pattern| matches!(part, Pattern::Array(_) | Pattern::Object(_));
        let (length, short) = match self {
            Pattern::Any | Pattern::Bind(_) | Pattern::Eq(_) => return 0,
            Pattern::Array(items) => (
                items.len(),
                items.len() <= SHORT && !items.iter().any(nested),
            ),
            Pattern::Object(entries) => (
                entries.len(),
                entries.len() <= SHORT && !entries.iter().any(|(_, value)| nested(value)),
            ),
        };
        if short { 0 } else { length as u64 }
    }

    /// Returns whether two keys of an object pattern can turn out to be equal, which ends
    /// the evaluation with an error. Constant keys can't, because equal constants were
    /// already merged when the policy was read.
    pub fn may_repeat_a_key(&self) -> bool {
        let known = |(key, _): &(Expr, _)| matches!(key, Expr::Const(_));
        matches!(self, Pattern::Object(entries) if entries.len() > 1 && !entries.iter().all(known))
    }
}

impl Expr {
    /// Returns whether evaluating the expression only reads values, without evaluating a
    /// call or a rule.
    pub fn is_plain(&self) -> bool {
        match self {
            Expr::Const(_) | Expr::Slot(_) => true,
            Expr::Ref(r) => {
                matches!(r.0, Root::Input | Root::Slot(_) | Root::Data)
                    && r.1
                        .iter()
                        .all(|k| matches!(k, Expr::Const(_) | Expr::Slot(_)))
            }
            _ => false,
        }
    }

    /// Adds the slots that a plain expression reads to `out`.
    pub fn slots(&self, out: &mut Vec<Slot>) {
        match self {
            Expr::Slot(slot) => out.push(*slot),
            Expr::Ref(r) => {
                if let Root::Slot(slot) = r.0 {
                    out.push(slot);
                }
                r.1.iter().for_each(|k| k.slots(out));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The locations for error messages fit into space that the plan's structs already
    /// had, so they don't make the plan larger or slower to go through.
    #[test]
    fn a_place_takes_no_room_in_the_plan() {
        assert!(size_of::<Call>() <= size_of::<(Callee, Vec<Expr>)>());
        assert!(size_of::<Compr>() <= size_of::<(Vec<Step>, Option<Expr>, Expr)>());
        assert!(size_of::<Branch>() <= size_of::<(Vec<Step>, Vec<Expr>, bool, Expr)>());
        assert_eq!(size_of::<TextPart>(), size_of::<Compr>());
        let error = size_of::<(crate::EvalCode, String)>();
        assert_eq!(size_of::<crate::error::Fault>(), error);
    }
}
