//! The compiled form the evaluator runs: steps in the order they run in,
//! every variable a slot, every reference to a rule its node in the tree.
//!
//! After ordering, whether a variable has a value at a given step is known
//! before anything runs. So a step either reads a slot or writes it, and
//! going back to try another value needs nothing undone: the step writes the
//! slot again.

use crate::error::{At, Location};
use crate::index::{Index, Noise};
use crate::ir::Callee;
use crate::value::{Source, Value};
use std::cmp::Ordering;

pub type Slot = u32;
pub type NodeId = usize;
pub type GroupId = usize;

/// Something with one value, or none.
#[derive(Clone, Debug)]
pub enum Expr {
    Const(Value),
    Slot(Slot),
    /// A reference with every key known.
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

/// Whether two entries of an object may turn out to have the same key, which
/// is an error when their values differ.
pub fn may_clash(entries: &[(Expr, Expr)]) -> bool {
    entries.len() > 1 && !entries.iter().all(|(key, _)| matches!(key, Expr::Const(_)))
}

#[derive(Clone, Debug)]
pub struct Compr {
    pub steps: Box<[Step]>,
    /// An object comprehension's key.
    pub key: Option<Expr>,
    pub head: Expr,
    /// Where an error of what it makes is.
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
    /// The data given, at a path no rule is at, above or below.
    Data,
    /// A place in the tree of rules, with the data given there.
    Node(NodeId),
    Slot(Slot),
    Expr(Expr),
}

impl Root {
    /// How the first step down from it is taken. A node of the tree of rules
    /// has an answer of its own, for each place in it.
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

    /// Whether it holds for two values in this order.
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

    /// The steps to count before it is asked of these.
    #[inline]
    pub fn steps(self, a: &Value, b: &Value) -> u64 {
        match self {
            Op::Eq | Op::Ne => a.equating(b),
            Op::Lt | Op::Le | Op::Gt | Op::Ge => a.comparing(b),
        }
    }

    /// The same question with its sides exchanged.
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

/// What a value is matched against. Matching may write slots.
#[derive(Clone, Debug)]
pub enum Pattern {
    Any,
    Bind(Slot),
    Eq(Expr),
    Array(Vec<Pattern>),
    Object(Vec<(Expr, Pattern)>),
}

/// One key of a reference that has several values.
#[derive(Clone, Debug)]
pub enum Key {
    /// Known: a lookup.
    At(Expr),
    /// Not known: every key that matches.
    Each(Pattern),
}

/// A test an iteration makes on each value in place, before it copies it.
#[derive(Clone, Debug)]
pub struct Guard {
    /// Constant keys below the value.
    pub path: Vec<Value>,
    pub op: Op,
    /// Known before the iteration starts.
    pub other: Expr,
}

#[derive(Clone, Debug)]
pub enum Step {
    /// The expression has a value, and it is not `false`.
    Test(Expr),
    /// The expression has a value.
    Defined(Expr),
    /// The expression's value matches the pattern.
    Match(Pattern, Expr),
    /// Every value the reference has.
    Iter(Box<Iter>),
    /// Every path and value below the expression's (`walk`).
    Walk(Expr, Pattern),
    Every(Box<Every>),
    /// No way through these steps.
    Not(Vec<Step>),
    /// A way through these steps, taken once.
    Once(Vec<Step>),
    /// A way through the first steps, or else through the second.
    Or(Vec<Step>, Vec<Step>),
    With(Vec<Change>, Vec<Step>),
    /// It always holds.
    Print(Box<Print>),
    Fail,
}

/// A call of `print`, for a host that takes what it writes.
#[derive(Clone, Debug)]
pub struct Print {
    pub location: Location,
    /// Each argument's values.
    pub args: Vec<Compr>,
}

#[derive(Clone, Debug)]
pub struct Iter {
    pub root: Root,
    pub path: Vec<Key>,
    pub guards: Vec<Guard>,
    pub out: Pattern,
    /// The guards that can be looked up.
    pub find: Option<crate::lookup::Find>,
}

impl Iter {
    /// Whether going through the reference only reads.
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

/// One `with`.
#[derive(Clone, Debug)]
pub enum Change {
    Input(Vec<Value>, Expr),
    Data(Vec<Value>, Expr),
    /// The built-in or function is another one, or a value.
    Call(Callee, CallBy),
}

#[derive(Clone, Debug)]
pub enum CallBy {
    Call(Callee),
    /// Evaluated once, in the world outside the statement.
    Value(Expr),
    /// A document of the policy, evaluated at each call in the world there.
    Late(Expr),
}

#[derive(Debug)]
pub struct Rule {
    pub slots: usize,
    pub args: Vec<Pattern>,
    pub branches: Vec<Branch>,
}

/// A rule's body with its value, or one of its `else`s.
#[derive(Debug)]
pub struct Branch {
    pub steps: Vec<Step>,
    /// The keys of the head from its first that is no constant on.
    pub tail: Vec<Expr>,
    /// Where the rule or its `else` is.
    pub at: At,
    /// Whether the value is a member of a set rather than the value itself.
    pub member: bool,
    pub value: Expr,
}

/// Every rule with one name (or one path of constants), or a function's.
#[derive(Debug, Default)]
pub struct Group {
    pub name: String,
    /// Its place in the tree.
    pub node: NodeId,
    pub rules: Vec<Rule>,
    pub default: Option<Rule>,
    /// Whether the rules make one value together, member by member.
    pub partial: bool,
    /// Whether that value is a set.
    pub set: bool,
    pub arity: usize,
    /// The one constant value every rule has: the first that holds decides.
    pub same: Option<Value>,
    /// How evaluating the rules may end the evaluation.
    pub noise: Noise,
    /// Whether evaluating them twice may give two values.
    pub varies: bool,
    /// Which rules can hold for an input. None: every one is tried.
    pub index: Option<Index>,
}

/// A place in `data`: what rules and packages make of it.
#[derive(Debug, Default)]
pub struct Node {
    pub path: Vec<Value>,
    pub children: std::collections::BTreeMap<Value, NodeId>,
    pub rules: Option<GroupId>,
    /// A function's name is no document: it has no value, and nothing is below it.
    pub function: bool,
    pub package: bool,
    /// The children that are a rule or function, or have one below them, in order.
    pub leading: Vec<(Value, NodeId)>,
    /// Whether it is a rule or function, or leads to one by texts alone.
    pub named: bool,
}

impl Pattern {
    /// The slots that the pattern gives a value.
    pub fn binds(&self, out: &mut Vec<Slot>) {
        match self {
            Pattern::Bind(slot) => out.push(*slot),
            Pattern::Array(items) => items.iter().for_each(|i| i.binds(out)),
            Pattern::Object(entries) => entries.iter().for_each(|(_, v)| v.binds(out)),
            Pattern::Any | Pattern::Eq(_) => {}
        }
    }

    /// The steps of matching a value, beside those of its parts. A short
    /// pattern is part of the step that comes to it: a lookup passes over the
    /// members that such a one refuses, and counts what the loop would.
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

    /// Whether two of an object's keys may come out equal, which ends the
    /// evaluation. Equal constants are one key already when they are read.
    pub fn may_repeat_a_key(&self) -> bool {
        let known = |(key, _): &(Expr, _)| matches!(key, Expr::Const(_));
        matches!(self, Pattern::Object(entries) if entries.len() > 1 && !entries.iter().all(known))
    }
}

impl Expr {
    /// Whether evaluating the expression only reads: no call, no rule.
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

    /// The slots a plain expression reads.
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

    /// A step is as small as it was before it said where it is: what goes through
    /// the plan pays nothing for the errors that are never made.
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
