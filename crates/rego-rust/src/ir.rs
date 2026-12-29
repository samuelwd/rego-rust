//! The policy with every name looked up: variables are numbers, references
//! start at `input`, `data` or a term, and calls name their function.

use crate::builtins::{self, Builtin};
use crate::error::{At, Location};
use crate::value::Value;
use std::rc::Rc;

/// A variable of one rule. Two variables with one name in two scopes have two
/// numbers.
pub type Var = u32;
/// A function of the policy, by its place in the program.
pub type FuncId = usize;

#[derive(Clone, Debug)]
pub enum Term {
    Const(Value),
    Var(Var),
    /// `_`, each its own.
    Wildcard,
    Ref(Box<(Head, Vec<Term>)>),
    Call(Callee, Vec<Term>, At),
    Array(Vec<Term>),
    Object(Vec<(Term, Term)>),
    Set(Vec<Term>),
    ArrayCompr(Rc<Term>, Body),
    SetCompr(Rc<Term>, Body),
    ObjectCompr(Rc<(Term, Term)>, Body),
    /// Each part as the terms that one evaluation of it gives.
    Template(Vec<Part>),
}

#[derive(Clone, Debug)]
pub enum Part {
    Text(String),
    Term(Rc<Term>, Body),
}

#[derive(Clone, Debug)]
pub enum Head {
    Input,
    Data,
    Term(Term),
}

#[derive(Clone, Copy, Debug)]
pub enum Callee {
    Builtin(&'static Builtin),
    Func(FuncId),
    /// One that the host adds.
    Custom(Custom),
}

/// A function that the host adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Custom {
    /// Its place among the host's, which are in the order of their names.
    pub id: u16,
    pub arity: u16,
    /// Its place among the built-ins' names: how many come before its own.
    pub after: u16,
    /// Whether two calls with the same arguments may give two values.
    pub varies: bool,
}

impl Callee {
    /// Whether two calls with the same arguments may give two values in one
    /// evaluation. Of a function of the policy its group says so.
    pub fn varies(self) -> bool {
        match self {
            Callee::Builtin(builtin) => builtins::varies(builtin.name),
            Callee::Func(_) => false,
            Callee::Custom(custom) => custom.varies,
        }
    }
}

/// Statements with a scope of their own. A copy of a term shares the bodies in it:
/// each body around them is copied to be lowered.
#[derive(Clone, Debug)]
pub struct Body {
    pub stmts: Rc<Vec<Stmt>>,
    /// The variables of the scopes around that this one uses. They must have
    /// values before it runs.
    pub outer: Vec<Var>,
    /// Where an error of what the body makes is: two values for one key, or for one
    /// part of a text.
    pub at: At,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    pub location: Location,
    pub kind: Kind,
    pub with: Vec<With>,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Term(Term),
    /// `a = b`: either side may give the other's variables their values.
    Unify(Term, Term),
    /// `a := b`: only the left side gets values. What the right one reads must
    /// have a value without it.
    Assign(Term, Term),
    Every {
        key: Option<Var>,
        value: Option<Var>,
        domain: Term,
        body: Body,
    },
    /// Rego v1's `not`: the calls inside its expression run outside it.
    NotExpr(Box<Stmt>),
    /// `not` of a body, all of it negated (`future.keywords.not`).
    NotBody(Body),
    /// `print`, each of whose arguments is a comprehension of a set.
    Print(Vec<(Term, Body)>),
    And(Body, Body),
    Or(Body, Body),
}

#[derive(Clone, Debug)]
pub struct With {
    pub target: Target,
    pub value: Replacement,
}

#[derive(Clone, Debug)]
pub enum Target {
    Input(Vec<Value>),
    Data(Vec<Value>),
    Call(Callee),
}

#[derive(Clone, Debug)]
pub enum Replacement {
    Term(Term),
    Call(Callee),
}

/// A rule: its head, its body and its `else`s.
#[derive(Clone, Debug)]
pub struct Rule {
    pub location: Location,
    /// The head's keys from its first that is no constant on.
    pub tail: Vec<Term>,
    /// The member of a partial set.
    pub member: Option<Term>,
    pub args: Vec<Term>,
    /// The body, then each `else`'s, in order.
    pub branches: Vec<Branch>,
}

#[derive(Clone, Debug)]
pub struct Branch {
    pub at: At,
    pub value: Term,
    pub stmts: Vec<Stmt>,
}
