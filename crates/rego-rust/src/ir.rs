//! The policy after name resolution. Variables are numbers, references start at `input`,
//! `data`, or a term, and calls identify their function.

use crate::builtins::{self, Builtin};
use crate::error::{At, Location};
use crate::value::Value;
use std::rc::Rc;

/// The number of a variable in a rule. Variables that have the same name but are in
/// different scopes have different numbers.
pub type Var = u32;
/// The position of a policy's function in the program.
pub type FuncId = usize;

#[derive(Clone, Debug)]
pub enum Term {
    Const(Value),
    Var(Var),
    /// `_`. Each occurrence is a variable of its own.
    Wildcard,
    Ref(Box<(Head, Vec<Term>)>),
    Call(Callee, Vec<Term>, At),
    Array(Vec<Term>),
    Object(Vec<(Term, Term)>),
    Set(Vec<Term>),
    ArrayCompr(Rc<Term>, Body),
    SetCompr(Rc<Term>, Body),
    ObjectCompr(Rc<(Term, Term)>, Body),
    /// A template string, as its literal and evaluated parts.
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
    /// A function that the host adds.
    Custom(Custom),
}

/// A function that the host adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Custom {
    /// The function's position among the host's functions, which are sorted by name.
    pub id: u16,
    pub arity: u16,
    /// How many built-in names and the name `data` sort before this function's name.
    pub after: u16,
    /// Whether two calls with the same arguments can return different values.
    pub varies: bool,
}

impl Callee {
    /// Returns whether two calls with the same arguments can return different values in
    /// one evaluation. For a function of the policy, this returns `false`:
    /// `Group::varies` in the plan has the answer.
    pub fn varies(self) -> bool {
        match self {
            Callee::Builtin(builtin) => builtins::varies(builtin.name),
            Callee::Func(_) => false,
            Callee::Custom(custom) => custom.varies,
        }
    }
}

/// Statements with a scope of their own. `stmts` is reference-counted, because lowering
/// copies each body: a copy of a term then shares the bodies nested in it.
#[derive(Clone, Debug)]
pub struct Body {
    pub stmts: Rc<Vec<Stmt>>,
    /// The variables of enclosing scopes that this body uses. They must have values
    /// before the body runs.
    pub outer: Vec<Var>,
    /// The location for an error in what the body makes, such as two values for one key
    /// of an object, or for one part of a template string.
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
    /// `a = b`. Variables on either side can get their values from the other side.
    Unify(Term, Term),
    /// `a := b`. Only variables on the left side get values from the other side. A
    /// variable that the right side reads must get its value elsewhere, unless it
    /// iterates over keys, as `i` does in `a := input.items[i]`.
    Assign(Term, Term),
    Every {
        key: Option<Var>,
        value: Option<Var>,
        domain: Term,
        body: Body,
    },
    /// The `not` of Rego v1, which negates one expression. Calls nested in the
    /// expression are evaluated before the `not`, outside of it.
    NotExpr(Box<Stmt>),
    /// The `not` of `future.keywords.not`, which negates a whole body.
    NotBody(Body),
    /// A call of `print`. Each argument is a set comprehension.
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

/// A rule: its head, its body, and its `else`s.
#[derive(Clone, Debug)]
pub struct Rule {
    pub location: Location,
    /// The keys of the head, starting with the first key that isn't a constant.
    pub tail: Vec<Term>,
    /// The member that the rule adds, if it defines a partial set.
    pub member: Option<Term>,
    pub args: Vec<Term>,
    /// The rule's body, followed by its `else`s in order.
    pub branches: Vec<Branch>,
}

#[derive(Clone, Debug)]
pub struct Branch {
    pub at: At,
    pub value: Term,
    pub stmts: Vec<Stmt>,
}
