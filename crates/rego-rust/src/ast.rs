//! What the parser makes: a module's text as a tree, names not yet looked up.

use crate::error::Location;
use crate::value::Value;
use std::sync::Arc;

pub type Name = Arc<str>;

#[derive(Debug)]
pub struct Module {
    /// The package's path, `data` left out.
    pub package: Vec<Value>,
    /// Whether that `data` was written: `package data.a` is `data.data.a`.
    pub below_data: bool,
    pub imports: Vec<Import>,
    /// The imports that only turn keywords on: `rego.v1` as `v1`.
    pub keywords: Vec<(Location, Name)>,
    pub rules: Vec<Rule>,
}

#[derive(Debug)]
pub struct Import {
    pub location: Location,
    /// Whether the path starts at `input`; at `data` otherwise.
    pub input: bool,
    pub path: Vec<Value>,
    pub alias: Name,
}

#[derive(Debug)]
pub struct Rule {
    pub location: Location,
    pub default: bool,
    /// The head's reference: `p.q[x]` is `p`, `"q"`, `x`.
    pub name: Name,
    pub path: Vec<Term>,
    pub args: Option<Vec<Term>>,
    /// The member of a partial set, after `contains`.
    pub member: Option<Term>,
    pub value: Option<Term>,
    pub body: Vec<Stmt>,
    pub elses: Vec<Else>,
}

#[derive(Debug)]
pub struct Else {
    pub location: Location,
    pub value: Option<Term>,
    pub body: Vec<Stmt>,
}

#[derive(Debug)]
pub struct Stmt {
    pub location: Location,
    pub kind: StmtKind,
    /// Whether it is an operand of `and`, `or` or the new `not` written
    /// without braces, which may give no variable a value.
    pub operand: bool,
    pub with: Vec<(Term, Term)>,
}

#[derive(Debug)]
pub enum StmtKind {
    Term(Term),
    /// `pattern := term`
    Assign(Term, Term),
    /// `a = b`
    Unify(Term, Term),
    /// `some x, y`
    Some(Vec<(Name, Location)>),
    /// `some key, value in domain`
    SomeIn(Option<Term>, Term, Term),
    /// `every key, value in domain { body }`
    Every(Option<Term>, Term, Term, Vec<Stmt>),
    /// `not`, and whether by the rules of `future.keywords.not`.
    Not(Vec<Stmt>, bool),
    And(Vec<Stmt>, Vec<Stmt>),
    Or(Vec<Stmt>, Vec<Stmt>),
}

#[derive(Debug)]
pub struct Term {
    pub location: Location,
    /// How deep the tree below nests; the parser bounds it, so that every
    /// later pass may recurse.
    pub depth: u16,
    pub kind: TermKind,
}

#[derive(Debug)]
pub enum TermKind {
    Const(Value),
    Var(Name),
    Wildcard,
    /// A reference: a head and the keys after it.
    Ref(Box<Term>, Vec<Term>),
    /// A call of a function by its written path.
    Call(Vec<Name>, Vec<Term>),
    Array(Vec<Term>),
    Object(Vec<(Term, Term)>),
    Set(Vec<Term>),
    ArrayCompr(Box<Term>, Vec<Stmt>),
    SetCompr(Box<Term>, Vec<Stmt>),
    ObjectCompr(Box<(Term, Term)>, Vec<Stmt>),
    Template(Vec<TemplatePart>),
}

#[derive(Debug)]
pub enum TemplatePart {
    Text(String),
    /// `{term with ...}`
    Term(Term, Vec<(Term, Term)>),
}
