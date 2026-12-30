//! The parser's output: the syntax tree of a module, before names are resolved.

use crate::error::Location;
use crate::value::Value;
use std::sync::Arc;

pub type Name = Arc<str>;

#[derive(Debug)]
pub struct Module {
    /// The path of the package, without the leading `data`.
    pub package: Vec<Value>,
    /// Whether the package was written with a leading `data`. OPA puts `package
    /// data.a` at `data.data.a`.
    pub below_data: bool,
    pub imports: Vec<Import>,
    /// Imports that only enable keywords, by name: `v1` for `rego.v1`.
    pub keywords: Vec<(Location, Name)>,
    pub rules: Vec<Rule>,
}

#[derive(Debug)]
pub struct Import {
    pub location: Location,
    /// Whether the path starts at `input`. Otherwise it starts at `data`.
    pub input: bool,
    pub path: Vec<Value>,
    pub alias: Name,
}

#[derive(Debug)]
pub struct Rule {
    pub location: Location,
    pub default: bool,
    /// The first name of the rule's reference. For `p.q[x]`, `name` is `p`, and
    /// `path` is `"q"` and `x`.
    pub name: Name,
    pub path: Vec<Term>,
    pub args: Option<Vec<Term>>,
    /// The member that the rule adds to a partial set, after `contains`.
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
    /// Whether the statement is an operand of `and`, `or`, or the new `not`,
    /// written without braces. Such an operand can't bind a variable.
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
    /// `not`, and whether it follows the rules of `future.keywords.not`.
    Not(Vec<Stmt>, bool),
    And(Vec<Stmt>, Vec<Stmt>),
    Or(Vec<Stmt>, Vec<Stmt>),
}

#[derive(Debug)]
pub struct Term {
    pub location: Location,
    /// The depth of the tree below this term. The parser limits it, so that
    /// later passes can use recursion.
    pub depth: u16,
    pub kind: TermKind,
}

#[derive(Debug)]
pub enum TermKind {
    Const(Value),
    Var(Name),
    Wildcard,
    /// A reference: its head, and the keys after it.
    Ref(Box<Term>, Vec<Term>),
    /// A call of the function with this path.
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
