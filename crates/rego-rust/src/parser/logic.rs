//! `and`, `or` and `not`, and the brackets around their operands, with the
//! keywords that `future.keywords.{and,or,not}` and `rego.v2` add.
//!
//! Braces are a body where only an operand can stand: right of `and` and
//! `or`, after the new `not`, and in brackets. At the start of a statement
//! they are a body only when `and` or `or` follows them, else a value.

use super::{MAX_DEPTH, Parser, Result, is_ours, stmt};
use crate::ast::{Stmt, StmtKind, Term, TermKind};

/// An operand, and whether it was written as a body in braces.
struct Operand {
    stmts: Vec<Stmt>,
    braces: bool,
}

impl Operand {
    /// Its statements, the one of an operand without braces marked so.
    fn open(self) -> Vec<Stmt> {
        if self.braces {
            self.stmts
        } else {
            bare(self.stmts)
        }
    }
}

fn plain(statement: Stmt) -> Operand {
    Operand {
        stmts: vec![statement],
        braces: false,
    }
}

fn bare(mut stmts: Vec<Stmt>) -> Vec<Stmt> {
    stmts.iter_mut().for_each(|stmt| stmt.operand = true);
    stmts
}

/// Two operands as one, which stands without braces.
fn join(
    kind: fn(Vec<Stmt>, Vec<Stmt>) -> StmtKind,
    left: Vec<Stmt>,
    right: Vec<Stmt>,
) -> Vec<Stmt> {
    bare(vec![stmt(left[0].location.clone(), kind(left, right))])
}

impl Parser {
    /// Whether an `and` or `or` follows.
    fn is_logic(&self) -> bool {
        self.extra.and && self.is_word("and") || self.extra.or && self.is_word("or")
    }

    /// The first operand of a statement, which most often is all of it.
    pub(super) fn first_operand(&mut self) -> Result<Vec<Stmt>> {
        let logic = self.extra.and || self.extra.or;
        let braces = self.is("{");
        if logic && braces {
            let back = self.at;
            match self.operand_body() {
                Ok(body) if self.is_logic() => return Ok(body),
                Err(error) if is_ours(&error) => return Err(error),
                _ => self.at = back,
            }
        }
        if logic
            && self.is("(")
            && let Some(group) = self.group(false)?
        {
            return Ok(bare(group));
        }
        if let Some(negated) = self.negated()? {
            return Ok(bare(vec![negated]));
        }
        let expression = self.expression_statement()?;
        if braces && self.is_logic() {
            return self.error("an operand that begins with `{` must be a body, or in brackets");
        }
        Ok(bare(vec![expression]))
    }

    /// The `or`s after a first operand, and the `and`s, which bind tighter.
    pub(super) fn or_chain(&mut self, first: Vec<Stmt>) -> Result<Stmt> {
        let mut left = self.and_chain(first)?;
        let mut length = 0;
        while self.extra.or && self.is_word("or") {
            self.next();
            self.count(&mut length)?;
            let right = self.nested(Self::operand)?.open();
            let right = self.and_chain(right)?;
            left = join(StmtKind::Or, left, right);
        }
        // More than one only before an `and` or an `or`.
        Ok(left.remove(0))
    }

    fn and_chain(&mut self, mut left: Vec<Stmt>) -> Result<Vec<Stmt>> {
        let mut length = 0;
        while self.extra.and && self.is_word("and") {
            self.next();
            self.count(&mut length)?;
            let right = self.nested(Self::operand)?.open();
            left = join(StmtKind::And, left, right);
        }
        Ok(left)
    }

    fn count(&self, chain: &mut u16) -> Result<()> {
        *chain += 1;
        if *chain > MAX_DEPTH {
            return self.too_deep();
        }
        Ok(())
    }

    /// An operand where nothing else can stand.
    fn operand(&mut self) -> Result<Operand> {
        if self.is("{") {
            return Ok(Operand {
                stmts: self.operand_body()?,
                braces: true,
            });
        }
        if self.is("(")
            && let Some(stmts) = self.group(true)?
        {
            let braces = false;
            return Ok(Operand { stmts, braces });
        }
        if let Some(negated) = self.negated()? {
            return Ok(plain(negated));
        }
        self.expression_statement().map(plain)
    }

    /// A body in braces as an operand. One that begins with `a | b` could as
    /// well be a comprehension, and is refused.
    fn operand_body(&mut self) -> Result<Vec<Stmt>> {
        let body = self.braced()?;
        if let StmtKind::Term(Term {
            location,
            kind: TermKind::Call(name, args),
            ..
        }) = &body[0].kind
            && name.len() == 1
            && &*name[0] == "or"
            && *location == body[0].location
            && args.first().is_some_and(|left| left.location == *location)
        {
            return self.error("`{a | b}` is a body or a comprehension: write `{(a | b)}`");
        }
        Ok(body)
    }

    /// `not` and what it negates: an expression, or with the new `not` a body
    /// or a group.
    fn negated(&mut self) -> Result<Option<Stmt>> {
        let location = self.here();
        if !self.take_word("not") {
            return Ok(None);
        }
        let new = self.extra.not;
        let braces = self.is("{");
        let mut body = None;
        if new && self.is("{") {
            body = Some(self.operand_body()?);
        } else if new && self.is("(") {
            body = self.group(true)?;
        }
        let body = match body {
            Some(body) if braces => body,
            Some(body) => bare(body),
            None => bare(vec![self.expression_statement()?]),
        };
        Ok(Some(stmt(location, StmtKind::Not(body, new))))
    }

    /// `(a or b)`, `(not a)` or `(a with input as b)`; none for brackets
    /// around a value. `operand` is whether only an operand can stand here.
    fn group(&mut self, operand: bool) -> Result<Option<Vec<Stmt>>> {
        let back = self.at;
        self.next();
        let first = match self.nested(Self::operand) {
            Ok(first) => first,
            // The budget of tries is spent: do not try on.
            Err(error) if is_ours(&error) => return Err(error),
            Err(_) => {
                self.at = back;
                return Ok(None);
            }
        };
        let braces = first.braces;
        if self.is_logic() {
            let mut statement = self.or_chain(first.open())?;
            self.attach(&mut statement)?;
            self.expect(")")?;
            return Ok(Some(vec![statement]));
        }
        let mut stmts = first.stmts;
        let fits = if self.is_word("with") && !braces {
            self.attach(&mut stmts[0])?;
            self.expect(")")?;
            operand || self.is_logic()
        } else if !braces
            && matches!(
                stmts[0].kind,
                StmtKind::And(..) | StmtKind::Or(..) | StmtKind::Not(..)
            )
        {
            self.expect(")")?;
            true
        } else {
            false
        };
        if !fits {
            self.at = back;
            return Ok(None);
        }
        Ok(Some(stmts))
    }

    /// A term, `pattern := term` or `a = b`.
    fn expression_statement(&mut self) -> Result<Stmt> {
        let location = self.here();
        let left = self.expression()?;
        let kind = if self.take(":=") {
            StmtKind::Assign(left, self.expression()?)
        } else if self.take("=") {
            StmtKind::Unify(left, self.expression()?)
        } else {
            StmtKind::Term(left)
        };
        Ok(stmt(location, kind))
    }
}
