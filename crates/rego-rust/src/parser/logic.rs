//! Parses `and`, `or`, and `not`, and parentheses around their operands. `and`, `or`, and the
//! new `not` are enabled by `future.keywords.{and,or,not}` and `rego.v2`.
//!
//! Braces are a body in every place where only an operand is allowed: to the right of `and`
//! and `or`, after the new `not`, and in parentheses. At the start of a statement, braces are
//! a body only if `and` or `or` follows them. Otherwise, they are a value.

use super::{MAX_DEPTH, Parser, Result, is_ours, stmt};
use crate::ast::{Stmt, StmtKind, Term, TermKind};

/// An operand, and whether it was written as a body in braces.
struct Operand {
    stmts: Vec<Stmt>,
    braces: bool,
}

impl Operand {
    /// Returns the operand's statements. If the operand has no braces, its statement is
    /// marked as an operand (`Stmt::operand`).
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

/// Combines two operands into one statement, which is an operand without braces.
fn join(
    kind: fn(Vec<Stmt>, Vec<Stmt>) -> StmtKind,
    left: Vec<Stmt>,
    right: Vec<Stmt>,
) -> Vec<Stmt> {
    bare(vec![stmt(left[0].location.clone(), kind(left, right))])
}

impl Parser {
    /// Returns whether the token is an enabled `and` or `or`.
    fn is_logic(&self) -> bool {
        self.extra.and && self.is_word("and") || self.extra.or && self.is_word("or")
    }

    /// Reads the first operand of a statement. In most statements, this is the whole
    /// statement.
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

    /// Reads the `or` and `and` operators after a first operand. `and` binds tighter than
    /// `or`.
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
        // `left` has exactly one statement here. A first operand has several statements only
        // if an `and` or `or` follows, and `join` has made one statement of them.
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

    /// Reads an operand in a place where only an operand is allowed.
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

    /// Reads a body in braces as an operand. A body that starts with `a | b` is refused,
    /// because it could also be a comprehension.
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

    /// Reads `not` and its operand. The operand is an expression or, with the new `not`, also
    /// a body or a group in parentheses. Returns `None` if the token isn't `not`.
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

    /// Reads a group in parentheses, such as `(a or b)`, `(not a)`, or
    /// `(a with input as b)`. Returns `None`, without consuming anything, if the parentheses
    /// enclose a value. `operand` says whether only an operand is allowed here.
    fn group(&mut self, operand: bool) -> Result<Option<Vec<Stmt>>> {
        let back = self.at;
        self.next();
        let first = match self.nested(Self::operand) {
            Ok(first) => first,
            // The error comes from a limit or gap of this engine, so no other reading is
            // tried.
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

    /// Reads a term, `pattern := term`, or `a = b` as a statement.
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
