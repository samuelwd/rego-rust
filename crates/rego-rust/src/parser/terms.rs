//! Parses terms: literals, references, calls, operators, and comprehensions.

use super::{MAX_DEPTH, Parser, Result, is_ours};
use crate::ast::{Name, Stmt, TemplatePart, Term, TermKind};
use crate::error::{LoadCode, LoadError, Location};
use crate::lexer::{Part, Tok};
use crate::number::Number;
use crate::value::{Repr, Value};
use std::sync::Arc;

/// The operators by precedence, lowest first, with the built-in function that each calls. The
/// first level is for `in`, which has the lowest precedence and is handled separately because
/// it is a word.
const LEVELS: [&[(&str, &str)]; 6] = [
    &[],
    &[
        ("==", "equal"),
        ("!=", "neq"),
        ("<=", "lte"),
        (">=", "gte"),
        ("<", "lt"),
        (">", "gt"),
    ],
    &[("|", "or")],
    &[("&", "and")],
    &[("+", "plus"), ("-", "minus")],
    &[("*", "mul"), ("/", "div"), ("%", "rem")],
];

impl Parser {
    /// Creates a term and calculates its depth. Fails if the term is nested too deep.
    pub(super) fn term(&self, location: Location, kind: TermKind) -> Result<Term> {
        let depth = 1 + deepest(&kind);
        if depth > MAX_DEPTH {
            return self.too_deep();
        }
        Ok(Term {
            location,
            depth,
            kind,
        })
    }

    pub(super) fn too_deep<T>(&self) -> Result<T> {
        Err(LoadError::new(
            LoadCode::TooLarge,
            &self.here(),
            "the policy nests too deep",
        ))
    }

    /// Counts one try. Fails if the limit is reached, which bounds the time for trying
    /// different readings.
    pub(super) fn spend(&mut self) -> Result<()> {
        self.watch.check()?;
        if self.tries == 0 {
            return Err(LoadError::new(
                LoadCode::TooLarge,
                &self.here(),
                "the policy takes too many tries to parse",
            ));
        }
        self.tries -= 1;
        Ok(())
    }

    /// Reads any term, including its operators and the pair form of `in`: `k, v in xs`.
    pub(super) fn expression(&mut self) -> Result<Term> {
        let mut left = self.above_in()?;
        if self.is(",")
            && let Some((value, domain)) = self.pair()?
        {
            let location = left.location.clone();
            let name = vec!["internal".into(), "member_3".into()];
            left = self.term(location, TermKind::Call(name, vec![left, value, domain]))?;
        }
        self.climb(left, 0)
    }

    /// Reads the rest of a pair, `, v in xs`, and returns `v` and `xs`. Returns `None`,
    /// without consuming anything, if the comma doesn't belong to a pair.
    fn pair(&mut self) -> Result<Option<(Term, Term)>> {
        let back = self.at;
        self.next();
        match self.above_in() {
            Ok(value) if self.take_word("in") => return Ok(Some((value, self.above_in()?))),
            Err(error) if is_ours(&error) => return Err(error),
            _ => self.at = back,
        }
        Ok(None)
    }

    /// Reads a term in a list with commas. The pair form of `in` isn't allowed here, so
    /// `[a, b in c]` has two items.
    fn item(&mut self) -> Result<Term> {
        self.level(0)
    }

    /// Reads a term without `in`, so that an `in` can follow it.
    pub(super) fn above_in(&mut self) -> Result<Term> {
        self.level(1)
    }

    fn level(&mut self, level: usize) -> Result<Term> {
        let first = self.primary()?;
        self.climb(first, level)
    }

    /// Reads the operators after `left` that have this precedence level or a higher one, and
    /// their right operands.
    fn climb(&mut self, mut left: Term, level: usize) -> Result<Term> {
        if level >= LEVELS.len() {
            return Ok(left);
        }
        left = self.climb(left, level + 1)?;
        loop {
            let name = if level == 0 {
                self.is_word("in").then_some("member_2")
            } else {
                LEVELS[level]
                    .iter()
                    .find(|(symbol, _)| self.is(symbol))
                    .map(|(_, name)| *name)
            };
            let Some(name) = name else {
                return Ok(left);
            };
            self.next();
            let right = self.level(level + 1)?;
            let path: Vec<Name> = if level == 0 {
                vec!["internal".into(), name.into()]
            } else {
                vec![name.into()]
            };
            let location = left.location.clone();
            left = self.term(location, TermKind::Call(path, vec![left, right]))?;
        }
    }

    /// Reads a term without operators, with the keys and call arguments that directly follow
    /// it.
    pub(super) fn primary(&mut self) -> Result<Term> {
        self.nested(Self::primary_inner)
    }

    fn primary_inner(&mut self) -> Result<Term> {
        let location = self.here();
        let kind = match self.token().tok.clone() {
            Tok::Number(text, value) => {
                self.next();
                self.number(&text, value)?
            }
            Tok::String(text) => {
                self.next();
                TermKind::Const(Value::string(text))
            }
            Tok::Template(parts) => {
                self.next();
                self.template(&parts)?
            }
            Tok::Ident(name) => return self.named(location, &name),
            Tok::Sym("-") => {
                self.next();
                match self.token().tok.clone() {
                    Tok::Number(text, value) => {
                        self.next();
                        self.number(&format!("-{text}"), value.map(|value| value.negated()))?
                    }
                    Tok::Ident(name) if !self.is_constant(&name) => {
                        let zero = self.term(location.clone(), TermKind::Const(Value::int(0)))?;
                        let right = self.named(self.here(), &name)?;
                        TermKind::Call(vec!["minus".into()], vec![zero, right])
                    }
                    _ => return self.error("expected a number or a name after `-`"),
                }
            }
            Tok::Sym("(") => {
                self.next();
                let inner = self.expression()?;
                self.expect(")")?;
                // Keys can follow the parentheses, as in `(a | b)[_]`, but not if they
                // enclose a reference or a scalar, as in OPA.
                let holds = match &inner.kind {
                    TermKind::Const(value) => value.pairs().is_some() || value.items().is_some(),
                    TermKind::Var(name) => !matches!(&**name, "input" | "data"),
                    TermKind::Wildcard | TermKind::Ref(..) | TermKind::Template(_) => false,
                    _ => true,
                };
                if self.is_joined("(") {
                    return self
                        .gap("a function is called by its name, without brackets around it");
                }
                return if holds { self.keys(inner) } else { Ok(inner) };
            }
            Tok::Sym("[") => {
                self.next();
                let kind = self.array()?;
                let term = self.term(location, kind)?;
                return self.keys(term);
            }
            Tok::Sym("{") => {
                self.next();
                let kind = self.set_or_object()?;
                let term = self.term(location, kind)?;
                return self.keys(term);
            }
            _ => return self.unexpected(),
        };
        self.term(location, kind)
    }

    fn number(&self, text: &str, value: Option<Number>) -> Result<TermKind> {
        match value {
            Some(number) => Ok(TermKind::Const(Value(Repr::Number(number)))),
            None => self.error(format!("invalid number: {text}")),
        }
    }

    /// Returns whether the token is `true`, `false`, or `null`, used as a value.
    fn is_constant(&self, name: &str) -> bool {
        matches!(name, "true" | "false" | "null") && self.is_word(name)
    }

    /// Reads a term that starts with a name: a constant, a variable, a reference, or a call.
    fn named(&mut self, location: Location, name: &Name) -> Result<Term> {
        let constant = match &**name {
            "true" => Some(Value(Repr::Bool(true))),
            "false" => Some(Value(Repr::Bool(false))),
            "null" => Some(Value(Repr::Null)),
            _ => None,
        };
        if let Some(value) = constant
            && self.is_word(name)
        {
            self.next();
            return self.term(location, TermKind::Const(value));
        }
        // Where a term is expected, `or(x, y)` is a call, even if `or` is a keyword.
        let after = &self.tokens[(self.at + 1).min(self.tokens.len() - 1)];
        let call = after.tok == Tok::Sym("(") && !after.spaced && matches!(&**name, "and" | "or");
        if self.is_keyword(name) && self.is_word(name) && !call {
            let message = format!("unexpected {name} keyword");
            return match &**name {
                "contains" => self.gap(message),
                _ => self.error(message),
            };
        }
        self.next();
        if &**name == "set" && self.is_joined("(") {
            self.next();
            if !self.take(")") {
                return self.gap("`set()` takes no arguments");
            }
            let empty = self.term(location, TermKind::Const(Value::set(Vec::new())))?;
            return self.keys(empty);
        }
        let kind = if &**name == "_" {
            TermKind::Wildcard
        } else {
            TermKind::Var(name.clone())
        };
        let term = self.term(location, kind)?;
        self.keys(term)
    }

    /// Reads the `.key`, `[key]`, and `(args)` that directly follow a term.
    fn keys(&mut self, head: Term) -> Result<Term> {
        let mut head = head;
        let mut path: Vec<Term> = Vec::new();
        loop {
            self.few_keys(path.len())?;
            if self.is_joined(".") {
                self.next();
                let location = self.here();
                let key = self.joined_name()?;
                path.push(self.term(location, TermKind::Const(Value::string(key)))?);
            } else if self.is_joined("[") {
                self.next();
                path.push(self.expression()?);
                self.expect("]")?;
            } else if self.is_joined("(") {
                let Some(name) = call_name(&head, &path) else {
                    return self.gap("a function is called by its name");
                };
                self.next();
                let args = self.list(")")?;
                head = self.term(head.location.clone(), TermKind::Call(name, args))?;
                path = Vec::new();
            } else {
                return self.join(head, path);
            }
        }
    }

    fn join(&self, head: Term, path: Vec<Term>) -> Result<Term> {
        if path.is_empty() {
            return Ok(head);
        }
        let location = head.location.clone();
        self.term(location, TermKind::Ref(Box::new(head), path))
    }

    /// Reads terms separated by commas up to the closing symbol, which is consumed. A comma
    /// after the last term is allowed.
    pub(super) fn list(&mut self, close: &str) -> Result<Vec<Term>> {
        let mut out = Vec::new();
        while !self.take(close) {
            if !out.is_empty() {
                self.expect(",")?;
                if self.take(close) {
                    break;
                }
            }
            out.push(self.item()?);
        }
        Ok(out)
    }

    /// Tries to read the body of a comprehension at a `|`. Returns `None` if the `|` is an
    /// operator. As in OPA, `{1 | 2}` is a comprehension, and `|` is an operator only if no
    /// valid body follows.
    fn comprehension(&mut self, close: &str) -> Result<Option<Vec<Stmt>>> {
        let back = self.at;
        self.next();
        let body = self
            .body(Some(close))
            .and_then(|b| self.expect(close).map(|()| b));
        match body {
            Ok(body) => Ok(Some(body)),
            Err(error) if is_ours(&error) => Err(error),
            Err(error) => {
                // Tries to read the `|` as an operator. If that fails too, the error from the
                // body is returned, because it is more useful.
                self.at = back;
                let zero = Term {
                    location: self.here(),
                    depth: 0,
                    kind: TermKind::Wildcard,
                };
                let read = self.climb(zero, 0);
                let fits = read.is_ok() && (self.is(",") || self.is(close) || self.is(":"));
                self.at = back;
                if fits { Ok(None) } else { Err(error) }
            }
        }
    }

    fn array(&mut self) -> Result<TermKind> {
        self.no_comma()?;
        if self.take("]") {
            return Ok(TermKind::Array(Vec::new()));
        }
        let first = self.primary()?;
        if self.is("|")
            && let Some(body) = self.comprehension("]")?
        {
            return Ok(TermKind::ArrayCompr(Box::new(first), body));
        }
        let mut items = vec![self.climb(first, 0)?];
        self.more(&mut items, "]")?;
        Ok(TermKind::Array(items))
    }

    /// Reads the rest of a list after its first item.
    fn more(&mut self, items: &mut Vec<Term>, close: &str) -> Result<()> {
        if self.take(close) {
            return Ok(());
        }
        self.expect(",")?;
        items.extend(self.list(close)?);
        Ok(())
    }

    fn no_comma(&self) -> Result<()> {
        match self.is(",") {
            true => self.gap("a list begins with an item, and not with a comma"),
            false => Ok(()),
        }
    }

    fn set_or_object(&mut self) -> Result<TermKind> {
        self.no_comma()?;
        if self.take("}") {
            return Ok(TermKind::Object(Vec::new()));
        }
        let first = self.primary()?;
        if self.is("|")
            && let Some(body) = self.comprehension("}")?
        {
            return Ok(TermKind::SetCompr(Box::new(first), body));
        }
        let first = self.climb(first, 0)?;
        if !self.take(":") {
            let mut items = vec![first];
            self.more(&mut items, "}")?;
            return Ok(TermKind::Set(items));
        }
        let value = self.primary()?;
        if self.is("|")
            && let Some(body) = self.comprehension("}")?
        {
            return Ok(TermKind::ObjectCompr(Box::new((first, value)), body));
        }
        let mut entries = vec![(first, self.climb(value, 0)?)];
        while !self.take("}") {
            self.expect(",")?;
            if self.take("}") {
                break;
            }
            let key = self.item()?;
            self.expect(":")?;
            entries.push((key, self.item()?));
        }
        Ok(TermKind::Object(entries))
    }

    fn template(&mut self, parts: &Arc<[Part]>) -> Result<TermKind> {
        let mut out = Vec::new();
        for part in parts.iter() {
            match part {
                Part::Text(text) => out.push(TemplatePart::Text(text.clone())),
                Part::Tokens(tokens) => {
                    // The parser temporarily switches to the tokens of the expression.
                    let outer = std::mem::replace(&mut self.tokens, tokens.clone());
                    let back = std::mem::replace(&mut self.at, 0);
                    let whole = std::mem::replace(&mut self.whole, "template expression");
                    let term = self.expression().and_then(|term| {
                        let with = self.withs()?;
                        self.expect_end()?;
                        Ok(TemplatePart::Term(term, with))
                    });
                    self.tokens = outer;
                    self.at = back;
                    self.whole = whole;
                    out.push(term?);
                }
            }
        }
        Ok(TermKind::Template(out))
    }
}

/// Returns the parts of a function name: a variable, followed by constant strings. Returns
/// `None` if the term can't be a function name.
fn call_name(head: &Term, path: &[Term]) -> Option<Vec<Name>> {
    let TermKind::Var(first) = &head.kind else {
        return None;
    };
    let mut name = vec![first.clone()];
    for part in path {
        let TermKind::Const(Value(Repr::String(part, _))) = &part.kind else {
            return None;
        };
        name.push(part.clone());
    }
    Some(name)
}

fn deepest(kind: &TermKind) -> u16 {
    let list = |terms: &[Term]| terms.iter().map(|t| t.depth).max().unwrap_or(0);
    match kind {
        TermKind::Const(_) | TermKind::Var(_) | TermKind::Wildcard => 0,
        TermKind::Ref(head, path) => head.depth.max(list(path)),
        TermKind::Call(_, args) => list(args),
        TermKind::Array(items) | TermKind::Set(items) => list(items),
        TermKind::Object(entries) => entries
            .iter()
            .map(|(k, v)| k.depth.max(v.depth))
            .max()
            .unwrap_or(0),
        TermKind::ArrayCompr(head, body) | TermKind::SetCompr(head, body) => {
            head.depth.max(body_depth(body))
        }
        TermKind::ObjectCompr(head, body) => head.0.depth.max(head.1.depth).max(body_depth(body)),
        TermKind::Template(parts) => parts
            .iter()
            .map(|part| match part {
                TemplatePart::Text(_) => 0,
                TemplatePart::Term(term, with) => term.depth.max(with_depth(with)),
            })
            .max()
            .unwrap_or(0),
    }
}

fn with_depth(with: &[(Term, Term)]) -> u16 {
    with.iter().map(|(_, v)| v.depth).max().unwrap_or(0)
}

/// Returns the nesting depth of a body.
fn body_depth(body: &[Stmt]) -> u16 {
    use crate::ast::StmtKind as S;
    body.iter()
        .map(|statement| {
            let own = match &statement.kind {
                S::Term(t) => t.depth,
                S::Assign(a, b) | S::Unify(a, b) => a.depth.max(b.depth),
                S::Some(_) => 0,
                S::SomeIn(k, v, d) => k.as_ref().map_or(0, |k| k.depth).max(v.depth).max(d.depth),
                S::Every(_, _, d, body) => d.depth.max(1 + body_depth(body)),
                S::Not(body, _) => 1 + body_depth(body),
                S::And(a, b) | S::Or(a, b) => 1 + body_depth(a).max(body_depth(b)),
            };
            own.max(with_depth(&statement.with))
        })
        .max()
        .unwrap_or(0)
}
