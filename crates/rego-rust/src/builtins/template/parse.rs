//! Parses a template's tokens into trees, as Go's
//! `text/template/parse/parse.go` does.

use super::MAIN;
use super::functions::Function;
use super::lex::{self, Number, Tok, number, unquoted};
use crate::builtins::{Context, Failure};
use crate::error::{EvalCode, Fault};
use std::collections::HashMap;

/// How deep the parser's calls can nest. A block takes two levels, one for the
/// control and one for its body, and a pair of parentheses takes one. Go has no
/// limit for blocks.
const MAX_DEPTH: usize = 1000;

pub type List<'t> = Vec<Node<'t>>;

#[derive(Debug)]
pub enum Node<'t> {
    Text(&'t str),
    Action(Pipe<'t>),
    If(Pipe<'t>, List<'t>, List<'t>),
    With(Pipe<'t>, List<'t>, List<'t>),
    Range(Pipe<'t>, List<'t>, List<'t>),
    Template(String, Option<Pipe<'t>>),
    Break,
    Continue,
}

#[derive(Debug)]
pub struct Pipe<'t> {
    /// The variables that the pipeline sets. `assign` distinguishes assignment
    /// with `=` from declaration with `:=`.
    pub names: Vec<&'t str>,
    pub assign: bool,
    pub commands: Vec<Vec<Operand<'t>>>,
}

#[derive(Debug)]
pub enum Operand<'t> {
    Dot,
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Function(Function),
    /// `.a.b`
    Field(Vec<&'t str>),
    /// `$x.a.b`
    Variable(&'t str, Vec<&'t str>),
    Pipe(Pipe<'t>),
    /// `(pipe).a.b`, or a function's name with fields.
    Chain(Box<Operand<'t>>, Vec<&'t str>),
}

type Result<T> = std::result::Result<T, Failure>;

/// The parsed templates, by name.
pub type Templates<'t> = HashMap<String, List<'t>>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(Failure::Failed(format!("template: {}", message.into())))
}

struct Parser<'t> {
    tokens: Vec<Tok<'t>>,
    at: usize,
    /// The variables in scope.
    names: Vec<&'t str>,
    ranges: usize,
    depth: usize,
    templates: Templates<'t>,
}

/// How a list of nodes ended.
#[derive(PartialEq)]
enum Ended {
    End,
    Else,
}

/// The size of the tree for each token, in bytes: a node of its own, or a list
/// with room for four entries.
const TREE: usize = 200;

pub fn templates<'t>(context: &mut Context, text: &'t str) -> Result<Templates<'t>> {
    context.room(text.len().saturating_mul(size_of::<Tok>()))?;
    let tokens = lex::tokens(text).or_else(fail)?;
    context.room(tokens.len().saturating_mul(TREE))?;
    let mut parser = Parser {
        tokens,
        at: 0,
        names: vec!["$"],
        ranges: 0,
        depth: 0,
        templates: HashMap::new(),
    };
    let mut main = Vec::new();
    loop {
        match parser.next() {
            Tok::End => break,
            Tok::Text(text) => main.push(Node::Text(text)),
            Tok::Open => {
                if parser.peek_word() == Tok::Name("define") {
                    parser.next_word();
                    parser.define()?;
                    continue;
                }
                match parser.action()? {
                    Ok(node) => main.push(node),
                    Err(_) => return fail("unexpected {{end}} or {{else}}"),
                }
            }
            _ => return fail("unexpected input"),
        }
    }
    parser.add(MAIN.into(), main)?;
    Ok(parser.templates)
}

/// Returns whether the list contains only white space.
fn is_empty(list: &[Node]) -> bool {
    list.iter()
        .all(|n| matches!(n, Node::Text(text) if text.trim().is_empty()))
}

impl<'t> Parser<'t> {
    fn peek(&self) -> Tok<'t> {
        self.tokens.get(self.at).copied().unwrap_or(Tok::End)
    }

    fn next(&mut self) -> Tok<'t> {
        let tok = self.peek();
        self.at += 1;
        tok
    }

    /// Returns the next token that isn't a space.
    fn next_word(&mut self) -> Tok<'t> {
        while self.peek() == Tok::Space {
            self.at += 1;
        }
        self.next()
    }

    fn peek_word(&mut self) -> Tok<'t> {
        while self.peek() == Tok::Space {
            self.at += 1;
        }
        self.peek()
    }

    fn expect_close(&mut self) -> Result<()> {
        match self.next_word() {
            Tok::Close => Ok(()),
            other => fail(format!("unexpected {other:?}")),
        }
    }

    /// Reads one level deeper, with enough stack for it.
    fn nested<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth >= MAX_DEPTH {
            return Err(Fault::new(EvalCode::Depth, "a template nests too deep").into());
        }
        self.depth += 1;
        let out = stacker::maybe_grow(64 * 1024, 1024 * 1024, || read(self));
        self.depth -= 1;
        out
    }

    /// Adds a template. A new definition replaces an empty one. An empty
    /// definition leaves a nonempty one in place. Two nonempty definitions
    /// with the same name are an error.
    fn add(&mut self, name: String, list: List<'t>) -> Result<()> {
        match self.templates.get(&name) {
            Some(known) if !is_empty(known) => {
                if is_empty(&list) {
                    return Ok(());
                }
                fail(format!("multiple definition of template {name:?}"))
            }
            _ => {
                self.templates.insert(name, list);
                Ok(())
            }
        }
    }

    fn define(&mut self) -> Result<()> {
        let name = self.text()?;
        self.expect_close()?;
        self.body_of(name)
    }

    /// Reads a template's body up to its `{{end}}`. Only `$` is initially in
    /// scope. The body can declare its own variables but can't break or
    /// continue a loop outside the definition.
    fn body_of(&mut self, name: String) -> Result<()> {
        let names = std::mem::replace(&mut self.names, vec!["$"]);
        let ranges = std::mem::take(&mut self.ranges);
        let (list, ended) = self.list()?;
        self.names = names;
        self.ranges = ranges;
        if ended != Ended::End {
            return fail("unexpected {{else}}");
        }
        self.add(name, list)
    }

    /// Reads a quoted text.
    fn text(&mut self) -> Result<String> {
        if let Tok::Quoted(text) = self.next_word() {
            return literal(text);
        }
        fail("a template's name must be a text")
    }

    fn list(&mut self) -> Result<(List<'t>, Ended)> {
        self.nested(|parser| {
            let mut list = Vec::new();
            loop {
                match parser.next() {
                    Tok::Text(text) => list.push(Node::Text(text)),
                    Tok::Open => match parser.action()? {
                        Ok(node) => list.push(node),
                        Err(ended) => return Ok((list, ended)),
                    },
                    _ => return fail("unexpected EOF"),
                }
            }
        })
    }

    /// Reads an action. Returns its node, or how the action ends the current
    /// list.
    fn action(&mut self) -> Result<std::result::Result<Node<'t>, Ended>> {
        let Tok::Name(word) = self.peek_word() else {
            return Ok(Ok(Node::Action(self.pipe("command", Tok::Close)?)));
        };
        let start = self.at;
        self.at += 1;
        Ok(Ok(match word {
            "if" => self.control("if")?,
            "with" => self.control("with")?,
            "range" => self.control("range")?,
            "block" => {
                let name = self.text()?;
                let pipe = self.pipe("block clause", Tok::Close)?;
                self.body_of(name.clone())?;
                Node::Template(name, Some(pipe))
            }
            "template" => {
                let name = self.text()?;
                if self.peek_word() == Tok::Close {
                    self.next();
                    Node::Template(name, None)
                } else {
                    let pipe = self.pipe("template clause", Tok::Close)?;
                    Node::Template(name, Some(pipe))
                }
            }
            "break" | "continue" => {
                self.expect_close()?;
                if self.ranges == 0 {
                    return fail(format!("{{{{{word}}}}} outside {{{{range}}}}"));
                }
                if word == "break" {
                    Node::Break
                } else {
                    Node::Continue
                }
            }
            "end" => {
                self.expect_close()?;
                return Ok(Err(Ended::End));
            }
            "else" => {
                // `{{else if` and `{{else with` leave the keyword for
                // `control`.
                if !matches!(self.peek_word(), Tok::Name("if" | "with")) {
                    self.expect_close()?;
                }
                return Ok(Err(Ended::Else));
            }
            _ => {
                self.at = start;
                Node::Action(self.pipe("command", Tok::Close)?)
            }
        }))
    }

    fn control(&mut self, word: &'static str) -> Result<Node<'t>> {
        self.nested(|parser| {
            let seen = parser.names.len();
            let pipe = parser.pipe(word, Tok::Close)?;
            parser.ranges += usize::from(word == "range");
            let (list, ended) = parser.list()?;
            parser.ranges -= usize::from(word == "range");
            let mut other = Vec::new();
            if ended == Ended::Else {
                if word != "range" && parser.peek() == Tok::Name(word) {
                    parser.next();
                    other.push(parser.control(word)?);
                } else {
                    let (list, ended) = parser.list()?;
                    if ended != Ended::End {
                        return fail("expected end; found {{else}}");
                    }
                    other = list;
                }
            }
            parser.names.truncate(seen);
            Ok(match word {
                "if" => Node::If(pipe, list, other),
                "with" => Node::With(pipe, list, other),
                _ => Node::Range(pipe, list, other),
            })
        })
    }

    fn pipe(&mut self, word: &str, end: Tok<'t>) -> Result<Pipe<'t>> {
        let mut pipe = Pipe {
            names: Vec::new(),
            assign: false,
            commands: Vec::new(),
        };
        while let Tok::Variable(name) = self.peek_word() {
            let back = self.at;
            self.next();
            match self.next_word() {
                tok @ (Tok::Assign | Tok::Declare) => {
                    pipe.assign = tok == Tok::Assign;
                    pipe.names.push(name);
                    self.names.push(name);
                    break;
                }
                Tok::Comma => {
                    pipe.names.push(name);
                    self.names.push(name);
                    if word != "range" || pipe.names.len() > 1 {
                        return fail(format!("too many declarations in {word}"));
                    }
                    if !matches!(self.peek_word(), Tok::Variable(_)) {
                        return fail("range can only initialize variables");
                    }
                }
                _ => {
                    self.at = back;
                    break;
                }
            }
        }
        loop {
            let tok = self.peek_word();
            if tok == end {
                self.next();
                break;
            }
            pipe.commands.push(self.command()?);
        }
        if pipe.commands.is_empty() {
            return fail(format!("missing value for {word}"));
        }
        let constant = |command: &Vec<Operand>| {
            matches!(
                command[0],
                Operand::Bool(_)
                    | Operand::Dot
                    | Operand::Nil
                    | Operand::Int(_)
                    | Operand::Float(_)
                    | Operand::Text(_)
            )
        };
        if pipe.commands[1..].iter().any(constant) {
            return fail("non executable command in pipeline");
        }
        Ok(pipe)
    }

    /// Reads operands separated by spaces, up to a `|`, which is consumed, or a
    /// closing bracket.
    fn command(&mut self) -> Result<Vec<Operand<'t>>> {
        let mut out = Vec::new();
        loop {
            self.peek_word();
            out.extend(self.operand()?);
            match self.peek() {
                Tok::Space => {}
                Tok::Close | Tok::Close1 => break,
                Tok::Pipe => {
                    self.next();
                    break;
                }
                other => return fail(format!("unexpected {other:?} in operand")),
            }
        }
        if out.is_empty() {
            return fail("empty command");
        }
        Ok(out)
    }

    fn operand(&mut self) -> Result<Option<Operand<'t>>> {
        let Some(term) = self.term()? else {
            return Ok(None);
        };
        let mut fields = Vec::new();
        while let Tok::Field(name) = self.peek() {
            self.next();
            fields.push(name);
        }
        if fields.is_empty() {
            return Ok(Some(term));
        }
        Ok(Some(match term {
            Operand::Field(mut path) => {
                path.append(&mut fields);
                Operand::Field(path)
            }
            Operand::Variable(name, _) => Operand::Variable(name, fields),
            term @ (Operand::Pipe(_) | Operand::Function(_)) => {
                Operand::Chain(Box::new(term), fields)
            }
            _ => return fail("unexpected . after a term"),
        }))
    }

    fn term(&mut self) -> Result<Option<Operand<'t>>> {
        let term = match self.peek() {
            Tok::Name("nil") => Operand::Nil,
            Tok::Name(name) => match Function::named(name) {
                Some(function) => Operand::Function(function),
                None => return fail(format!("function {name:?} not defined")),
            },
            Tok::Dot => Operand::Dot,
            Tok::Variable(name) => {
                if !self.names.contains(&name) {
                    return fail(format!("undefined variable {name:?}"));
                }
                Operand::Variable(name, Vec::new())
            }
            Tok::Field(name) => Operand::Field(vec![name]),
            Tok::Bool(value) => Operand::Bool(value),
            Tok::Quoted(text) => Operand::Text(literal(text)?),
            Tok::Char(text) => {
                let inner = literal(text)?;
                let mut chars = inner.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => Operand::Int(i64::from(u32::from(c))),
                    _ => return fail(format!("malformed character constant: {text}")),
                }
            }
            Tok::Number(text) => match number(text).or_else(fail)? {
                Number::Int(n) => Operand::Int(n),
                Number::Float(n) => Operand::Float(n),
                Number::Complex => {
                    let message = "a template uses a complex number, which this engine lacks";
                    return Err(Fault::new(EvalCode::Internal, message).into());
                }
            },
            Tok::Open1 => {
                self.next();
                let pipe = self.nested(|p| p.pipe("parenthesized pipeline", Tok::Close1))?;
                return Ok(Some(Operand::Pipe(pipe)));
            }
            _ => return Ok(None),
        };
        self.next();
        Ok(Some(term))
    }
}

fn literal(text: &str) -> Result<String> {
    let Some(bytes) = unquoted(text) else {
        return fail("invalid syntax");
    };
    String::from_utf8(bytes).map_err(|_| {
        let message = "a text in a template is no UTF-8, which this engine cannot hold";
        Fault::new(EvalCode::Internal, message).into()
    })
}
