//! Tokens into a module: packages, imports, rules and statements. `and`, `or`
//! and `not` are in `parser/logic.rs`, terms in `parser/terms.rs`.
//!
//! Rego v1's grammar, as OPA 1.22.2 reads it, with the keywords that
//! `import rego.v2` and `future.keywords.{and,or,not}` add.
//! <https://www.openpolicyagent.org/docs/policy-language>

mod logic;
mod terms;

use crate::ast::{Else, Import, Module, Name, Rule, Stmt, StmtKind, Term, TermKind};
use crate::error::{LoadCode, LoadError, Location};
use crate::lexer::{self, Tok, Token};
use crate::stop::{Stop, Watch};
use crate::value::Value;
use std::sync::Arc;

type Result<T> = std::result::Result<T, LoadError>;

/// How deep terms and bodies may nest, a chain such as `a + b + c` included.
pub const MAX_DEPTH: u16 = 250;

/// How many keys a path may have.
pub const MAX_KEYS: usize = 500;

/// Words that name nothing on their own.
const KEYWORDS: [&str; 17] = [
    "as", "contains", "data", "default", "else", "every", "false", "if", "import", "in", "input",
    "not", "null", "package", "some", "true", "with",
];

/// The keywords a module turned on by importing them.
#[derive(Clone, Copy, Default)]
struct Extra {
    and: bool,
    or: bool,
    not: bool,
}

pub struct Parser {
    file: Arc<str>,
    tokens: Arc<[Token]>,
    /// What the tokens are, for an error at their end.
    whole: &'static str,
    at: usize,
    extra: Extra,
    /// How many terms the parser may still try. Reading some forms takes
    /// trying one and going back, which nested could take exponential time.
    tries: usize,
    /// How many terms and statements are open around this one.
    open: u16,
    watch: Watch,
}

/// A whole module.
pub fn module(file: &str, text: &str) -> Result<Module> {
    let file: Arc<str> = file.into();
    let tokens = lexer::tokens(&file, text, &Watch::default())?.into();
    module_of(file, tokens)
}

/// The module that these tokens of the file are.
pub fn module_of(file: Arc<str>, tokens: Arc<[Token]>) -> Result<Module> {
    Parser::new(file, tokens).module()
}

/// The path that a module's package is written with, `data` included.
pub fn package(file: &str, text: &str) -> Result<Vec<Value>> {
    let file: Arc<str> = file.into();
    let tokens = lexer::tokens(&file, text, &Watch::default())?.into();
    Parser::new(file, tokens).package()
}

/// A query: a body with nothing around it.
pub fn query(text: &str, stop: &Stop) -> Result<Vec<Stmt>> {
    let file: Arc<str> = "query".into();
    let watch = Watch::new(stop);
    let tokens = lexer::tokens(&file, text, &watch)?.into();
    let mut parser = Parser::new(file, tokens);
    parser.watch = watch;
    parser.whole = "query";
    let body = parser.body(None)?;
    parser.expect_end()?;
    Ok(body)
}

/// Whether this name with arguments after it reads as a call of it, in every
/// module.
pub fn calls(name: &str) -> bool {
    let first = name.split('.').next().unwrap_or_default();
    if KEYWORDS.contains(&first) || matches!(first, "and" | "or" | "_") {
        return false;
    }
    let Ok(stmts) = query(&format!("{name}()"), &Stop::default()) else {
        return false;
    };
    let [stmt] = stmts.as_slice() else {
        return false;
    };
    matches!(&stmt.kind, StmtKind::Term(term) if matches!(&term.kind,
        TermKind::Call(parts, args) if args.is_empty() && parts.join(".") == name))
}

impl Parser {
    fn new(file: Arc<str>, tokens: Arc<[Token]>) -> Parser {
        Parser {
            tries: tokens.len() * 50 + 1000,
            file,
            tokens,
            whole: "policy",
            at: 0,
            extra: Extra::default(),
            open: 0,
            watch: Watch::default(),
        }
    }

    fn token(&self) -> &Token {
        // The last token is End, and `next` never goes past it.
        &self.tokens[self.at]
    }

    fn next(&mut self) {
        if self.at + 1 < self.tokens.len() {
            self.at += 1;
        }
    }

    fn here(&self) -> Location {
        let token = self.token();
        Location {
            file: self.file.clone(),
            row: token.row,
            col: token.col,
        }
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LoadError::new(LoadCode::Parse, &self.here(), message))
    }

    /// What OPA's parser takes and this one doesn't. It is no fault of the text,
    /// so `rego.parse_module` says more than that there is no tree.
    fn gap<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LoadError::new(LoadCode::Unsupported, &self.here(), message))
    }

    fn is(&self, symbol: &str) -> bool {
        matches!(&self.token().tok, Tok::Sym(s) if *s == symbol)
    }

    /// Whether the token is this symbol with no white space before it: `[`
    /// after a space starts an array, not a key.
    fn is_joined(&self, symbol: &str) -> bool {
        self.is(symbol) && !self.token().spaced
    }

    fn take(&mut self, symbol: &str) -> bool {
        let found = self.is(symbol);
        if found {
            self.next();
        }
        found
    }

    fn expect(&mut self, symbol: &str) -> Result<()> {
        if self.take(symbol) {
            return Ok(());
        }
        self.error(format!("expected {symbol} but found {}", self.describe()))
    }

    fn describe(&self) -> String {
        match &self.token().tok {
            Tok::Ident(s) | Tok::Number(s, _) => s.to_string(),
            Tok::String(s) => format!("{s:?}"),
            Tok::Template(_) => "a template string".into(),
            Tok::Sym(s) => (*s).into(),
            Tok::End => format!("the end of the {}", self.whole),
        }
    }

    /// The error of a token that nothing here can start or continue with.
    fn unexpected<T>(&self) -> Result<T> {
        let found = self.describe();
        let found = match self.token().tok {
            Tok::End => found.trim_start_matches("the "),
            _ => &found,
        };
        self.error(format!("unexpected {found}"))
    }

    fn expect_end(&self) -> Result<()> {
        if self.token().tok == Tok::End {
            return Ok(());
        }
        self.unexpected()
    }

    /// Whether the token is this word as a keyword. A word a `.`, `[` or `(`
    /// follows at once is a name: `if.foo`, `contains("a", "b")`.
    fn is_word(&self, word: &str) -> bool {
        let Tok::Ident(name) = &self.token().tok else {
            return false;
        };
        if **name != *word {
            return false;
        }
        let after = &self.tokens[(self.at + 1).min(self.tokens.len() - 1)];
        let joined = !after.spaced && matches!(after.tok, Tok::Sym("." | "["));
        let called = !after.spaced && matches!(after.tok, Tok::Sym("(")) && word == "contains";
        !joined && !called
    }

    fn take_word(&mut self, word: &str) -> bool {
        let found = self.is_word(word);
        if found {
            self.next();
        }
        found
    }

    fn name(&mut self) -> Result<Name> {
        if let Tok::Ident(name) = &self.token().tok {
            let name = name.clone();
            self.next();
            return Ok(name);
        }
        self.error(format!("expected a name but found {}", self.describe()))
    }

    /// The name after a `.`, which nothing may keep apart from it.
    fn joined_name(&mut self) -> Result<Name> {
        if self.token().spaced {
            return self.error("expected a name right after the `.`");
        }
        self.name()
    }

    /// Whether a word is a keyword of this module, and so no name of its own.
    fn is_keyword(&self, word: &str) -> bool {
        match word {
            "and" => self.extra.and,
            "or" => self.extra.or,
            "input" | "data" => false,
            word => KEYWORDS.contains(&word),
        }
    }

    /// Whether the token starts a new line after the one before it.
    fn on_new_line(&self) -> bool {
        self.at == 0 || self.token().row > self.tokens[self.at - 1].end_row
    }

    fn package(&mut self) -> Result<Vec<Value>> {
        if !self.take_word("package") {
            return self.error("package expected");
        }
        self.path()
    }

    fn module(&mut self) -> Result<Module> {
        let mut package = self.package()?;
        let below_data = package.len() > 1 && package[0] == Value::from("data");
        if below_data {
            package.remove(0);
        }
        let mut imports = Vec::new();
        let mut keywords = Vec::new();
        let mut rules = Vec::new();
        while self.token().tok != Tok::End {
            if self.is_word("import") {
                self.next();
                match self.import()? {
                    Ok(import) => imports.push(import),
                    Err(keyword) => keywords.push(keyword),
                }
            } else {
                rules.push(self.rule()?);
            }
        }
        Ok(Module {
            package,
            below_data,
            imports,
            keywords,
            rules,
        })
    }

    fn few_keys(&self, keys: usize) -> Result<()> {
        if keys > MAX_KEYS {
            return self.too_deep();
        }
        Ok(())
    }

    /// A path of constant parts: `a.b["c"]`.
    fn path(&mut self) -> Result<Vec<Value>> {
        let mut path = vec![Value::string(self.name()?)];
        loop {
            self.few_keys(path.len())?;
            if self.is_joined(".") {
                self.next();
                path.push(Value::string(self.joined_name()?));
            } else if self.is_joined("[") {
                self.next();
                let Tok::String(key) = self.token().tok.clone() else {
                    return self.error("expected a string in the path");
                };
                self.next();
                path.push(Value::string(key));
                self.expect("]")?;
            } else {
                return Ok(path);
            }
        }
    }

    /// `import data.a.b as c`. The keywords' own imports, in `Err`, leave
    /// nothing but what they turn on and their name.
    /// <https://www.openpolicyagent.org/docs/policy-reference/keywords/import>
    fn import(&mut self) -> Result<std::result::Result<Import, (Location, Name)>> {
        let location = self.here();
        let path = self.path()?;
        let alias = if self.take_word("as") {
            Some(self.name()?)
        } else {
            None
        };
        let words: Vec<&str> = path.iter().filter_map(Value::as_str).collect();
        let last: Name = words[words.len() - 1].into();
        if matches!(words[0], "rego" | "future") && alias.is_some() {
            return self.error(format!("`{}` imports cannot be aliased", words[0]));
        }
        match words.as_slice() {
            ["rego", "v1"] => return Ok(Err((location, last))),
            ["rego", "v2"] => {
                self.extra = Extra {
                    and: true,
                    or: true,
                    not: true,
                };
                return Ok(Err((location, last)));
            }
            ["future", "keywords"] => {
                self.extra = Extra {
                    and: true,
                    or: true,
                    not: true,
                };
                return Ok(Err((location, last)));
            }
            ["future", "keywords", word] => {
                match *word {
                    "and" => self.extra.and = true,
                    "or" => self.extra.or = true,
                    "not" => self.extra.not = true,
                    "in" | "every" | "if" | "contains" => {}
                    other => return self.error(format!("unexpected keyword import: {other}")),
                }
                return Ok(Err((location, last)));
            }
            _ => {}
        }
        let input = words[0] == "input";
        if !input && words[0] != "data" {
            return self
                .error("invalid import path: it must begin with data, input, rego or future");
        }
        let alias = alias.unwrap_or(last);
        if self.is_keyword(&alias) {
            return self.error(format!("an import must not be named by a keyword: {alias}"));
        }
        Ok(Ok(Import {
            location,
            input,
            path: path[1..].to_vec(),
            alias,
        }))
    }

    fn rule(&mut self) -> Result<Rule> {
        let default = self.is_word("default") && {
            self.next();
            true
        };
        let location = self.here();
        let name = self.name()?;
        let mut path = Vec::new();
        loop {
            self.few_keys(path.len())?;
            if self.is_joined(".") {
                self.next();
                let at = self.here();
                let part = self.joined_name()?;
                path.push(self.term(at, TermKind::Const(Value::string(part)))?);
            } else if self.is_joined("[") {
                self.next();
                path.push(self.expression()?);
                self.expect("]")?;
            } else {
                break;
            }
        }
        let refused = if matches!(&*name, "input" | "data") {
            Some(format!("rules must not shadow {name}"))
        } else if path.is_empty() && self.is_keyword(&name) {
            Some(format!("{name} keyword cannot be used for rule name"))
        } else {
            None
        };
        if let Some(message) = refused {
            // OPA's parser takes `input` and `data`, and its compiler doesn't.
            let code = match self.is_keyword(&name) {
                true => LoadCode::Parse,
                false => LoadCode::Compile,
            };
            return Err(LoadError::new(code, &location, message));
        }
        let mut args = None;
        if self.is_joined("(") {
            self.next();
            // Without arguments, `f()` is the rule `f`.
            args = Some(self.list(")")?).filter(|args| !args.is_empty());
            if self.is_word("contains") {
                return self.error("a function cannot be a set: unexpected contains keyword");
            }
        }
        let mut member = None;
        let mut value = None;
        if args.is_none() && self.is_word("contains") {
            self.next();
            member = Some(self.expression()?);
        } else if self.is(":=") || self.is("=") {
            self.next();
            value = Some(self.expression()?);
        }
        if default {
            if value.is_none() {
                return self.gap("illegal default rule (must have a value)");
            }
            return Ok(Rule {
                location,
                default,
                name,
                path,
                args,
                member,
                value,
                body: Vec::new(),
                elses: Vec::new(),
            });
        }
        let mut body = Vec::new();
        let mut elses = Vec::new();
        if self.take_word("if") {
            body = self.if_body()?;
            if self.is_word("else") && member.is_some() {
                return self.error("else keyword cannot be used on multi-value rules");
            }
            if self.is_word("else") && path.iter().any(|key| !is_const(key)) {
                return self
                    .error("else keyword cannot be used on rules with variables in the head");
            }
            elses = self.elses()?;
            if self.is("{") {
                return self.gap("a rule has one body in braces after `if`");
            }
        } else if self.is("{") && !self.on_new_line() {
            return self.error("`if` keyword is required before rule body");
        } else if value.is_none() && args.is_some() {
            return self.gap("a function must have a value or a body: `:=` or `if` expected");
        } else if value.is_none() && member.is_none() {
            // `input.f` on a line of its own is a condition left outside the
            // body above it, and no rule.
            return self
                .error("rule must have a value or a body: `:=`, `contains` or `if` expected");
        }
        Ok(Rule {
            location,
            default,
            name,
            path,
            args,
            member,
            value,
            body,
            elses,
        })
    }

    /// The `else`s of a rule, each after a body.
    fn elses(&mut self) -> Result<Vec<Else>> {
        let mut elses = Vec::new();
        loop {
            let location = self.here();
            if !self.take_word("else") {
                return Ok(elses);
            }
            let mut value = None;
            if self.is(":=") || self.is("=") {
                self.next();
                value = Some(self.expression()?);
            }
            if !self.take_word("if") {
                if value.is_none() {
                    return self.error("expected `:=` or `if` after else");
                }
                let body = Vec::new();
                elses.push(Else {
                    location,
                    value,
                    body,
                });
                return Ok(elses);
            }
            // Here braces are always a body.
            let body = if self.is("{") {
                self.braced()?
            } else {
                vec![self.statement()?]
            };
            elses.push(Else {
                location,
                value,
                body,
            });
        }
    }

    /// What follows `if`: one statement, or a body in braces. Braces that can
    /// be read as a term are one, as `{x | ...}` and `{"a": x}` are, but for a
    /// set: `{x}` is a body.
    fn if_body(&mut self) -> Result<Vec<Stmt>> {
        let braces = self.is("{");
        let back = self.at;
        match self.statement() {
            Ok(statement) => {
                let set = matches!(&statement.kind, StmtKind::Term(t) if matches!(t.kind, TermKind::Set(_)));
                if !(braces && set) {
                    return Ok(vec![statement]);
                }
            }
            Err(error) if !braces || is_ours(&error) => return Err(error),
            Err(_) => {}
        }
        self.at = back;
        self.braced()
    }

    fn braced(&mut self) -> Result<Vec<Stmt>> {
        self.expect("{")?;
        let body = self.body(Some("}"))?;
        self.expect("}")?;
        Ok(body)
    }

    /// Statements up to the symbol that closes them, or to the end. A `;`
    /// stands between two, and never after the last.
    fn body(&mut self, close: Option<&str>) -> Result<Vec<Stmt>> {
        let closed = |parser: &Self| match close {
            Some(symbol) => parser.is(symbol),
            None => parser.token().tok == Tok::End,
        };
        if closed(self) {
            return self.error("found empty body");
        }
        let mut out = Vec::new();
        loop {
            out.push(self.statement()?);
            if self.take(";") {
                continue;
            }
            if closed(self) {
                return Ok(out);
            }
            if !self.on_new_line() || self.token().tok == Tok::End {
                return self.unexpected();
            }
        }
    }

    /// One statement and its `with`s.
    fn statement(&mut self) -> Result<Stmt> {
        let location = self.here();
        let mut statement = if self.take_word("some") {
            stmt(location, self.some()?)
        } else if self.take_word("every") {
            stmt(location, self.every()?)
        } else {
            let first = self.nested(Self::first_operand)?;
            self.or_chain(first)?
        };
        self.attach(&mut statement)?;
        // Whoever reads this one as an operand marks it.
        statement.operand = false;
        Ok(statement)
    }

    /// Gives a statement the `with`s that follow it.
    fn attach(&mut self, statement: &mut Stmt) -> Result<()> {
        if !self.is_word("with") {
            return Ok(());
        }
        if !statement.with.is_empty() {
            return self.error("`with` after brackets that end in a `with`: write one of them");
        }
        statement.with = self.withs()?;
        Ok(())
    }

    fn withs(&mut self) -> Result<Vec<(Term, Term)>> {
        let mut with = Vec::new();
        while self.take_word("with") {
            let target = self.primary()?;
            if !self.take_word("as") {
                return self.error("expected `as` after the target of `with`");
            }
            with.push((target, self.expression()?));
        }
        Ok(with)
    }

    /// Runs one more level of the grammar, within the depth limit and with
    /// stack enough for it.
    fn nested<T>(&mut self, read: fn(&mut Self) -> Result<T>) -> Result<T> {
        self.spend()?;
        if self.open >= 2 * MAX_DEPTH {
            return self.too_deep();
        }
        self.open += 1;
        let out = stacker::maybe_grow(128 * 1024, 1024 * 1024, || read(self));
        self.open -= 1;
        out
    }

    /// `some x, y`, `some x in xs` or `some k, v in xs`.
    /// <https://www.openpolicyagent.org/docs/policy-reference/keywords/some>
    fn some(&mut self) -> Result<StmtKind> {
        let mut terms = vec![self.above_in()?];
        while self.take(",") {
            terms.push(self.above_in()?);
        }
        if self.take_word("in") {
            let domain = self.above_in()?;
            let value = terms.pop();
            let key = terms.pop();
            return match value {
                Some(value) if terms.is_empty() => Ok(StmtKind::SomeIn(key, value, domain)),
                _ => self.error("illegal variables in `some ... in`: at most a key and a value"),
            };
        }
        let mut names = Vec::new();
        for term in terms {
            let TermKind::Var(name) = term.kind else {
                return self.error("expected a variable after `some`");
            };
            names.push((name, term.location));
        }
        Ok(StmtKind::Some(names))
    }

    /// `every x in xs { ... }` or `every k, v in xs { ... }`.
    /// <https://www.openpolicyagent.org/docs/policy-reference/keywords/every>
    fn every(&mut self) -> Result<StmtKind> {
        let first = self.primary()?;
        let (key, value) = if self.take(",") {
            (Some(first), self.primary()?)
        } else {
            (None, first)
        };
        if !self.take_word("in") {
            return self.error("expected `in` after the variables of `every`");
        }
        let domain = self.above_in()?;
        let body = self.braced()?;
        Ok(StmtKind::Every(key, value, domain, body))
    }
}

/// Whether OPA may take what was refused: reading it in another way as well
/// would only hide that.
fn is_ours(error: &LoadError) -> bool {
    matches!(error.code, LoadCode::TooLarge | LoadCode::Unsupported)
}

fn stmt(location: Location, kind: StmtKind) -> Stmt {
    Stmt {
        location,
        kind,
        operand: false,
        with: Vec::new(),
    }
}

fn is_const(term: &Term) -> bool {
    matches!(term.kind, TermKind::Const(_))
}
