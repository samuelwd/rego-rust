//! Parses tokens into a module: its package, imports, rules, and statements. `and`, `or`,
//! and `not` are in `parser/logic.rs`, and terms are in `parser/terms.rs`.
//!
//! The grammar is that of Rego v1 in OPA 1.22.2, with the keywords that `import rego.v2` and
//! `future.keywords.{and,or,not}` add.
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

/// The maximum depth of a term, including bodies inside comprehensions. Operators in a
/// chain such as `a + b + c` add to the depth. Each `and` or `or` chain has this limit too.
pub const MAX_DEPTH: u16 = 250;

/// The maximum number of keys in a path.
pub const MAX_KEYS: usize = 500;

/// Words that can't be used as a name on their own.
const KEYWORDS: [&str; 17] = [
    "as", "contains", "data", "default", "else", "every", "false", "if", "import", "in", "input",
    "not", "null", "package", "some", "true", "with",
];

/// The keywords that a module enabled through imports.
#[derive(Clone, Copy, Default)]
struct Extra {
    and: bool,
    or: bool,
    not: bool,
}

pub struct Parser {
    file: Arc<str>,
    tokens: Arc<[Token]>,
    /// What the tokens form, such as `policy`, for an error message at their end.
    whole: &'static str,
    at: usize,
    extra: Extra,
    /// How many more terms the parser can try. For some forms, the parser tries one reading
    /// and goes back if it fails. If such forms are nested, that could take exponential
    /// time without this limit.
    tries: usize,
    /// How many terms and statements enclose the current one.
    open: u16,
    watch: Watch,
}

/// Parses the text of a module.
pub fn module(file: &str, text: &str) -> Result<Module> {
    let file: Arc<str> = file.into();
    let tokens = lexer::tokens(&file, text, &Watch::default())?.into();
    module_of(file, tokens)
}

/// Parses the tokens of a module.
pub fn module_of(file: Arc<str>, tokens: Arc<[Token]>) -> Result<Module> {
    Parser::new(file, tokens).module()
}

/// Parses the package at the start of a module, and returns its path as written. The path
/// starts with `data` only if the module says so.
pub fn package(file: &str, text: &str) -> Result<Vec<Value>> {
    let file: Arc<str> = file.into();
    let tokens = lexer::tokens(&file, text, &Watch::default())?.into();
    Parser::new(file, tokens).package()
}

/// Parses a query, which is a body without braces.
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

/// Returns whether the name followed by `(...)` is parsed as a call of a function with this
/// name in every module, whatever keywords the module imports. Always `false` if the first
/// word of the name is a keyword, `and`, `or`, or `_`.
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
        // This can't be out of bounds: the last token is `End`, and `next` never goes past it.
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

    /// Returns an error for something that OPA's parser accepts and this one doesn't. Its
    /// code is `Unsupported` and not `Parse`, so that `rego.parse_module` ends the evaluation
    /// instead of treating the text as invalid.
    fn gap<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LoadError::new(LoadCode::Unsupported, &self.here(), message))
    }

    fn is(&self, symbol: &str) -> bool {
        matches!(&self.token().tok, Tok::Sym(s) if *s == symbol)
    }

    /// Returns whether the token is this symbol and has no white space before it. For
    /// example, `[` after a space starts an array and not a key.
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

    /// Returns the error for a token that isn't valid at this place.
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

    /// Returns whether the token is this word, used as a keyword. A word directly followed by
    /// `.` or `[` is a name, as in `if.foo`. So is `contains` directly followed by `(`, as in
    /// `contains("a", "b")`.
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

    /// Reads the name after a `.`. There can't be white space between the two.
    fn joined_name(&mut self) -> Result<Name> {
        if self.token().spaced {
            return self.error("expected a name right after the `.`");
        }
        self.name()
    }

    /// Returns whether a word is a keyword in this module, and so can't be used as a name.
    fn is_keyword(&self, word: &str) -> bool {
        match word {
            "and" => self.extra.and,
            "or" => self.extra.or,
            "input" | "data" => false,
            word => KEYWORDS.contains(&word),
        }
    }

    /// Returns whether the token is on a later line than the end of the previous token.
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

    /// Reads a path of constant keys, such as `a.b["c"]`.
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

    /// Reads an import, such as `import data.a.b as c`. Keyword imports return their location
    /// and final name in the inner `Err`. They enable any additional keywords, such as `and`
    /// in `future.keywords.and`. Rego v1 keywords such as `in` are already enabled.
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
            // In OPA, the parser accepts `input` and `data` as names, and the compiler
            // refuses them.
            let code = match self.is_keyword(&name) {
                true => LoadCode::Parse,
                false => LoadCode::Compile,
            };
            return Err(LoadError::new(code, &location, message));
        }
        let mut args = None;
        if self.is_joined("(") {
            self.next();
            // `f()`, without arguments, is the same as the rule `f`.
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
            // A condition written after the end of a body, such as `x.f` on its own line,
            // must not be taken for a rule without a value or body.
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

    /// Reads the `else`s of a rule.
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
            // After `else ... if`, braces are always a body, unlike in `if_body`.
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

    /// Reads what follows `if`: one statement, or a body in braces. Braces that can be read
    /// as a term are a term, such as `{x | ...}` and `{"a": x}`. The exception is a set:
    /// `{x}` is a body.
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

    /// Reads statements up to the symbol `close`, which isn't consumed, or up to the end of
    /// the tokens. Statements are separated by `;` or a new line. A `;` after the last
    /// statement is an error.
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

    /// Reads one statement and its `with` modifiers.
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
        // The caller sets `operand` if it reads this statement as an operand.
        statement.operand = false;
        Ok(statement)
    }

    /// Reads the `with` modifiers that follow a statement, and adds them to it.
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

    /// Runs `read` one nesting level deeper. Checks the depth limit, and allocates more stack
    /// if necessary.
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

    /// Reads what follows `some`, as in `some x, y`, `some x in xs`, or `some k, v in xs`.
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

    /// Reads what follows `every`, as in `every x in xs { ... }` or
    /// `every k, v in xs { ... }`.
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
        let body = self.nested(Self::braced)?;
        Ok(StmtKind::Every(key, value, domain, body))
    }
}

/// Returns whether the error comes from a limit or gap of this engine, so that OPA might
/// accept the text. The parser then returns the error at once: if it tried another reading of
/// the text, it would hide the error.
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
