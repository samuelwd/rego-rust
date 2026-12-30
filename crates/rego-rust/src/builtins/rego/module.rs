//! Writes a parsed module as OPA's JSON for its syntax tree.
//!
//! The syntax tree records keyword imports by name and location, but omits
//! their full paths and whether a rule head used `:=` or `=`. The writer
//! recovers those details from the tokens.

use super::super::{Context, Failure};
use crate::ast::{Module, Name, Rule, Stmt, StmtKind, TemplatePart, Term, TermKind};
use crate::error::Location;
use crate::error::{EvalCode, Fault};
use crate::lexer::{Comment, Tok, Token};
use crate::value::{Repr, Value};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::cmp::Ordering;
use std::sync::Arc;

type Made = Result<Value, Failure>;

struct Writer<'c, 't> {
    context: &'c mut Context,
    text: &'t str,
    /// The position at which each line starts.
    lines: Vec<usize>,
    tokens: Arc<[Token]>,
    /// The number of `_` seen so far. Each becomes a variable of its own.
    wildcards: usize,
}

pub fn write(
    context: &mut Context,
    name: &str,
    text: &str,
    module: &Module,
    tokens: Arc<[Token]>,
    comments: Vec<Comment>,
) -> Made {
    let starts = text.match_indices('\n').map(|(at, _)| at + 1);
    let mut writer = Writer {
        context,
        text,
        lines: std::iter::once(0).chain(starts).collect(),
        tokens,
        wildcards: 0,
    };
    let mut fields = vec![("package", writer.package(module)?)];
    let imports = writer.imports()?;
    if !imports.is_empty() {
        fields.push(("imports", Value::array(imports)));
    }
    let mut rules = Vec::new();
    for rule in &module.rules {
        rules.push(writer.rule(rule)?);
    }
    if !rules.is_empty() {
        fields.push(("rules", Value::array(rules)));
    }
    let mut list = Vec::new();
    // All comments share one copy of the file name.
    let name = Value::string(name);
    for comment in comments {
        writer.count(super::COMMENT + comment.text.len() * 2)?;
        let line = writer.lines[comment.row as usize - 1];
        // OPA counts columns in characters.
        let before = &text[line..line + comment.col as usize - 1];
        let place = vec![
            ("file", name.clone()),
            ("row", Value::int(comment.row.into())),
            ("col", Value::int(before.chars().count() as i64 + 1)),
        ];
        list.push(object(vec![
            ("Text", Value::string(STANDARD.encode(comment.text))),
            ("Location", object(place)),
        ]));
    }
    if !list.is_empty() {
        fields.push(("comments", Value::array(list)));
    }
    Ok(object(fields))
}

fn object(fields: Vec<(&str, Value)>) -> Value {
    let pairs = fields.into_iter().map(|(k, v)| (Value::string(k), v));
    Value::object(pairs.collect())
}

fn typed(kind: &str, value: Value) -> Value {
    object(vec![("type", Value::string(kind)), ("value", value)])
}

fn var(name: &str) -> Value {
    typed("var", Value::string(name))
}

fn string(text: &str) -> Value {
    typed("string", Value::string(text))
}

/// Returns a path of names as a reference, such as `internal.member_2`.
fn path(names: &[&str]) -> Value {
    let mut parts = vec![var(names[0])];
    parts.extend(names[1..].iter().map(|name| string(name)));
    typed("ref", Value::array(parts))
}

/// Returns the body of a rule that is written without one: `true`.
fn always() -> Value {
    Value::array(vec![object(vec![
        ("index", Value::int(0)),
        ("generated", Value(Repr::Bool(true))),
        ("terms", typed("boolean", Value(Repr::Bool(true)))),
    ])])
}

impl Writer<'_, '_> {
    /// Adds 64 bytes to the given size and counts twice the sum, because each object
    /// has its own copies of its field names.
    fn count(&mut self, size: usize) -> Result<(), Failure> {
        self.context.tick(1)?;
        self.context.grow(2 * (size as u64 + 64))?;
        Ok(())
    }

    fn at(&self, location: &Location) -> usize {
        let place = (location.row, location.col);
        self.tokens.partition_point(|t| (t.row, t.col) < place)
    }

    fn is_word(&self, at: usize, word: &str) -> bool {
        let joined = |t: &Token| !t.spaced && matches!(t.tok, Tok::Sym("." | "["));
        matches!(&self.tokens[at].tok, Tok::Ident(name) if **name == *word)
            && !joined(&self.tokens[at + 1])
            && !(at > 0 && matches!(self.tokens[at - 1].tok, Tok::Sym(".")))
    }

    fn is_braced_not(&self, location: &Location) -> bool {
        let next = self.tokens.get(self.at(location) + 1);
        next.is_none_or(|t| matches!(t.tok, Tok::Sym("{")))
    }

    fn package(&mut self, module: &Module) -> Made {
        let mut parts = vec![var("data")];
        // The parser reads `package data.a` as `package a`, and OPA's tree has
        // both names.
        if matches!(&self.tokens[1].tok, Tok::Ident(name) if &**name == "data")
            && matches!(self.tokens[2].tok, Tok::Sym("." | "["))
        {
            parts.push(string("data"));
        }
        for part in &module.package {
            parts.push(self.value(part)?);
        }
        Ok(object(vec![("path", Value::array(parts))]))
    }

    /// Goes through the tokens outside any brackets, starting at `at`, and
    /// returns the position of the first one that `stop` accepts.
    fn outside(&self, mut at: usize, stop: impl Fn(usize) -> bool) -> usize {
        let mut open = 0usize;
        while at + 1 < self.tokens.len() {
            match self.tokens[at].tok {
                Tok::Sym("(" | "[" | "{") => open += 1,
                Tok::Sym(")" | "]" | "}") => open = open.saturating_sub(1),
                _ if open == 0 && stop(at) => break,
                _ => {}
            }
            at += 1;
        }
        at
    }

    fn starts_import(&self, at: usize) -> bool {
        // After a dot, `import` is a key.
        at > 0 && self.is_word(at, "import") && self.tokens[at - 1].tok != Tok::Sym(".")
    }

    fn imports(&mut self) -> Result<Vec<Value>, Failure> {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            at = self.outside(at, |at| self.starts_import(at));
            if at + 1 >= self.tokens.len() {
                return Ok(out);
            }
            self.count(1)?;
            let mut parts = Vec::new();
            at += 1;
            loop {
                match &self.tokens[at].tok {
                    Tok::Ident(name) if parts.is_empty() => parts.push(var(name)),
                    Tok::Ident(name) | Tok::String(name) => parts.push(string(name)),
                    Tok::Sym("." | "[" | "]") => {}
                    _ => break,
                }
                at += 1;
                let next = &self.tokens[at];
                if next.spaced && !matches!(self.tokens[at - 1].tok, Tok::Sym("." | "[")) {
                    break;
                }
            }
            let mut fields = vec![("path", typed("ref", Value::array(parts)))];
            if self.is_word(at, "as")
                && let Tok::Ident(alias) = &self.tokens[at + 1].tok
            {
                let alias = alias.clone();
                fields.push(("alias", Value::string(self.own_name(&alias))));
            }
            out.push(object(fields));
        }
    }

    /// Returns whether the next assignment uses `:=`, and the position at which
    /// its value starts. The search starts at the token `at`.
    fn assigned(&self, at: usize) -> (bool, usize) {
        let at = self.outside(at, |at| matches!(self.tokens[at].tok, Tok::Sym(":=" | "=")));
        let last = self.tokens.len() - 1;
        (
            matches!(self.tokens[at].tok, Tok::Sym(":=")),
            last.min(at + 1),
        )
    }

    fn rule(&mut self, rule: &Rule) -> Made {
        self.count(512)?;
        let mut at = self.at(&rule.location);
        let bare = rule.body.is_empty();
        let name = self.own_name(&rule.name);
        let mut reference = vec![var(&name)];
        reference.extend(self.terms(&rule.path)?);
        let args = self.terms(rule.args.as_deref().unwrap_or_default())?;
        let mut assign = false;
        if rule.value.is_some() {
            (assign, at) = self.assigned(at);
        }
        let member = rule.member.as_ref();
        let member = member.map(|term| self.term(term)).transpose()?;
        let value = match &rule.value {
            Some(term) => Some(self.term(term)?),
            None if member.is_none() => Some(typed("boolean", Value(Repr::Bool(true)))),
            None => None,
        };
        // For a head with a single key, OPA's tree has the fields `name` and
        // `key` only in some forms.
        let plain = rule.args.is_none() && !rule.default;
        let mut named = rule.path.is_empty();
        let mut key = None;
        if let ([only], None) = (&rule.path[..], &rule.member) {
            named = !rule.default && rule.value.is_some() && (!bare || plain);
            let loose = matches!(only.kind, TermKind::Ref(..)) || !is_ground(only);
            key = (plain && (bare || loose)).then(|| reference[1].clone());
        }
        let mut head = vec![("ref", Value::array(reference))];
        if named {
            head.push(("name", Value::string(name)));
        }
        head.extend(member.or(key).map(|key| ("key", key)));
        let body = self.body(&rule.body)?;
        let elses = self.elses(rule, &head, &args, assign, at)?;
        if !args.is_empty() {
            head.push(("args", Value::array(args)));
        }
        head.extend(value.map(|value| ("value", value)));
        if assign {
            head.push(("assign", Value(Repr::Bool(true))));
        }
        let mut fields = vec![("head", object(head)), ("body", body)];
        if rule.default {
            fields.push(("default", Value(Repr::Bool(true))));
        }
        fields.extend(elses.map(|rule| ("else", rule)));
        Ok(object(fields))
    }

    /// Returns the `else` branches of a rule. Each branch contains the next
    /// one, and has a head like the rule's own.
    fn elses(
        &mut self,
        rule: &Rule,
        head: &[(&'static str, Value)],
        args: &[Value],
        first: bool,
        mut at: usize,
    ) -> Result<Option<Value>, Failure> {
        let mut made = Vec::new();
        for branch in &rule.elses {
            self.count(512 + 64 * args.len())?;
            let mut assign = first;
            at = self.outside(at, |at| self.is_word(at, "else")) + 1;
            if branch.value.is_some() {
                (assign, at) = self.assigned(at);
            }
            let mut head = head.to_vec();
            if !args.is_empty() {
                let mut args = args.to_vec();
                for (arg, term) in args.iter_mut().zip(rule.args.iter().flatten()) {
                    if matches!(term.kind, TermKind::Wildcard) {
                        *arg = self.wildcard();
                    }
                }
                head.push(("args", Value::array(args)));
            }
            let value = match &branch.value {
                Some(term) => self.term(term)?,
                None => typed("boolean", Value(Repr::Bool(true))),
            };
            head.push(("value", value));
            if assign {
                head.push(("assign", Value(Repr::Bool(true))));
            }
            let body = self.body(&branch.body)?;
            made.push(vec![("head", object(head)), ("body", body)]);
        }
        let mut inner = None;
        while let Some(mut fields) = made.pop() {
            fields.extend(inner.map(|rule| ("else", rule)));
            inner = Some(object(fields));
        }
        Ok(inner)
    }

    fn body(&mut self, body: &[Stmt]) -> Made {
        if body.is_empty() {
            return Ok(always());
        }
        let mut out = Vec::new();
        for (index, statement) in body.iter().enumerate() {
            out.push(self.statement(index, statement)?);
        }
        Ok(Value::array(out))
    }

    fn statement(&mut self, index: usize, statement: &Stmt) -> Made {
        self.count(128)?;
        let mut fields = vec![("index", Value::int(index as i64))];
        let mut kind = &statement.kind;
        if let StmtKind::Not(inner, false) = kind
            && let [inner] = &inner[..]
        {
            fields.push(("negated", Value(Repr::Bool(true))));
            kind = &inner.kind;
        }
        let terms = match kind {
            // `not {…}` could contain a body or a set, and the syntax tree
            // doesn't distinguish the two.
            StmtKind::Not(inner, true) if !self.is_braced_not(&statement.location) => object(vec![
                ("type", "not".into()),
                ("body", self.body(inner)?),
                ("explicit_body", Value(Repr::Bool(false))),
            ]),
            StmtKind::Term(term) => self.whole(term)?,
            StmtKind::Assign(left, right) => {
                Value::array(vec![path(&["assign"]), self.term(left)?, self.term(right)?])
            }
            StmtKind::Unify(left, right) => {
                Value::array(vec![path(&["eq"]), self.term(left)?, self.term(right)?])
            }
            StmtKind::Some(names) => {
                let symbols = names.iter().map(|(name, _)| var(name));
                object(vec![("symbols", Value::array(symbols.collect()))])
            }
            StmtKind::SomeIn(key, value, domain) => {
                let name = if key.is_some() {
                    "member_3"
                } else {
                    "member_2"
                };
                let mut call = vec![path(&["internal", name])];
                for term in key.iter().chain([value, domain]) {
                    call.push(self.term(term)?);
                }
                let call = typed("call", Value::array(call));
                object(vec![("symbols", Value::array(vec![call]))])
            }
            StmtKind::Every(key, value, domain, body) => {
                let key = key.as_ref().map(|key| self.term(key)).transpose()?;
                object(vec![
                    ("key", key.unwrap_or(Value(Repr::Null))),
                    ("value", self.term(value)?),
                    ("domain", self.term(domain)?),
                    ("body", self.body(body)?),
                ])
            }
            StmtKind::Not(..) | StmtKind::And(..) | StmtKind::Or(..) => {
                let message = "the module uses `and`, `or` or `not` as Rego v2 has them";
                return Err(Fault::new(EvalCode::Internal, message).into());
            }
        };
        fields.push(("terms", terms));
        self.withs(&mut fields, &statement.with)?;
        Ok(object(fields))
    }

    fn withs(
        &mut self,
        fields: &mut Vec<(&str, Value)>,
        with: &[(Term, Term)],
    ) -> Result<(), Failure> {
        let mut out = Vec::new();
        for (target, value) in with {
            out.push(object(vec![
                ("target", self.term(target)?),
                ("value", self.term(value)?),
            ]));
        }
        if !out.is_empty() {
            fields.push(("with", Value::array(out)));
        }
        Ok(())
    }

    /// Writes a term that is a whole statement. A call then becomes an array of
    /// its parts.
    fn whole(&mut self, term: &Term) -> Made {
        match &term.kind {
            TermKind::Call(name, args) if self.negative(term).is_none() => self.call(name, args),
            _ => self.term(term),
        }
    }

    /// Returns the negated number for unary minus applied to a numeric literal.
    /// For example, OPA represents `- 1` as a number and this engine as `0 - 1`.
    /// Returns `None` for other terms.
    fn negative(&self, term: &Term) -> Option<Value> {
        let TermKind::Call(name, args) = &term.kind else {
            return None;
        };
        let [zero, right] = &args[..] else {
            return None;
        };
        let TermKind::Const(Value(Repr::Number(n))) = &right.kind else {
            return None;
        };
        let written = **name == ["minus".into()]
            && zero.location == term.location
            && matches!(self.tokens[self.at(&term.location)].tok, Tok::Sym("-"));
        written.then(|| Value(Repr::Number(n.neg())))
    }

    fn call(&mut self, name: &[Name], args: &[Term]) -> Made {
        let names: Vec<&str> = name.iter().map(|n| &**n).collect();
        let mut out = vec![path(&names)];
        out.extend(self.terms(args)?);
        Ok(Value::array(out))
    }

    fn wildcard(&mut self) -> Value {
        var(&self.own_name(&"_".into()))
    }

    /// Returns the name, or a new unique name for each `_`.
    fn own_name(&mut self, name: &Name) -> Name {
        if &**name != "_" {
            return name.clone();
        }
        self.wildcards += 1;
        format!("${}", self.wildcards - 1).into()
    }

    fn terms(&mut self, terms: &[Term]) -> Result<Vec<Value>, Failure> {
        terms.iter().map(|term| self.term(term)).collect()
    }

    fn value(&mut self, value: &Value) -> Made {
        self.count(value.as_str().map_or(1, str::len))?;
        Ok(match value {
            Value(Repr::Null) => typed("null", Value::object(Vec::new())),
            Value(Repr::Bool(_)) => typed("boolean", value.clone()),
            Value(Repr::Number(_)) => typed("number", value.clone()),
            Value(Repr::Set(_)) => typed("set", Value::array(Vec::new())),
            _ => typed("string", value.clone()),
        })
    }

    fn term(&mut self, term: &Term) -> Made {
        self.count(1)?;
        Ok(match &term.kind {
            TermKind::Const(value) => return self.value(value),
            // `input` and `data` are written as references everywhere.
            TermKind::Var(name) if matches!(&**name, "input" | "data") => path(&[name]),
            TermKind::Var(name) => var(name),
            TermKind::Wildcard => self.wildcard(),
            TermKind::Ref(head, keys) => {
                let mut parts = vec![match &head.kind {
                    TermKind::Var(name) => var(name),
                    _ => self.term(head)?,
                }];
                parts.extend(self.terms(keys)?);
                typed("ref", Value::array(parts))
            }
            TermKind::Call(..) if self.negative(term).is_some() => {
                typed("number", self.negative(term).unwrap_or(Value(Repr::Null)))
            }
            TermKind::Call(name, args) => typed("call", self.call(name, args)?),
            TermKind::Array(items) => typed("array", Value::array(self.terms(items)?)),
            TermKind::Set(items) => {
                let mut items = self.terms(items)?;
                self.sort(&mut items, |item| item)?;
                items.dedup();
                typed("set", Value::array(items))
            }
            TermKind::Object(entries) => {
                let mut pairs = Vec::new();
                for (key, value) in entries {
                    pairs.push((self.term(key)?, self.term(value)?));
                }
                self.sort(&mut pairs, |(key, _)| key)?;
                let pairs = pairs.into_iter().map(|(k, v)| Value::array(vec![k, v]));
                typed("object", Value::array(pairs.collect()))
            }
            TermKind::ArrayCompr(head, body) => {
                let fields = vec![("term", self.term(head)?), ("body", self.body(body)?)];
                typed("arraycomprehension", object(fields))
            }
            TermKind::SetCompr(head, body) => {
                let fields = vec![("term", self.term(head)?), ("body", self.body(body)?)];
                typed("setcomprehension", object(fields))
            }
            TermKind::ObjectCompr(head, body) => {
                let fields = vec![
                    ("key", self.term(&head.0)?),
                    ("value", self.term(&head.1)?),
                    ("body", self.body(body)?),
                ];
                typed("objectcomprehension", object(fields))
            }
            TermKind::Template(parts) => self.template(&term.location, parts)?,
        })
    }

    fn template(&mut self, location: &Location, parts: &[TemplatePart]) -> Made {
        let mut out = Vec::new();
        for part in parts {
            out.push(match part {
                TemplatePart::Text(text) => {
                    self.count(text.len())?;
                    string(text)
                }
                // A scalar is written as a part of its own, without its `with`.
                TemplatePart::Term(term, _) if is_scalar(term) => self.term(term)?,
                TemplatePart::Term(term, with) => {
                    let mut fields = vec![("index", Value::int(0)), ("terms", self.whole(term)?)];
                    self.withs(&mut fields, with)?;
                    object(fields)
                }
            });
        }
        let parts = match out.is_empty() {
            true => Value(Repr::Null),
            false => Value::array(out),
        };
        let line = self.lines.get(location.row as usize - 1).copied();
        let start = line.unwrap_or(0) + location.col as usize - 1;
        let raw = self.text.as_bytes().get(start + 1) == Some(&b'`');
        let fields = vec![("parts", parts), ("multi_line", Value(Repr::Bool(raw)))];
        Ok(typed("templatestring", object(fields)))
    }

    /// Sorts terms in OPA's order.
    fn sort<T>(&mut self, items: &mut [T], key: fn(&T) -> &Value) -> Result<(), Failure> {
        let mut steps = 0;
        items.sort_by(|a, b| compare(key(a), key(b), &mut steps));
        self.context.tick(steps)?;
        Ok(())
    }
}

fn is_scalar(term: &Term) -> bool {
    matches!(&term.kind, TermKind::Const(value) if value.items().is_none() && value.pairs().is_none())
}

fn is_ground(term: &Term) -> bool {
    match &term.kind {
        TermKind::Const(_) => true,
        TermKind::Ref(_, terms)
        | TermKind::Call(_, terms)
        | TermKind::Array(terms)
        | TermKind::Set(terms) => terms.iter().all(is_ground),
        TermKind::Object(entries) => entries.iter().all(|(k, v)| is_ground(k) && is_ground(v)),
        _ => false,
    }
}

/// The types of terms in OPA's order.
const ORDER: [&str; 14] = [
    "null",
    "boolean",
    "number",
    "string",
    "templatestring",
    "var",
    "ref",
    "array",
    "object",
    "set",
    "arraycomprehension",
    "objectcomprehension",
    "setcomprehension",
    "call",
];

/// Compares the JSON of two terms in OPA's order.
fn compare(a: &Value, b: &Value, steps: &mut u64) -> Ordering {
    *steps += 1;
    let kind = |v: &Value| {
        let kind = v.get_str("type").and_then(Value::as_str);
        ORDER.iter().position(|k| Some(*k) == kind)
    };
    let (Some(left), Some(right)) = (a.get_str("value"), b.get_str("value")) else {
        return a.cmp(b);
    };
    let kinds = kind(a);
    let order = kinds.cmp(&kind(b));
    if order.is_ne() {
        return order;
    }
    let (Some(left), Some(right)) = (left.items(), right.items()) else {
        return left.cmp(right);
    };
    if kinds.map(|at| ORDER[at]) == Some("object") {
        return compare_objects(left, right, steps);
    }
    for (x, y) in left.iter().zip(right) {
        let order = compare(x, y, steps);
        if order.is_ne() {
            return order;
        }
    }
    left.len().cmp(&right.len())
}

fn compare_objects(left: &[Value], right: &[Value], steps: &mut u64) -> Ordering {
    for (x, y) in left.iter().zip(right) {
        for (x, y) in x
            .items()
            .into_iter()
            .flatten()
            .zip(y.items().into_iter().flatten())
        {
            let order = compare(x, y, steps);
            if order.is_ne() {
                return order;
            }
        }
    }
    left.len().cmp(&right.len())
}
