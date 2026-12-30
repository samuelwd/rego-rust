//! `# METADATA` blocks, and the calls that return their annotations.
//!
//! As in OPA, a call of `rego.metadata.chain` or `rego.metadata.rule` is replaced
//! with its result while the policy is loaded, because only then is it known which
//! rule contains the call. Every block is parsed, even if no call needs it,
//! because OPA refuses a policy with an invalid block.
//! <https://www.openpolicyagent.org/docs/policy-language#metadata>

use super::super::gourl::Url;
use crate::ast::{Module, Rule, Stmt, StmtKind, TemplatePart, Term, TermKind};
use crate::error::{LoadCode, LoadError, Location};
use crate::host::Host;
use crate::json::Refused;
use crate::lexer::{self, Comment};
use crate::stop::Stop;
use crate::value::{Repr, Value};
use crate::{parser, yaml};
use std::collections::HashMap;
use std::sync::Arc;

type Result<T> = std::result::Result<T, LoadError>;

const CHAIN: [&str; 3] = ["rego", "metadata", "chain"];
const RULE: [&str; 3] = ["rego", "metadata", "rule"];

/// The element below a block, to which the block applies.
#[derive(Clone, Copy, PartialEq)]
enum Below {
    Package,
    Import,
    Rule(usize),
    Nothing,
}

struct Block {
    location: Location,
    scope: String,
    below: Below,
    /// The annotations as the built-ins return them.
    value: Value,
}

/// Replaces each call for annotations with its result.
pub fn answer(sources: &[(&str, &str)], modules: &mut [Module], host: &Host) -> Result<()> {
    // The rules that contain such calls, by module and index.
    let mut asking = Vec::new();
    for (module, tree) in modules.iter_mut().enumerate() {
        if !sources[module].1.contains("metadata") {
            continue;
        }
        for (at, rule) in tree.rules.iter_mut().enumerate() {
            let mut asks = false;
            let mut refused = None;
            each_term(rule, &mut |_, term| {
                for name in [&CHAIN, &RULE] {
                    if calls(term, name) {
                        asks = true;
                        let name = name.join(".");
                        if refused.is_none() && !host.allows(&name) {
                            refused = Some((name, term.location.clone()));
                        }
                    }
                }
            });
            if let Some((name, at)) = refused {
                let message = format!("undefined function {name}");
                return Err(LoadError::new(LoadCode::Type, &at, message));
            }
            if asks {
                asking.push((module, at));
            }
        }
    }
    let mut known = Known::default();
    let mut own: HashMap<(usize, usize), Vec<Value>> = HashMap::new();
    for (at, ((name, text), module)) in sources.iter().zip(modules.iter()).enumerate() {
        if !text.contains("METADATA") {
            continue;
        }
        for block in read(name, text, module)? {
            known.add(module, &block)?;
            if let ("rule", Below::Rule(rule)) = (&*block.scope, block.below) {
                own.entry((at, rule)).or_default().push(block.value);
            }
        }
    }
    for (module, at) in asking {
        let mut own = own.remove(&(module, at)).unwrap_or_default();
        let module = &mut modules[module];
        let path = target(&module.package, &module.rules[at]);
        // `rego.metadata.rule` returns the first block with rule scope.
        // The chain lists those blocks from the closest to the farthest.
        let none = Value::object(Vec::new());
        let first = own.first().unwrap_or(&none).clone();
        own.reverse();
        let chain = known.chain(&module.package, &path, &own);
        // An `else` has no annotations of its own.
        let bare = known.chain(&module.package, &path, &[]);
        each_term(&mut module.rules[at], &mut |is_else, term| {
            let value = match (calls(term, &CHAIN), is_else) {
                (true, false) => &chain,
                (true, true) => &bare,
                (false, _) if !calls(term, &RULE) => return,
                (false, false) => &first,
                (false, true) => &none,
            };
            term.kind = TermKind::Const(value.clone());
        });
    }
    Ok(())
}

fn calls(term: &Term, name: &[&str]) -> bool {
    matches!(&term.kind, TermKind::Call(called, args)
        if args.is_empty() && called.iter().map(|n| &**n).eq(name.iter().copied()))
}

/// Returns a rule's path, up to the first part that isn't constant.
fn target(package: &[Value], rule: &Rule) -> Vec<Value> {
    let mut path = package.to_vec();
    path.push(Value::string(rule.name.clone()));
    path.extend(rule.path.iter().map_while(|key| match &key.kind {
        TermKind::Const(value) => Some(value.clone()),
        _ => None,
    }));
    path
}

/// The blocks that apply to more than one rule, by what they apply to.
#[derive(Default)]
struct Known {
    packages: HashMap<Vec<Value>, Value>,
    /// The blocks with the scopes `document` and `subpackages`, which OPA keeps
    /// together.
    paths: HashMap<Vec<Value>, Value>,
}

impl Known {
    fn add(&mut self, module: &Module, block: &Block) -> Result<()> {
        let old = match (&*block.scope, block.below) {
            ("package", _) => self
                .packages
                .insert(module.package.clone(), block.value.clone()),
            ("subpackages", _) => self
                .paths
                .insert(module.package.clone(), block.value.clone()),
            ("document", Below::Rule(at)) => {
                let path = target(&module.package, &module.rules[at]);
                self.paths.insert(path, block.value.clone())
            }
            _ => None,
        };
        if old.is_some() {
            let message = format!("{} annotation redeclared", block.scope);
            return Err(LoadError::new(LoadCode::Type, &block.location, message));
        }
        Ok(())
    }

    fn chain(&self, package: &[Value], path: &[Value], own: &[Value]) -> Value {
        let link = |path: &[Value], value: Option<&Value>| {
            let mut fields = vec![("path".into(), Value::array(path.to_vec()))];
            fields.extend(value.map(|value| ("annotations".into(), value.clone())));
            Value::object(fields)
        };
        let mut out: Vec<Value> = own.iter().map(|value| link(path, Some(value))).collect();
        if out.is_empty() {
            out.push(link(path, None));
        }
        if let Some(value) = self.paths.get(path) {
            out.push(link(path, Some(value)));
        }
        if let Some(value) = self.packages.get(package) {
            out.push(link(package, Some(value)));
        }
        for end in (0..=package.len()).rev() {
            if let Some(value) = self.paths.get(&package[..end]) {
                out.push(link(&package[..end], Some(value)));
            }
        }
        Value::array(out)
    }
}

/// Returns a module's blocks, each with the element below it.
fn read(name: &str, text: &str, module: &Module) -> Result<Vec<Block>> {
    let file: Arc<str> = name.into();
    let (tokens, comments) = lexer::tokens_and_comments(&file, text)?;
    let mut below = vec![(tokens[0].row, Below::Package)];
    below.extend(
        module
            .keywords
            .iter()
            .map(|(at, _)| (at.row, Below::Import)),
    );
    let imports = module.imports.iter().map(|import| import.location.row);
    below.extend(imports.map(|row| (row, Below::Import)));
    let rules = module.rules.iter().enumerate();
    below.extend(rules.map(|(at, rule)| (rule.location.row, Below::Rule(at))));
    below.sort_by_key(|(row, _)| *row);
    let mut out = Vec::new();
    let mut at = 0;
    while at < comments.len() {
        let first = comments[at];
        at += 1;
        if !is_start(&first) {
            continue;
        }
        let mut yaml = String::new();
        let mut last = first.row;
        while let Some(next) = comments.get(at)
            && next.col == 1
            && next.row == last + 1
            && !is_start(next)
        {
            yaml.push_str(next.text.strip_prefix(' ').unwrap_or(next.text));
            yaml.push('\n');
            last = next.row;
            at += 1;
        }
        let location = Location {
            file: file.clone(),
            row: first.row,
            col: 1,
        };
        let next = below.partition_point(|(row, _)| *row <= first.row);
        let below = below.get(next).map_or(Below::Nothing, |(_, what)| *what);
        let raw = match yaml::read(&yaml, yaml::MAX_SIZE) {
            Ok((raw, _)) => Ok(raw),
            Err(Refused::Invalid(why) | Refused::Range(why)) => Err(why),
            Err(Refused::Limit(error)) => {
                let why = format!("{}: {}", error.code.as_str(), error.message);
                return Err(LoadError::new(LoadCode::TooLarge, &location, why));
            }
        };
        let made = raw
            .and_then(|raw| block(&yaml, &raw, below))
            .and_then(|(scope, value)| check(&scope, below, &value).map(|()| (scope, value)));
        let (scope, value) =
            made.map_err(|message| LoadError::new(LoadCode::Parse, &location, message))?;
        out.push(Block {
            location,
            scope,
            below,
            value,
        });
    }
    Ok(out)
}

fn is_start(comment: &Comment) -> bool {
    comment.col == 1 && comment.text.trim().starts_with("METADATA")
}

fn check(scope: &str, below: Below, value: &Value) -> std::result::Result<(), String> {
    let on = match scope {
        "rule" | "document" if !matches!(below, Below::Rule(_)) => "rule",
        "package" | "subpackages" if below != Below::Package => "package",
        "rule" | "document" | "package" | "subpackages" => {
            if value.get_str("entrypoint").is_some() && !matches!(scope, "document" | "package") {
                return Err(format!(
                    "annotation entrypoint applied to non-document or package scope '{scope}'"
                ));
            }
            return Ok(());
        }
        other => {
            return Err(format!(
                "invalid annotation scope '{other}'. Use one of 'rule', 'document', 'package', \
                 or 'subpackages'"
            ));
        }
    };
    Err(format!(
        "annotation scope '{scope}' must be applied to {on}"
    ))
}

type Text<T> = std::result::Result<T, String>;

/// Returns a block's scope and annotations.
fn block(text: &str, raw: &Value, below: Below) -> Text<(String, Value)> {
    if text.trim().is_empty() {
        return Err("expected METADATA block, found whitespace".into());
    }
    if !matches!(raw, Value(Repr::Object(_)) | Value(Repr::Null)) {
        return Err("yaml: a METADATA block must be a mapping".into());
    }
    let field = |name: &str| raw.get_str(name).filter(|v| **v != Value(Repr::Null));
    let mut out: Vec<(Value, Value)> = Vec::new();
    let mut put = |name: &str, value: Value| out.push((name.into(), value));
    for name in ["title", "description"] {
        let text = field(name).map(scalar).transpose()?.unwrap_or_default();
        if !text.is_empty() {
            put(name, text.into());
        }
    }
    let entrypoint = match field("entrypoint") {
        None => false,
        Some(Value(Repr::Bool(on))) => *on,
        Some(_) => return Err("yaml: entrypoint must be true or false".into()),
    };
    if entrypoint {
        put("entrypoint", Value(Repr::Bool(true)));
    }
    let mut scope = field("scope").map(scalar).transpose()?.unwrap_or_default();
    if scope.is_empty() {
        scope = match below {
            Below::Rule(_) if entrypoint => "document",
            Below::Rule(_) => "rule",
            Below::Package => "package",
            Below::Import => "import",
            Below::Nothing => "",
        }
        .into();
    }
    put("scope", scope.clone().into());
    type Read = fn(&Value) -> Text<Value>;
    let lists: [(&str, Read); 4] = [
        ("organizations", |v| Ok(scalar(v)?.into())),
        ("related_resources", resource),
        ("authors", author),
        ("schemas", schema),
    ];
    for (name, read) in lists {
        let Some(list) = field(name) else { continue };
        let Value(Repr::Array(_)) = list else {
            return Err(format!("yaml: {name} must be a list"));
        };
        let items = list.items().unwrap_or_default().iter().map(read);
        let items = items.collect::<Text<Vec<Value>>>()?;
        if !items.is_empty() {
            put(name, Value::array(items));
        }
    }
    if let Some(compile) = field("compile") {
        for unknown in compile
            .get_str("unknowns")
            .and_then(Value::items)
            .into_iter()
            .flatten()
        {
            if let Some(text) = unknown.as_str() {
                reference(text).ok_or_else(|| format!("invalid unknowns element {text:?}"))?;
            }
        }
    }
    for name in ["custom", "labels"] {
        match field(name) {
            None => {}
            Some(map) if map.pairs().is_some_and(<[_]>::is_empty) => {}
            Some(map @ Value(Repr::Object(_))) => put(name, map.clone()),
            Some(_) => return Err(format!("yaml: {name} must be a mapping")),
        }
    }
    Ok((scope, Value::object(out)))
}

fn scalar(value: &Value) -> Text<String> {
    match value {
        Value(Repr::Null) => Ok(String::new()),
        Value(Repr::Bool(_)) | Value(Repr::Number(_)) => Ok(value.to_term()),
        _ => match value.as_str() {
            Some(text) => Ok(text.into()),
            None => Err("yaml: expected a string".into()),
        },
    }
}

fn trimmed<'v>(value: &'v Value, name: &str) -> &'v str {
    let text = value.get_str(name).and_then(Value::as_str);
    text.unwrap_or_default().trim()
}

fn resource(value: &Value) -> Text<Value> {
    let (link, description) = match value.as_str() {
        Some(link) => (link, ""),
        None => (trimmed(value, "ref"), trimmed(value, "description")),
    };
    if link.is_empty() {
        return Err("invalid related-resource definition: 'ref' value required".into());
    }
    let link = Url::parse(link)?.text();
    let mut out = vec![("ref".into(), link.into())];
    if !description.is_empty() {
        out.push(("description".into(), description.into()));
    }
    Ok(Value::object(out))
}

/// Parses an author from a string such as `A Name <mail>` or an object with
/// `name`, `email`, or both.
fn author(value: &Value) -> Text<Value> {
    let (name, email) = match value.as_str() {
        Some(text) => {
            let mut words: Vec<&str> = text.split_whitespace().collect();
            let mail = |word: &str| Some(word.strip_prefix('<')?.strip_suffix('>')?.to_owned());
            let email = words.last().and_then(|word| mail(word));
            if email.is_some() {
                words.pop();
            } else if words.is_empty() {
                return Err("invalid author definition: author is an empty string".into());
            }
            (words.join(" "), email.unwrap_or_default())
        }
        None => {
            let (name, email) = (trimmed(value, "name"), trimmed(value, "email"));
            if name.is_empty() && email.is_empty() {
                return Err("invalid author definition: 'name' and/or 'email' required".into());
            }
            (name.to_owned(), email.to_owned())
        }
    };
    let fields = [("name", name), ("email", email)];
    let given = fields.into_iter().filter(|(_, text)| !text.is_empty());
    Ok(Value::object(
        given.map(|(k, v)| (k.into(), v.into())).collect(),
    ))
}

/// Parses a schema annotation such as `input.x: schema.a.b` or
/// `input.x: {type: string}`.
fn schema(value: &Value) -> Text<Value> {
    let entries = value.pairs().ok_or("yaml: a schema must be a mapping")?;
    let [(path, schema), ..] = entries else {
        return Err("invalid document reference".into());
    };
    let path = path.as_str().and_then(reference);
    let path = path.ok_or("invalid document reference")?;
    let second = match schema {
        Value(Repr::Object(_)) => ("definition".into(), schema.clone()),
        _ => {
            let named = schema.as_str().and_then(|text| match text {
                "schema" => Some(Value::array(vec!["schema".into()])),
                text => reference(text),
            });
            let named = named.filter(|r| r.items().is_some_and(|r| r[0] == "schema".into()));
            let message = "invalid schema reference: it must begin with `schema`";
            ("schema".into(), named.ok_or(message)?)
        }
    };
    Ok(Value::object(vec![("path".into(), path), second]))
}

/// Parses a reference into an array of its parts, each of them a string.
fn reference(text: &str) -> Option<Value> {
    let body = parser::query(text, &Stop::default()).ok()?;
    let [Stmt { kind, with, .. }] = &body[..] else {
        return None;
    };
    let StmtKind::Term(term) = kind else {
        return None;
    };
    if !with.is_empty() {
        return None;
    }
    let part = |term: &Term| match &term.kind {
        TermKind::Var(name) => Some(Value::string(name.clone())),
        TermKind::Const(value) if value.as_str().is_some() => Some(value.clone()),
        TermKind::Const(value) => Some(value.to_term().into()),
        _ => None,
    };
    match &term.kind {
        TermKind::Var(name) if matches!(&**name, "input" | "data") => {
            Some(Value::array(vec![part(term)?]))
        }
        TermKind::Ref(head, keys) => {
            let parts = std::iter::once(&**head).chain(keys).map(part);
            Some(Value::array(parts.collect::<Option<Vec<_>>>()?))
        }
        _ => None,
    }
}

/// Visits the terms of a rule except the targets of `with` modifiers and
/// tells the callback whether each term is in an `else` branch.
fn each_term(rule: &mut Rule, run: &mut dyn FnMut(bool, &mut Term)) {
    let mut own = |term: &mut Term| run(false, term);
    terms(&mut rule.path, &mut own);
    terms(rule.args.iter_mut().flatten(), &mut own);
    terms(rule.member.iter_mut().chain(&mut rule.value), &mut own);
    statements(&mut rule.body, &mut own);
    let mut other = |term: &mut Term| run(true, term);
    for branch in &mut rule.elses {
        terms(&mut branch.value, &mut other);
        statements(&mut branch.body, &mut other);
    }
}

type Run<'r> = &'r mut dyn FnMut(&mut Term);

fn terms<'t>(terms: impl IntoIterator<Item = &'t mut Term>, run: Run) {
    for term in terms {
        run(term);
        inside(&mut term.kind, run);
    }
}

fn inside(kind: &mut TermKind, run: Run) {
    match kind {
        TermKind::Const(_) | TermKind::Var(_) | TermKind::Wildcard => {}
        TermKind::Ref(head, keys) => {
            terms([&mut **head], run);
            terms(keys, run);
        }
        TermKind::Call(_, list) | TermKind::Array(list) | TermKind::Set(list) => terms(list, run),
        TermKind::Object(entries) => {
            for (key, value) in entries {
                terms([key, value], run);
            }
        }
        TermKind::ArrayCompr(head, body) | TermKind::SetCompr(head, body) => {
            terms([&mut **head], run);
            statements(body, run);
        }
        TermKind::ObjectCompr(head, body) => {
            let (key, value) = &mut **head;
            terms([key, value], run);
            statements(body, run);
        }
        TermKind::Template(parts) => {
            for part in parts {
                if let TemplatePart::Term(term, with) = part {
                    terms([term], run);
                    terms(with.iter_mut().map(|(_, value)| value), run);
                }
            }
        }
    }
}

fn statements(body: &mut [Stmt], run: Run) {
    for statement in body {
        match &mut statement.kind {
            StmtKind::Term(term) => terms([term], run),
            StmtKind::Assign(left, right) | StmtKind::Unify(left, right) => {
                terms([left, right], run);
            }
            StmtKind::Some(_) => {}
            StmtKind::SomeIn(key, value, domain) => {
                terms(key.iter_mut().chain([value, domain]), run);
            }
            StmtKind::Every(key, value, domain, body) => {
                terms(key.iter_mut().chain([value, domain]), run);
                statements(body, run);
            }
            StmtKind::Not(body, _) => statements(body, run),
            StmtKind::And(left, right) | StmtKind::Or(left, right) => {
                statements(left, run);
                statements(right, run);
            }
        }
        terms(statement.with.iter_mut().map(|(_, value)| value), run);
    }
}
