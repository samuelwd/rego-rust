//! A schema's JSON as a tree whose `$ref`s are rewritten in place, and where
//! each reference leads, as gojsonschema's `schemaPool.go` finds it.

use super::compile::wrong_type;
use crate::buffer::Buffer;
use crate::builtins::gourl::Url;
use crate::builtins::{Context, Failure, failed};
use crate::json;
use crate::number::Number;
use crate::stack::with_room;
use crate::value::{Repr, Value};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

/// Which draft a schema follows. Without a `$schema` it is `Hybrid`, which
/// takes the keywords of all three.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub enum Draft {
    Four,
    Six,
    Seven,
    Hybrid,
}

const DRAFTS: [(Draft, &str, &str); 3] = [
    (
        Draft::Four,
        "http://json-schema.org/draft-04/schema",
        include_str!("draft4.json"),
    ),
    (
        Draft::Six,
        "http://json-schema.org/draft-06/schema",
        include_str!("draft6.json"),
    ),
    (
        Draft::Seven,
        "http://json-schema.org/draft-07/schema",
        include_str!("draft7.json"),
    ),
];

/// A value of the tree; what it holds is by place in `Pool::nodes`.
#[derive(Clone, Debug)]
pub enum Node {
    Null,
    Bool(bool),
    Number(Number),
    Text(Rc<str>),
    List(Rc<Vec<usize>>),
    Map(Rc<BTreeMap<String, usize>>),
}

/// What a node takes, in a list that doubles, and what an object takes beside its
/// members, of which the smallest has room for eleven.
const NODE: u64 = 2 * size_of::<Node>() as u64;
pub const MAP: u64 = 200;

#[derive(Default)]
pub struct Pool {
    pub nodes: Vec<Node>,
    /// Where a schema starts, by its address, and the draft it names.
    documents: HashMap<String, (usize, Option<Draft>)>,
}

impl Pool {
    /// Takes a whole schema in, at an address.
    pub fn add(
        &mut self,
        context: &mut Context,
        value: &Value,
        at: &Url,
    ) -> Result<(usize, Option<Draft>), Failure> {
        let root = self.grown(context, value)?;
        let name = at.text();
        if self.documents.contains_key(&name) {
            return failed(format!("Reference already exists: \"{name}\""));
        }
        let draft = self.draft(root)?;
        self.references(context, root, at, draft)?;
        self.documents.insert(name, (root, draft));
        Ok((root, draft))
    }

    fn grown(&mut self, context: &mut Context, value: &Value) -> Result<usize, Failure> {
        context.tick(1)?;
        context.grow(NODE)?;
        let node = match value {
            Value(Repr::Null) => Node::Null,
            Value(Repr::Bool(b)) => Node::Bool(*b),
            Value(Repr::Number(n)) => Node::Number(n.clone()),
            Value(Repr::Object(_)) => {
                let mut map = BTreeMap::new();
                context.grow(MAP)?;
                for (key, item) in value.pairs().unwrap_or_default() {
                    let item = with_room(|| self.grown(context, item))?;
                    let key = key.as_str().unwrap_or_default();
                    context.grow(48 + key.len() as u64)?;
                    map.insert(key.to_string(), item);
                }
                Node::Map(Rc::new(map))
            }
            Value(Repr::Array(_)) | Value(Repr::Set(_)) => {
                let mut list = Vec::new();
                context.grow(8 * value.count() as u64)?;
                for item in value.items().unwrap_or_default() {
                    list.push(with_room(|| self.grown(context, item))?);
                }
                Node::List(Rc::new(list))
            }
            text => {
                let text = text.as_str().unwrap_or_default();
                context.grow(text.len() as u64)?;
                Node::Text(text.into())
            }
        };
        self.nodes.push(node);
        Ok(self.nodes.len() - 1)
    }

    pub fn map(&self, at: usize) -> Option<Rc<BTreeMap<String, usize>>> {
        match &self.nodes[at] {
            Node::Map(map) => Some(map.clone()),
            _ => None,
        }
    }

    pub fn text(&self, map: &BTreeMap<String, usize>, key: &str) -> Option<Rc<str>> {
        match self.nodes[*map.get(key)?] {
            Node::Text(ref text) => Some(text.clone()),
            _ => None,
        }
    }

    /// The draft that a schema's `$schema` names.
    pub fn draft(&self, at: usize) -> Result<Option<Draft>, Failure> {
        if matches!(self.nodes[at], Node::Bool(_)) {
            return Ok(None);
        }
        let Some(map) = self.map(at) else {
            return failed("schema is invalid");
        };
        if !map.contains_key("$schema") {
            return Ok(None);
        }
        let Some(name) = self.text(&map, "$schema") else {
            return failed("$schema must be of type string");
        };
        let name = Url::parse(&name).map_err(Failure::Failed)?.text();
        let known = DRAFTS.iter().find(|(_, address, _)| *address == name);
        Ok(known.map(|(draft, ..)| *draft))
    }

    /// Makes every `$ref` below whole, and notes each schema with an ID.
    fn references(
        &mut self,
        context: &mut Context,
        at: usize,
        base: &Url,
        draft: Option<Draft>,
    ) -> Result<(), Failure> {
        context.tick(1)?;
        if let Node::List(list) = &self.nodes[at] {
            let list = list.clone();
            for item in list.iter() {
                with_room(|| self.references(context, *item, base, draft))?;
            }
            return Ok(());
        }
        let Some(map) = self.map(at) else {
            return Ok(());
        };
        let mut base = base.clone();
        let key = if map.contains_key("id") { "id" } else { "$id" };
        let id = self.text(&map, key).and_then(|id| Url::parse(&id).ok());
        if let Some(id) = id {
            base = base.resolve(&id);
            let name = base.text();
            context.tick(1 + name.len() as u64 / 16)?;
            context.grow(name.len() as u64)?;
            if self.documents.contains_key(&name) {
                return failed(format!("Reference already exists: \"{name}\""));
            }
            self.documents.insert(name, (at, draft));
        }
        let to = self.text(&map, "$ref").and_then(|to| Url::parse(&to).ok());
        if let (Some(to), Some(place)) = (to, map.get("$ref")) {
            let whole = base.resolve(&to).text();
            context.tick(1 + whole.len() as u64 / 16)?;
            context.grow(whole.len() as u64)?;
            self.nodes[*place] = Node::Text(whole.into());
        }
        for (key, item) in map.iter() {
            match key.as_str() {
                "const" | "enum" => {}
                // The names in these are the schema's own, and no keywords.
                "properties" | "dependencies" | "patternProperties" => {
                    for item in self.map(*item).iter().flat_map(|m| m.values()) {
                        with_room(|| self.references(context, *item, &base, draft))?;
                    }
                }
                _ => with_room(|| self.references(context, *item, &base, draft))?,
            }
        }
        Ok(())
    }

    /// What a whole reference leads to.
    pub fn find(
        &mut self,
        context: &mut Context,
        reference: &Url,
    ) -> Result<(usize, Option<Draft>), Failure> {
        let name = reference.text();
        context.tick(1 + name.len() as u64 / 16)?;
        if let Some(found) = self.documents.get(&name) {
            return Ok(*found);
        }
        let page = reference.page();
        let address = page.text();
        if let Some((root, draft)) = self.documents.get(&address).copied() {
            let found = (self.follow(context, root, &reference.fragment)?, draft);
            context.grow(name.len() as u64)?;
            self.documents.insert(name, found);
            return Ok(found);
        }
        let file = reference.scheme == "file";
        let whole = !reference.scheme.is_empty() && !reference.host.is_empty();
        if !(whole || file && reference.path.starts_with(b"/")) {
            return failed(format!("Reference {name} must be canonical"));
        }
        let Some((_, _, source)) = DRAFTS.iter().find(|(_, known, _)| *known == address) else {
            return failed(format!("remote reference loading disabled: {name}"));
        };
        let source = json::parse(source).map_err(|e| Failure::Failed(e.message))?;
        let (root, draft) = self.add(context, &source, &page)?;
        Ok((self.follow(context, root, &reference.fragment)?, draft))
    }

    /// Follows a JSON pointer. A fragment that is none leads nowhere else.
    fn follow(&self, context: &mut Context, root: usize, pointer: &[u8]) -> Result<usize, Failure> {
        let pointer = String::from_utf8_lossy(pointer);
        let Some(steps) = pointer.strip_prefix('/') else {
            return Ok(root);
        };
        let mut at = root;
        for step in steps.split('/') {
            context.tick(1)?;
            at = match &self.nodes[at] {
                Node::Map(map) => {
                    let key = step.replace("~1", "/").replace("~0", "~");
                    match map.get(&key) {
                        Some(found) => *found,
                        None => return failed(format!("Object has no key '{key}'")),
                    }
                }
                Node::List(list) => {
                    let plain = step.strip_prefix('+').unwrap_or(step);
                    let Ok(place) = plain.parse::<i64>() else {
                        return failed(format!("Invalid array index '{step}'"));
                    };
                    match usize::try_from(place).ok().and_then(|p| list.get(p)) {
                        Some(found) => *found,
                        None => {
                            let count = list.len();
                            return failed(format!(
                                "Out of bound array[0,{count}] index '{place}'"
                            ));
                        }
                    }
                }
                _ => return failed(format!("Invalid token reference '{step}'")),
            };
        }
        Ok(at)
    }

    /// What `encoding/json` makes of the value with its numbers as `float64`:
    /// the text two values are compared by.
    pub fn canonical(&self, at: usize, out: &mut Buffer) -> Result<(), Failure> {
        match &self.nodes[at] {
            Node::Null => out.push_str("null")?,
            Node::Bool(b) => out.push_str(if *b { "true" } else { "false" })?,
            Node::Number(n) => out.push_str(&canonical_number(n)?)?,
            Node::Text(text) => out.push_str(&json::to_json(&Value::from(&**text)))?,
            Node::List(list) => {
                out.push('[')?;
                for (place, item) in list.iter().enumerate() {
                    if place > 0 {
                        out.push(',')?;
                    }
                    with_room(|| self.canonical(*item, out))?;
                }
                out.push(']')?;
            }
            Node::Map(map) => {
                out.push('{')?;
                for (place, (key, item)) in map.iter().enumerate() {
                    if place > 0 {
                        out.push(',')?;
                    }
                    out.push_str(&json::to_json(&Value::from(key.as_str())))?;
                    out.push(':')?;
                    with_room(|| self.canonical(*item, out))?;
                }
                out.push('}')?;
            }
        }
        Ok(())
    }
}

/// The same for a value from outside the tree.
pub fn canonical(value: &Value, out: &mut Buffer) -> Result<(), Failure> {
    if let Value(Repr::Number(n)) = value {
        out.push_str(&canonical_number(n)?)?;
    } else if let Some(items) = value.items() {
        out.push('[')?;
        for (place, item) in items.iter().enumerate() {
            if place > 0 {
                out.push(',')?;
            }
            with_room(|| canonical(item, out))?;
        }
        out.push(']')?;
    } else if let Some(entries) = value.pairs() {
        out.push('{')?;
        for (place, (key, item)) in entries.iter().enumerate() {
            if place > 0 {
                out.push(',')?;
            }
            json::write_to(key, out)?;
            out.push(':')?;
            with_room(|| canonical(item, out))?;
        }
        out.push('}')?;
    } else {
        json::write_to(value, out)?;
    }
    Ok(())
}

fn canonical_number(n: &Number) -> Result<String, Failure> {
    let float = n.to_f64();
    if float.is_infinite() {
        return failed(format!(
            "json: cannot unmarshal number {n} into Go value of type float64"
        ));
    }
    let size = float.abs();
    if size == 0.0 {
        // Go keeps the sign of a zero, so `-0.0` is not `0`.
        let minus = n.to_string().starts_with('-');
        return Ok(if minus { "-0" } else { "0" }.into());
    }
    if (1e-6..1e21).contains(&size) {
        return Ok(float.to_string());
    }
    let text = format!("{float:e}");
    Ok(if text.contains("e-") {
        text
    } else {
        text.replace('e', "e+")
    })
}

/// The text a keyword must be.
pub fn text_of(
    pool: &Pool,
    map: &BTreeMap<String, usize>,
    key: &str,
) -> Result<Option<Rc<str>>, Failure> {
    match pool.text(map, key) {
        None if map.contains_key(key) => wrong_type("string", key),
        found => Ok(found),
    }
}
