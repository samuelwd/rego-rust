//! Compiles a schema's JSON into the parts that validate values, as
//! gojsonschema's `schema.go` does, with the same error messages.

use super::decimal::Decimal;
use super::pool::{Draft, MAP, Node, Pool, text_of};
use super::searchers::{Idle, Numbered};
use crate::builtins::gourl::Url;
use crate::builtins::regexes;
use crate::builtins::{Context, Failure, failed};
use crate::error::{EvalCode, Fault};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// How deep schemas may nest, including through references.
const MAX_DEPTH: usize = 2000;

const TYPES: [&str; 7] = [
    "array", "boolean", "integer", "number", "null", "object", "string",
];

/// The value of `additionalProperties` or `additionalItems`.
#[derive(Clone, Copy, Debug, Default)]
pub enum More {
    #[default]
    Any,
    None,
    Schema(usize),
}

#[derive(Debug)]
pub enum Dependency {
    Names(Vec<String>),
    Schema(usize),
}

/// One compiled schema. It refers to other schemas by their index in
/// [`Schema::parts`].
#[derive(Debug, Default)]
pub struct Part {
    /// Set if the schema is just `true` or `false`.
    pub pass: Option<bool>,
    pub reference: Option<usize>,
    pub types: Vec<&'static str>,
    pub properties: BTreeMap<String, usize>,
    pub more_properties: More,
    pub patterns: Vec<(Numbered, usize)>,
    pub names: Option<usize>,
    pub dependencies: BTreeMap<String, Dependency>,
    pub items: Vec<usize>,
    /// Whether `items` is one schema for all items.
    pub one_item: bool,
    pub more_items: More,
    pub multiple_of: Option<Decimal>,
    pub minimum: Option<Decimal>,
    pub above: Option<Decimal>,
    pub maximum: Option<Decimal>,
    pub below: Option<Decimal>,
    pub min_length: Option<i64>,
    pub max_length: Option<i64>,
    pub min_properties: Option<i64>,
    pub max_properties: Option<i64>,
    pub min_items: Option<i64>,
    pub max_items: Option<i64>,
    pub pattern: Option<(String, Numbered)>,
    pub format: Option<String>,
    pub required: Vec<String>,
    pub unique: bool,
    pub contains: Option<usize>,
    pub constant: Option<String>,
    pub allowed: Option<Vec<String>>,
    pub one_of: Vec<usize>,
    pub any_of: Vec<usize>,
    pub all_of: Vec<usize>,
    pub not: Option<usize>,
    pub condition: Option<usize>,
    pub then: Option<usize>,
    pub otherwise: Option<usize>,
}

#[derive(Debug)]
pub struct Schema {
    /// The root schema is the first part.
    pub parts: Vec<Part>,
    pub idle: Idle,
}

/// The size of a string and its entry in a list or a map, not counting its
/// text.
const TEXT: u64 = 64;

type Map = BTreeMap<String, usize>;
type Result<T> = std::result::Result<T, Failure>;

pub fn wrong_type<T>(expected: &str, given: &str) -> Result<T> {
    failed(format!(
        "Invalid type. Expected: {expected}, given: {given}"
    ))
}

struct Compiler<'c> {
    context: &'c mut Context,
    pool: Pool,
    parts: Vec<Part>,
    /// The number of patterns compiled so far.
    patterns: usize,
    /// The parts that references lead to, by the text of the reference.
    known: HashMap<String, usize>,
    depth: usize,
}

impl Schema {
    pub fn new(context: &mut Context, schema: &Value) -> Result<Schema> {
        let mut pool = Pool::default();
        let (root, draft) = pool.add(context, schema, &Url::default())?;
        let mut compiler = Compiler {
            context,
            pool,
            parts: Vec::new(),
            patterns: 0,
            known: HashMap::new(),
            depth: 0,
        };
        compiler.schema(root, draft.unwrap_or(Draft::Hybrid))?;
        Ok(Schema {
            parts: compiler.parts,
            idle: Idle::new(context.cache.searchers.clone()),
        })
    }
}

impl Schema {
    /// Returns the approximate size in bytes, without the names and texts,
    /// which are as large as in the schema's source.
    pub fn weight(&self) -> u64 {
        let of = |part: &Part| {
            let patterns = part.patterns.iter().map(|(pattern, _)| pattern);
            let one = part.pattern.as_ref().map(|(_, pattern)| pattern);
            let patterns: u64 = patterns.chain(one).map(|one| one.pattern.weight).sum();
            patterns + size_of::<Part>() as u64
        };
        self.parts.iter().map(of).sum()
    }
}

impl Compiler<'_> {
    /// Compiles a pattern, or returns `None` if it is invalid. The compiled
    /// schema keeps the pattern, so its size is counted.
    fn regex(&mut self, pattern: &str) -> Result<Option<Numbered>> {
        match regexes::compiled_to_keep(self.context, pattern) {
            Err(Failure::Failed(_)) => Ok(None),
            Err(other) => Err(other),
            Ok(pattern) => {
                self.context.grow(pattern.weight)?;
                self.patterns += 1;
                let number = self.patterns - 1;
                Ok(Some(Numbered { pattern, number }))
            }
        }
    }

    fn node(&self, map: &Map, key: &str) -> Option<&Node> {
        map.get(key).map(|at| &self.pool.nodes[*at])
    }

    fn new_part(&mut self) -> Result<usize> {
        self.context.tick(10)?;
        // Twice the size, because the list doubles its capacity as it grows.
        self.context.grow(2 * size_of::<Part>() as u64)?;
        self.parts.push(Part::default());
        Ok(self.parts.len() - 1)
    }

    fn schema(&mut self, node: usize, draft: Draft) -> Result<usize> {
        let part = self.new_part()?;
        self.fill(part, node, draft)?;
        Ok(part)
    }

    fn fill(&mut self, part: usize, node: usize, draft: Draft) -> Result<()> {
        if self.depth >= MAX_DEPTH {
            return Err(Fault::new(EvalCode::Depth, "a JSON Schema nests too deep").into());
        }
        self.depth += 1;
        let done =
            stacker::maybe_grow(128 * 1024, 1024 * 1024, || self.keywords(part, node, draft));
        self.depth -= 1;
        done
    }

    fn keywords(&mut self, part: usize, node: usize, draft: Draft) -> Result<()> {
        if let (Node::Bool(pass), true) = (&self.pool.nodes[node], draft >= Draft::Six) {
            self.parts[part].pass = Some(*pass);
            return Ok(());
        }
        let Some(map) = self.pool.map(node) else {
            return failed("Expected: Valid Schema, given: Invalid JSON");
        };
        let id = match draft {
            Draft::Four => "id",
            Draft::Hybrid if map.contains_key("id") => "id",
            _ => "$id",
        };
        if let Some(id) = text_of(&self.pool, &map, id)? {
            Url::parse(&id).map_err(Failure::Failed)?;
        }
        if let Some(definitions) = map.get("definitions") {
            let Some(definitions) = self.pool.map(*definitions) else {
                return wrong_type("Array Of Schemas", "definitions");
            };
            for definition in definitions.values() {
                if !self.is_schema(*definition) {
                    return wrong_type("Array Of Schemas", "definitions");
                }
                self.schema(*definition, draft)?;
            }
        }
        text_of(&self.pool, &map, "title")?;
        text_of(&self.pool, &map, "description")?;
        if let Some(reference) = text_of(&self.pool, &map, "$ref")? {
            let reference = Url::parse(&reference).map_err(Failure::Failed)?;
            match self.known.get(&reference.text()) {
                Some(known) => self.parts[part].reference = Some(*known),
                // As in gojsonschema, the first visit to a reference skips
                // the remaining keywords. The ID, definitions, title, and
                // description have already been checked.
                None => return self.follow(part, &reference, draft),
            }
        }
        self.types(part, &map)?;
        self.properties(part, &map, draft)?;
        self.items(part, &map, draft)?;
        self.numbers(part, &map, draft)?;
        self.texts(part, &map)?;
        self.sizes(part, &map)?;
        self.values(part, &map, draft)?;
        self.combinations(part, &map, draft)
    }

    /// Returns whether the node can be a schema: an object or a boolean.
    fn is_schema(&self, node: usize) -> bool {
        matches!(self.pool.nodes[node], Node::Bool(_) | Node::Map(_))
    }

    fn follow(&mut self, part: usize, reference: &Url, draft: Draft) -> Result<()> {
        let found = self.new_part()?;
        let name = reference.text();
        self.context.grow(name.len() as u64)?;
        self.known.insert(name, found);
        let (node, named) = self.pool.find(self.context, reference)?;
        if !self.is_schema(node) {
            return failed("Valid Schema must be of type object");
        }
        self.fill(found, node, named.unwrap_or(draft))?;
        self.parts[part].reference = Some(found);
        Ok(())
    }

    fn types(&mut self, part: usize, map: &Map) -> Result<()> {
        let names: Vec<Rc<str>> = match self.node(map, "type") {
            None => return Ok(()),
            Some(Node::Text(name)) => vec![name.clone()],
            Some(Node::List(list)) => {
                let mut names = Vec::new();
                for item in list.iter() {
                    match &self.pool.nodes[*item] {
                        Node::Text(name) => names.push(name.clone()),
                        // As in gojsonschema, an error in an earlier name takes
                        // precedence.
                        _ => {
                            self.add_types(part, &names)?;
                            return wrong_type("type", "string/Array Of Strings");
                        }
                    }
                }
                names
            }
            Some(_) => return wrong_type("type", "string/Array Of Strings"),
        };
        self.add_types(part, &names)
    }

    fn add_types(&mut self, part: usize, names: &[Rc<str>]) -> Result<()> {
        for name in names {
            let Some(known) = TYPES.iter().find(|t| ***t == **name) else {
                return failed(format!(
                    "has a primitive type that is NOT VALID -- given: /{name}/ \
                     Expected valid values are:[{}]",
                    TYPES.join(" ")
                ));
            };
            let types = &mut self.parts[part].types;
            if types.contains(known) {
                return failed(format!("{name} type is duplicated"));
            }
            types.push(known);
        }
        Ok(())
    }

    /// Reads `additionalProperties` or `additionalItems`.
    fn more(&mut self, map: &Map, key: &str, draft: Draft) -> Result<More> {
        let node = *map.get(key).unwrap_or(&0);
        match self.node(map, key) {
            None | Some(Node::Bool(true)) => Ok(More::Any),
            Some(Node::Bool(false)) => Ok(More::None),
            Some(Node::Map(_)) => Ok(More::Schema(self.schema(node, draft)?)),
            Some(_) => wrong_type("boolean/Valid Schema", key),
        }
    }

    fn properties(&mut self, part: usize, map: &Map, draft: Draft) -> Result<()> {
        if let Some(properties) = map.get("properties") {
            let Some(properties) = self.pool.map(*properties) else {
                return failed("Properties must be of type object");
            };
            self.context.grow(MAP)?;
            for (name, node) in properties.iter() {
                self.context.grow(TEXT + name.len() as u64)?;
                let schema = self.schema(*node, draft)?;
                self.parts[part].properties.insert(name.clone(), schema);
            }
        }
        self.parts[part].more_properties = self.more(map, "additionalProperties", draft)?;
        if let Some(patterns) = map.get("patternProperties") {
            let Some(patterns) = self.pool.map(*patterns) else {
                return wrong_type("Valid Schema", "patternProperties");
            };
            for (pattern, node) in patterns.iter() {
                let Some(regex) = self.regex(pattern)? else {
                    return failed(format!("Invalid regex pattern '{pattern}'"));
                };
                let schema = self.schema(*node, draft)?;
                self.parts[part].patterns.push((regex, schema));
            }
        }
        if let (Some(names), true) = (map.get("propertyNames"), draft >= Draft::Six) {
            if !self.is_schema(*names) {
                return wrong_type("Valid Schema", "patternProperties");
            }
            self.parts[part].names = Some(self.schema(*names, draft)?);
        }
        if let Some(dependencies) = map.get("dependencies") {
            self.dependencies(part, *dependencies, draft)?;
        }
        Ok(())
    }

    fn dependencies(&mut self, part: usize, node: usize, draft: Draft) -> Result<()> {
        let Some(all) = self.pool.map(node) else {
            return failed("dependencies must be of type object");
        };
        let wrong = "Dependency must be of type Schema Or Array Of Strings";
        self.context.grow(MAP)?;
        for (name, node) in all.iter() {
            let names = match &self.pool.nodes[*node] {
                Node::List(list) => self.lengths(list),
                _ => 0,
            };
            self.context.grow(TEXT + name.len() as u64 + names)?;
            let dependency = match &self.pool.nodes[*node] {
                Node::List(list) => {
                    let names = list.iter().map(|item| match &self.pool.nodes[*item] {
                        Node::Text(name) => Ok(name.to_string()),
                        _ => failed(wrong),
                    });
                    Dependency::Names(names.collect::<Result<_>>()?)
                }
                Node::Bool(_) | Node::Map(_) => Dependency::Schema(self.schema(*node, draft)?),
                _ => return failed(wrong),
            };
            let dependencies = &mut self.parts[part].dependencies;
            dependencies.insert(name.clone(), dependency);
        }
        Ok(())
    }

    fn items(&mut self, part: usize, map: &Map, draft: Draft) -> Result<()> {
        if let Some(node) = map.get("items") {
            let list = match &self.pool.nodes[*node] {
                Node::List(list) => list.clone(),
                Node::Map(_) | Node::Bool(_) => {
                    self.parts[part].one_item = true;
                    Rc::new(vec![*node])
                }
                _ => return wrong_type("Valid Schema/Array Of Schemas", "items"),
            };
            for item in list.iter() {
                if !self.is_schema(*item) {
                    return wrong_type("Valid Schema/Array Of Schemas", "items");
                }
                let schema = self.schema(*item, draft)?;
                self.parts[part].items.push(schema);
            }
        }
        self.parts[part].more_items = self.more(map, "additionalItems", draft)?;
        Ok(())
    }

    fn decimal(&mut self, map: &Map, key: &str) -> Result<Option<Decimal>> {
        let Some(Node::Number(n)) = self.node(map, key) else {
            return Ok(None);
        };
        let n = n.clone();
        Decimal::read(self.context, &n)
    }

    fn numbers(&mut self, part: usize, map: &Map, draft: Draft) -> Result<()> {
        if map.contains_key("multipleOf") {
            let Some(by) = self.decimal(map, "multipleOf")? else {
                return wrong_type("Number", "multipleOf");
            };
            if !by.is_positive() {
                return failed("multipleOf must be strictly greater than 0");
            }
            self.parts[part].multiple_of = Some(by);
        }
        let (minimum, above) = self.bound(map, "minimum", "exclusiveMinimum", draft)?;
        let (maximum, below) = self.bound(map, "maximum", "exclusiveMaximum", draft)?;
        let part = &mut self.parts[part];
        (part.minimum, part.above) = (minimum, above);
        (part.maximum, part.below) = (maximum, below);
        Ok(())
    }

    /// Reads a bound and its exclusive form. The exclusive form is a boolean
    /// that modifies the bound in draft 4, and a separate number from draft 6
    /// on.
    fn bound(
        &mut self,
        map: &Map,
        key: &str,
        exclusive: &str,
        draft: Draft,
    ) -> Result<(Option<Decimal>, Option<Decimal>)> {
        let bound = self.decimal(map, key)?;
        if bound.is_none() && map.contains_key(key) {
            return failed(format!("{key} must be of a Number"));
        }
        let expected = match draft {
            Draft::Four => "boolean",
            Draft::Hybrid => "boolean/number",
            _ => "number",
        };
        match self.node(map, exclusive) {
            None => Ok((bound, None)),
            Some(Node::Bool(on)) if matches!(draft, Draft::Four | Draft::Hybrid) => {
                if bound.is_none() {
                    return failed(format!("{exclusive} cannot be used without {key}"));
                }
                Ok(if *on { (None, bound) } else { (bound, None) })
            }
            Some(Node::Number(_)) if draft != Draft::Four => {
                Ok((bound, self.decimal(map, exclusive)?))
            }
            Some(_) => wrong_type(expected, exclusive),
        }
    }

    /// Reads a nonnegative `i64` written without a decimal point or an
    /// exponent.
    fn count(&self, map: &Map, key: &str) -> Result<Option<i64>> {
        let count = match self.node(map, key) {
            None => return Ok(None),
            Some(Node::Number(n)) => n.to_string().parse::<i64>().ok(),
            Some(_) => None,
        };
        match count {
            None => failed(format!("{key} must be of an integer")),
            Some(..0) => failed(format!("{key} must be greater than or equal to 0")),
            count => Ok(count),
        }
    }

    fn texts(&mut self, part: usize, map: &Map) -> Result<()> {
        let least = self.count(map, "minLength")?;
        let most = self.count(map, "maxLength")?;
        if least.zip(most).is_some_and(|(least, most)| least > most) {
            return failed("minLength cannot be greater than maxLength");
        }
        (self.parts[part].min_length, self.parts[part].max_length) = (least, most);
        if let Some(pattern) = text_of(&self.pool, map, "pattern")? {
            let Some(regex) = self.regex(&pattern)? else {
                return failed("pattern must be a valid regex");
            };
            self.parts[part].pattern = Some((pattern.to_string(), regex));
        }
        let format = text_of(&self.pool, map, "format")?;
        self.parts[part].format = format.map(|f| f.to_string());
        Ok(())
    }

    /// Returns the size of a copy of the texts in a list. The size includes the
    /// set that finds duplicates.
    fn lengths(&self, list: &[usize]) -> u64 {
        let texts = list.iter().map(|item| match &self.pool.nodes[*item] {
            Node::Text(text) => TEXT + text.len() as u64,
            _ => 0,
        });
        texts.sum()
    }

    fn list(&self, map: &Map, key: &str) -> Result<Option<Rc<Vec<usize>>>> {
        match self.node(map, key) {
            None => Ok(None),
            Some(Node::List(list)) => Ok(Some(list.clone())),
            Some(_) => failed(format!("{key} must be of an array")),
        }
    }

    fn sizes(&mut self, part: usize, map: &Map) -> Result<()> {
        let least = self.count(map, "minProperties")?;
        let most = self.count(map, "maxProperties")?;
        if least.zip(most).is_some_and(|(least, most)| least > most) {
            return failed("minProperties cannot be greater than maxProperties");
        }
        let mut required = Vec::new();
        let mut seen = BTreeSet::new();
        let list = self.list(map, "required")?;
        let names = list.as_ref().map_or(0, |list| self.lengths(list));
        self.context.grow(names)?;
        for item in list.iter().flat_map(|l| l.iter()) {
            let Node::Text(name) = &self.pool.nodes[*item] else {
                return wrong_type("string", "required");
            };
            if !seen.insert(name.clone()) {
                return failed("required items must be unique");
            }
            required.push(name.to_string());
        }
        let min_items = self.count(map, "minItems")?;
        let max_items = self.count(map, "maxItems")?;
        let unique = match self.node(map, "uniqueItems") {
            None => false,
            Some(Node::Bool(unique)) => *unique,
            Some(_) => return failed("uniqueItems must be of a boolean"),
        };
        let part = &mut self.parts[part];
        (part.min_properties, part.max_properties) = (least, most);
        (part.min_items, part.max_items) = (min_items, max_items);
        part.required = required;
        part.unique = unique;
        Ok(())
    }

    fn canonical(&mut self, node: usize) -> Result<String> {
        let mut out = self.context.buffer();
        self.pool.canonical(node, &mut out)?;
        let text = out.done();
        self.context.tick(1 + text.len() as u64 / 16)?;
        self.context.grow(TEXT + 2 * text.len() as u64)?;
        Ok(text)
    }

    fn values(&mut self, part: usize, map: &Map, draft: Draft) -> Result<()> {
        if let (Some(contains), true) = (map.get("contains"), draft >= Draft::Six) {
            self.parts[part].contains = Some(self.schema(*contains, draft)?);
        }
        if let (Some(constant), true) = (map.get("const"), draft >= Draft::Six) {
            self.parts[part].constant = Some(self.canonical(*constant)?);
        }
        if let Some(list) = self.list(map, "enum")? {
            let mut allowed = Vec::new();
            let mut seen = BTreeSet::new();
            for item in list.iter() {
                let text = self.canonical(*item)?;
                if !seen.insert(text.clone()) {
                    return failed("enum items must be unique");
                }
                allowed.push(text);
            }
            self.parts[part].allowed = Some(allowed);
        }
        Ok(())
    }

    fn all(&mut self, map: &Map, key: &str, draft: Draft) -> Result<Vec<usize>> {
        let list = self.list(map, key)?.unwrap_or_default();
        list.iter().map(|item| self.schema(*item, draft)).collect()
    }

    fn one(&mut self, map: &Map, key: &str, draft: Draft) -> Result<Option<usize>> {
        let Some(node) = map.get(key) else {
            return Ok(None);
        };
        if !self.is_schema(*node) {
            return failed(format!("{key} must be of an object"));
        }
        Ok(Some(self.schema(*node, draft)?))
    }

    fn combinations(&mut self, part: usize, map: &Map, draft: Draft) -> Result<()> {
        self.parts[part].one_of = self.all(map, "oneOf", draft)?;
        self.parts[part].any_of = self.all(map, "anyOf", draft)?;
        self.parts[part].all_of = self.all(map, "allOf", draft)?;
        self.parts[part].not = self.one(map, "not", draft)?;
        if draft >= Draft::Seven {
            self.parts[part].condition = self.one(map, "if", draft)?;
            self.parts[part].then = self.one(map, "then", draft)?;
            self.parts[part].otherwise = self.one(map, "else", draft)?;
        }
        Ok(())
    }
}
