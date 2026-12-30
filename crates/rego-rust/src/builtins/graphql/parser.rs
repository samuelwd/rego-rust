//! Parses GraphQL into the trees that OPA returns, by gqlparser's grammar.
//!
//! apollo-parser's own trees aren't used, because gqlparser accepts other texts:
//! it reads `fragment f($x: Int) on T {x}` and an empty document, and refuses a
//! description of a query. gqlparser also keeps the comments before some tokens
//! and drops all others.

use super::super::{Context, Failure};
use super::lexer::{Kind, Lexer, Token};
use super::shape::{self, Shape, complete};
use crate::error::{EvalCode, Fault};
use crate::value::{Repr, Value};

type Made<T> = Result<T, Failure>;
type Fields = Vec<(&'static str, Value)>;

/// How deep selections, values, and types may nest.
const MAX_DEPTH: u32 = 200;

/// gqlparser's numbers for the kinds of values.
pub mod kinds {
    pub const VARIABLE: i64 = 0;
    pub const INT: i64 = 1;
    pub const FLOAT: i64 = 2;
    pub const STRING: i64 = 3;
    pub const BLOCK: i64 = 4;
    pub const BOOLEAN: i64 = 5;
    pub const NULL: i64 = 6;
    pub const ENUM: i64 = 7;
    pub const LIST: i64 = 8;
    pub const OBJECT: i64 = 9;
}

const LOCATIONS: [&str; 19] = [
    "QUERY",
    "MUTATION",
    "SUBSCRIPTION",
    "FIELD",
    "FRAGMENT_DEFINITION",
    "FRAGMENT_SPREAD",
    "INLINE_FRAGMENT",
    "VARIABLE_DEFINITION",
    "SCHEMA",
    "SCALAR",
    "OBJECT",
    "FIELD_DEFINITION",
    "ARGUMENT_DEFINITION",
    "INTERFACE",
    "UNION",
    "ENUM",
    "ENUM_VALUE",
    "INPUT_OBJECT",
    "INPUT_FIELD_DEFINITION",
];

struct Parser<'t, 'c> {
    lexer: Lexer<'t>,
    context: &'c mut Context,
    /// The next token, and the comments directly before it.
    token: Token,
    comment: Value,
    depth: u32,
}

/// Returns the tree of a document with operations and fragments.
pub fn query(context: &mut Context, text: &str) -> Made<Value> {
    let mut parser = Parser::new(context, text)?;
    let (mut operations, mut fragments) = (Vec::new(), Vec::new());
    while parser.token.kind != Kind::End {
        match (parser.token.kind, &*parser.token.text) {
            (Kind::Mark(b'{'), _) | (Kind::Name, "query" | "mutation" | "subscription") => {
                operations.push(parser.operation()?);
            }
            (Kind::Name, "fragment") => fragments.push(parser.fragment()?),
            _ => return parser.unexpected(),
        }
    }
    let fields = vec![
        ("Operations", Value::array(operations)),
        ("Fragments", Value::array(fragments)),
    ];
    parser.made(&shape::QUERY, fields)
}

/// Returns the tree of a document with types and directives.
pub fn schema(context: &mut Context, text: &str) -> Made<Value> {
    let mut parser = Parser::new(context, text)?;
    let mut lists: [(&'static str, Vec<Value>); 5] = [
        ("Schema", Vec::new()),
        ("SchemaExtension", Vec::new()),
        ("Directives", Vec::new()),
        ("Definitions", Vec::new()),
        ("Extensions", Vec::new()),
    ];
    while parser.token.kind != Kind::End {
        let description = parser.description()?;
        if parser.token.kind != Kind::Name {
            return parser.unexpected();
        }
        let (at, tree) = match &*parser.token.text {
            "schema" => (0, parser.roots(description, None)?),
            "directive" => (2, parser.directive_definition(description)?),
            "extend" => {
                if description.0.as_str().is_some_and(|text| !text.is_empty()) {
                    return parser.unexpected();
                }
                let comment = parser.next()?.1;
                let none = (Value(Repr::Null), Value(Repr::Null));
                match &*parser.token.text {
                    "schema" => (1, parser.roots(none, Some(comment))?),
                    _ => (4, parser.definition(none, Some(comment))?),
                }
            }
            _ => (3, parser.definition(description, None)?),
        };
        lists[at].1.push(tree);
    }
    let mut fields: Fields = vec![("Comment", parser.comment.clone())];
    fields.extend(lists.map(|(name, list)| (name, Value::array(list))));
    parser.made(&shape::SCHEMA, fields)
}

/// A description, and the comments before it.
type Description = (Value, Value);

impl<'t, 'c> Parser<'t, 'c> {
    fn new(context: &'c mut Context, text: &'t str) -> Made<Parser<'t, 'c>> {
        let mut parser = Parser {
            lexer: Lexer::new(text),
            context,
            token: Token {
                kind: Kind::End,
                text: String::new(),
            },
            comment: Value(Repr::Null),
            depth: 0,
        };
        parser.next()?;
        Ok(parser)
    }

    /// Advances to the next token. Returns the previous token and its comments.
    fn next(&mut self) -> Made<(Token, Value)> {
        let mut comments = Vec::new();
        let token = loop {
            let token = self.lexer.next().map_err(Failure::Failed)?;
            self.context.tick(1)?;
            self.context.grow(token.text.len() as u64)?;
            if token.kind != Kind::Comment {
                break token;
            }
            comments.push(complete(
                &shape::COMMENT,
                vec![("Value", token.text.into())],
            ));
        };
        let comment = match comments.len() {
            0 => Value(Repr::Null),
            _ => complete(&shape::COMMENTS, vec![("List", Value::array(comments))]),
        };
        Ok((
            std::mem::replace(&mut self.token, token),
            std::mem::replace(&mut self.comment, comment),
        ))
    }

    fn made(&mut self, shape: &Shape, fields: Fields) -> Made<Value> {
        // The size of an object with room for every field, including the empty
        // ones.
        self.context.grow(64 + 48 * shape.fields.len() as u64)?;
        Ok(complete(shape, fields))
    }

    fn unexpected<T>(&self) -> Made<T> {
        let token = match self.token.kind {
            Kind::End => "<EOF>".to_owned(),
            Kind::Mark(mark) => char::from(mark).to_string(),
            _ => format!("{:?}", self.token.text),
        };
        Err(Failure::Failed(format!(
            "GraphQL parse error: Unexpected {token}"
        )))
    }

    fn is(&self, mark: u8) -> bool {
        self.token.kind == Kind::Mark(mark)
    }

    fn is_word(&self, word: &str) -> bool {
        self.token.kind == Kind::Name && self.token.text == word
    }

    fn skip(&mut self, mark: u8) -> Made<bool> {
        let found = self.is(mark);
        if found {
            self.next()?;
        }
        Ok(found)
    }

    fn expect(&mut self, mark: u8) -> Made<()> {
        if self.skip(mark)? {
            return Ok(());
        }
        self.unexpected()
    }

    fn word(&mut self, word: &str) -> Made<()> {
        if !self.is_word(word) {
            return self.unexpected();
        }
        self.next()?;
        Ok(())
    }

    fn name(&mut self) -> Made<Value> {
        if self.token.kind != Kind::Name {
            return self.unexpected();
        }
        Ok(self.next()?.0.text.into())
    }

    /// Reads the items between two marks. There must be at least one item if
    /// the opening mark is there. Also returns the comments before the closing
    /// mark. Returns two nulls if there is no opening mark.
    fn some(&mut self, marks: [u8; 2], read: fn(&mut Self) -> Made<Value>) -> Made<(Value, Value)> {
        if !self.skip(marks[0])? {
            return Ok((Value(Repr::Null), Value(Repr::Null)));
        }
        let mut out = Vec::new();
        while !self.is(marks[1]) {
            out.push(read(self)?);
        }
        if out.is_empty() {
            return self.unexpected();
        }
        let comment = self.next()?.1;
        Ok((Value::array(out), comment))
    }

    /// Runs `read` one level deeper, and fails at [`MAX_DEPTH`].
    fn nested<T>(&mut self, read: impl FnOnce(&mut Self) -> Made<T>) -> Made<T> {
        if self.depth >= MAX_DEPTH {
            let message = "the GraphQL document nests too deep";
            return Err(Fault::new(EvalCode::Depth, message).into());
        }
        self.depth += 1;
        let out = stacker::maybe_grow(64 * 1024, 1024 * 1024, || read(self));
        self.depth -= 1;
        out
    }

    fn operation(&mut self) -> Made<Value> {
        let mut fields = vec![];
        if self.is(b'{') {
            // gqlparser drops the comments before an operation without a
            // keyword.
            fields.push(("Operation", "query".into()));
        } else {
            let (word, comment) = self.next()?;
            fields.push(("Comment", comment));
            fields.push(("Operation", word.text.into()));
            if self.token.kind == Kind::Name {
                fields.push(("Name", self.name()?));
            }
            fields.push(("VariableDefinitions", self.variables()?));
            fields.push(("Directives", self.directives(false)?));
        }
        fields.push(("SelectionSet", self.selections()?));
        self.made(&shape::OPERATION, fields)
    }

    fn variables(&mut self) -> Made<Value> {
        Ok(self.some(*b"()", Self::variable)?.0)
    }

    fn variable(&mut self) -> Made<Value> {
        let comment = self.comment.clone();
        self.expect(b'$')?;
        let mut fields = vec![("Comment", comment), ("Variable", self.name()?)];
        self.expect(b':')?;
        fields.push(("Type", self.type_reference()?));
        if self.skip(b'=')? {
            fields.push(("DefaultValue", self.value(true)?));
        }
        fields.push(("Directives", self.directives(false)?));
        self.made(&shape::VARIABLE, fields)
    }

    fn selections(&mut self) -> Made<Value> {
        if !self.is(b'{') {
            return self.unexpected();
        }
        self.nested(|parser| Ok(parser.some(*b"{}", Self::selection)?.0))
    }

    fn selection(&mut self) -> Made<Value> {
        let comment = self.comment.clone();
        let mut fields = vec![("Comment", comment)];
        if self.skip(b'.')? {
            return self.spread(fields);
        }
        let first = self.name()?;
        fields.push(("Alias", first.clone()));
        let name = if self.skip(b':')? {
            self.name()?
        } else {
            first
        };
        fields.push(("Name", name));
        fields.push(("Arguments", self.arguments(false)?));
        fields.push(("Directives", self.directives(false)?));
        if self.is(b'{') {
            fields.push(("SelectionSet", self.selections()?));
        }
        self.made(&shape::FIELD, fields)
    }

    fn spread(&mut self, mut fields: Fields) -> Made<Value> {
        if self.token.kind == Kind::Name && self.token.text != "on" {
            fields.push(("Name", self.name()?));
            fields.push(("Directives", self.directives(false)?));
            return self.made(&shape::SPREAD, fields);
        }
        if self.token.text == "on" {
            self.next()?;
            fields.push(("TypeCondition", self.name()?));
        }
        fields.push(("Directives", self.directives(false)?));
        fields.push(("SelectionSet", self.selections()?));
        self.made(&shape::INLINE, fields)
    }

    fn fragment(&mut self) -> Made<Value> {
        let comment = self.next()?.1;
        if self.token.text == "on" {
            return self.unexpected();
        }
        let mut fields = vec![("Comment", comment), ("Name", self.name()?)];
        fields.push(("VariableDefinition", self.variables()?));
        self.word("on")?;
        fields.push(("TypeCondition", self.name()?));
        fields.push(("Directives", self.directives(false)?));
        fields.push(("SelectionSet", self.selections()?));
        self.made(&shape::FRAGMENT, fields)
    }

    fn arguments(&mut self, constant: bool) -> Made<Value> {
        let read = match constant {
            true => |parser: &mut Self| parser.argument(true),
            false => |parser: &mut Self| parser.argument(false),
        };
        Ok(self.some(*b"()", read)?.0)
    }

    fn argument(&mut self, constant: bool) -> Made<Value> {
        let mut fields = vec![("Comment", self.comment.clone()), ("Name", self.name()?)];
        self.expect(b':')?;
        fields.push(("Value", self.value(constant)?));
        self.made(&shape::ARGUMENT, fields)
    }

    fn directives(&mut self, constant: bool) -> Made<Value> {
        let mut out = Vec::new();
        while self.skip(b'@')? {
            let fields = vec![
                ("Name", self.name()?),
                ("Arguments", self.arguments(constant)?),
            ];
            out.push(self.made(&shape::DIRECTIVE, fields)?);
        }
        Ok(Value::array(out))
    }

    fn type_reference(&mut self) -> Made<Value> {
        let mut fields = Vec::new();
        if self.skip(b'[')? {
            fields.push(("Elem", self.nested(Self::type_reference)?));
            self.expect(b']')?;
        } else {
            fields.push(("NamedType", self.name()?));
        }
        fields.push(("NonNull", Value(Repr::Bool(self.skip(b'!')?))));
        self.made(&shape::TYPE, fields)
    }

    fn value(&mut self, constant: bool) -> Made<Value> {
        let close = match self.token.kind {
            Kind::Mark(b'[') => b']',
            Kind::Mark(b'{') => b'}',
            _ => return self.plain(constant),
        };
        self.nested(|parser| {
            let comment = parser.next()?.1;
            let mut children = Vec::new();
            while !parser.is(close) {
                let mut fields = Vec::new();
                if close == b'}' {
                    fields.push(("Comment", parser.comment.clone()));
                    fields.push(("Name", parser.name()?));
                    parser.expect(b':')?;
                }
                fields.push(("Value", parser.value(constant)?));
                children.push(parser.made(&shape::CHILD, fields)?);
            }
            parser.next()?;
            let kind = match close {
                b']' => kinds::LIST,
                _ => kinds::OBJECT,
            };
            let fields = vec![
                ("Comment", comment),
                ("Children", Value::array(children)),
                ("Kind", Value::int(kind)),
            ];
            parser.made(&shape::VALUE, fields)
        })
    }

    fn plain(&mut self, constant: bool) -> Made<Value> {
        let kind = match (self.token.kind, &*self.token.text) {
            (Kind::Mark(b'$'), _) if !constant => {
                self.next()?;
                if self.token.kind != Kind::Name {
                    return self.unexpected();
                }
                kinds::VARIABLE
            }
            (Kind::Int, _) => kinds::INT,
            (Kind::Float, _) => kinds::FLOAT,
            (Kind::Text, _) => kinds::STRING,
            (Kind::Block, _) => kinds::BLOCK,
            (Kind::Name, "true" | "false") => kinds::BOOLEAN,
            (Kind::Name, "null") => kinds::NULL,
            (Kind::Name, _) => kinds::ENUM,
            _ => return self.unexpected(),
        };
        // gqlparser drops the comments before a scalar value.
        let raw = self.next()?.0.text;
        let fields = vec![("Raw", raw.into()), ("Kind", Value::int(kind))];
        self.made(&shape::VALUE, fields)
    }

    fn description(&mut self) -> Made<Description> {
        if !matches!(self.token.kind, Kind::Text | Kind::Block) {
            return Ok((Value(Repr::Null), Value(Repr::Null)));
        }
        let (token, comment) = self.next()?;
        Ok((token.text.into(), comment))
    }

    /// Returns the first fields of a part of a definition, such as a field or
    /// an enum value. As in gqlparser, the comments before an empty description
    /// are dropped.
    fn described(&mut self) -> Made<Fields> {
        let (text, comment) = self.description()?;
        let mut fields = vec![("AfterDescriptionComment", self.comment.clone())];
        if text.as_str().is_some_and(|text| !text.is_empty()) {
            fields.push(("BeforeDescriptionComment", comment));
            fields.push(("Description", text));
        }
        fields.push(("Name", self.name()?));
        Ok(fields)
    }

    /// Returns the first fields of a definition, and skips its keyword.
    fn opened(&mut self, description: Description, extends: Option<Value>) -> Made<Fields> {
        if self.token.kind != Kind::Name {
            return self.unexpected();
        }
        let comment = self.next()?.1;
        let mut fields = vec![("AfterDescriptionComment", extends.unwrap_or(comment))];
        if description.0 != Value(Repr::Null) {
            fields.push(("Description", description.0));
        }
        fields.push(("BeforeDescriptionComment", description.1));
        Ok(fields)
    }

    fn roots(&mut self, description: Description, extends: Option<Value>) -> Made<Value> {
        let is_extension = extends.is_some();
        let mut fields = self.opened(description, extends)?;
        let directives = self.directives(true)?;
        let (types, comment) = self.some(*b"{}", Self::root)?;
        if is_extension && is_empty(&directives) && is_empty(&types) {
            return self.unexpected();
        }
        fields.push(("Directives", directives));
        fields.push(("OperationTypes", types));
        fields.push(("EndOfDefinitionComment", comment));
        self.made(&shape::ROOTS, fields)
    }

    fn root(&mut self) -> Made<Value> {
        if !["query", "mutation", "subscription"].contains(&&*self.token.text) {
            return self.unexpected();
        }
        let (word, comment) = self.next()?;
        self.expect(b':')?;
        let fields = vec![
            ("Operation", word.text.into()),
            ("Type", self.name()?),
            ("Comment", comment),
        ];
        self.made(&shape::ROOT, fields)
    }

    fn definition(&mut self, description: Description, extends: Option<Value>) -> Made<Value> {
        let kind = match &*self.token.text {
            "scalar" => "SCALAR",
            "type" => "OBJECT",
            "interface" => "INTERFACE",
            "union" => "UNION",
            "enum" => "ENUM",
            "input" => "INPUT_OBJECT",
            _ => return self.unexpected(),
        };
        let is_extension = extends.is_some();
        let mut fields = self.opened(description, extends)?;
        fields.push(("Kind", kind.into()));
        fields.push(("Name", self.name()?));
        let own = fields.len();
        // gqlparser accepts no `implements` in the extension of an interface.
        if kind == "OBJECT" || kind == "INTERFACE" && !is_extension {
            fields.push(("Interfaces", self.interfaces()?));
        }
        // gqlparser accepts variables in the directives of an extended input
        // type.
        let constant = !(is_extension && kind == "INPUT_OBJECT");
        fields.push(("Directives", self.directives(constant)?));
        let (name, read): (_, fn(&mut Self) -> Made<Value>) = match kind {
            "OBJECT" | "INTERFACE" => ("Fields", Self::field_definition),
            "INPUT_OBJECT" => ("Fields", Self::input_field),
            "ENUM" => ("EnumValues", Self::enum_value),
            _ => ("", Self::enum_value),
        };
        if kind == "UNION" {
            fields.push(("Types", self.members()?));
        } else if !name.is_empty() {
            let (list, comment) = self.some(*b"{}", read)?;
            fields.push((name, list));
            fields.push(("EndOfDefinitionComment", comment));
        }
        if is_extension && fields[own..].iter().all(|(_, value)| is_empty(value)) {
            return self.unexpected();
        }
        self.made(&shape::DEFINITION, fields)
    }

    fn interfaces(&mut self) -> Made<Value> {
        let mut out = Vec::new();
        if self.token.text == "implements" {
            self.next()?;
            self.skip(b'&')?;
            out.push(self.name()?);
            while self.skip(b'&')? {
                out.push(self.name()?);
            }
        }
        Ok(Value::array(out))
    }

    fn members(&mut self) -> Made<Value> {
        let mut out = Vec::new();
        if self.skip(b'=')? {
            self.skip(b'|')?;
            out.push(self.name()?);
            while self.skip(b'|')? {
                out.push(self.name()?);
            }
        }
        Ok(Value::array(out))
    }

    fn field_definition(&mut self) -> Made<Value> {
        let mut fields = self.described()?;
        fields.push(("Arguments", self.some(*b"()", Self::argument_definition)?.0));
        self.expect(b':')?;
        fields.push(("Type", self.type_reference()?));
        fields.push(("Directives", self.directives(true)?));
        self.made(&shape::FIELD_DEFINITION, fields)
    }

    fn argument_definition(&mut self) -> Made<Value> {
        let fields = self.input_value()?;
        self.made(&shape::ARGUMENT_DEFINITION, fields)
    }

    fn input_field(&mut self) -> Made<Value> {
        let fields = self.input_value()?;
        self.made(&shape::FIELD_DEFINITION, fields)
    }

    fn input_value(&mut self) -> Made<Fields> {
        let mut fields = self.described()?;
        self.expect(b':')?;
        fields.push(("Type", self.type_reference()?));
        if self.skip(b'=')? {
            fields.push(("DefaultValue", self.value(true)?));
        }
        fields.push(("Directives", self.directives(true)?));
        Ok(fields)
    }

    fn enum_value(&mut self) -> Made<Value> {
        let mut fields = self.described()?;
        fields.push(("Directives", self.directives(true)?));
        self.made(&shape::ENUM_VALUE, fields)
    }

    fn directive_definition(&mut self, description: Description) -> Made<Value> {
        let mut fields = self.opened(description, None)?;
        self.expect(b'@')?;
        fields.push(("Name", self.name()?));
        fields.push(("Arguments", self.some(*b"()", Self::argument_definition)?.0));
        let repeatable = self.is_word("repeatable");
        if repeatable {
            self.next()?;
        }
        fields.push(("IsRepeatable", Value(Repr::Bool(repeatable))));
        self.word("on")?;
        self.skip(b'|')?;
        let mut locations = Vec::new();
        loop {
            if !LOCATIONS.contains(&&*self.token.text) {
                return self.unexpected();
            }
            locations.push(self.name()?);
            if !self.skip(b'|')? {
                break;
            }
        }
        fields.push(("Locations", Value::array(locations)));
        self.made(&shape::DIRECTIVE_DEFINITION, fields)
    }
}

fn is_empty(value: &Value) -> bool {
    *value == Value(Repr::Null) || value.items().is_some_and(<[_]>::is_empty)
}
