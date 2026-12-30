//! Converts OPA's trees into apollo-compiler's, which validates them.
//!
//! This module also does what gqlparser does before it validates a schema: it
//! merges definitions with their extensions, and finds the root types. It also
//! has the checks that apollo-compiler lacks.

use super::parser::kinds;
use crate::value::{Repr, Value};
use apollo_compiler::ast::{self, Definition, DirectiveLocation, OperationType, Type};
use apollo_compiler::{Name, Node};
use std::collections::{HashMap, HashSet};

type Made<T> = Result<T, String>;

const LOCATIONS: [DirectiveLocation; 19] = [
    DirectiveLocation::Query,
    DirectiveLocation::Mutation,
    DirectiveLocation::Subscription,
    DirectiveLocation::Field,
    DirectiveLocation::FragmentDefinition,
    DirectiveLocation::FragmentSpread,
    DirectiveLocation::InlineFragment,
    DirectiveLocation::VariableDefinition,
    DirectiveLocation::Schema,
    DirectiveLocation::Scalar,
    DirectiveLocation::Object,
    DirectiveLocation::FieldDefinition,
    DirectiveLocation::ArgumentDefinition,
    DirectiveLocation::Interface,
    DirectiveLocation::Union,
    DirectiveLocation::Enum,
    DirectiveLocation::EnumValue,
    DirectiveLocation::InputObject,
    DirectiveLocation::InputFieldDefinition,
];

fn refuse<T>(message: impl Into<String>) -> Made<T> {
    Err(message.into())
}

/// The directives built into every schema in this implementation. A schema
/// may define them again.
const DIRECTIVES: [&str; 6] = [
    "include",
    "skip",
    "deprecated",
    "specifiedBy",
    "defer",
    "oneOf",
];

/// The types that a schema can't define, with the scalars first.
pub const TYPES: [&str; 13] = [
    "Int",
    "Float",
    "String",
    "Boolean",
    "ID",
    "__Schema",
    "__Type",
    "__TypeKind",
    "__Field",
    "__InputValue",
    "__EnumValue",
    "__Directive",
    "__DirectiveLocation",
];

pub fn list<'v>(tree: &'v Value, name: &str) -> &'v [Value] {
    let items = tree.get_str(name).and_then(Value::items);
    items.unwrap_or_default()
}

pub fn text<'v>(tree: &'v Value, name: &str) -> &'v str {
    let text = tree.get_str(name).and_then(Value::as_str);
    text.unwrap_or_default()
}

pub fn flag(tree: &Value, name: &str) -> bool {
    tree.get_str(name) == Some(&Value(Repr::Bool(true)))
}

/// Makes a name without checking it, because gqlparser accepts any name in a
/// tree that a policy built.
fn to_name(text: &str) -> Name {
    Name::new_unchecked(text)
}

fn name(tree: &Value, field: &str) -> Name {
    to_name(text(tree, field))
}

/// Returns the name that a schema defines. Fails if the name begins with `__`,
/// which GraphQL reserves.
fn new_name(tree: &Value) -> Made<Name> {
    let name = name(tree, "Name");
    if name.starts_with("__") {
        return refuse(format!("Name \"{name}\" must not begin with \"__\""));
    }
    Ok(name)
}

fn names(items: &[Value]) -> Vec<Name> {
    let texts = items.iter().filter_map(Value::as_str);
    texts.map(to_name).collect()
}

fn each<T>(items: &[Value], make: impl FnMut(&Value) -> Made<T>) -> Made<Vec<Node<T>>> {
    let made = items.iter().map(make);
    made.map(|item| item.map(Node::new)).collect()
}

fn operation_type(tree: &Value) -> Made<OperationType> {
    match text(tree, "Operation") {
        "query" | "" => Ok(OperationType::Query),
        "mutation" => Ok(OperationType::Mutation),
        "subscription" => Ok(OperationType::Subscription),
        other => refuse(format!("{other:?} is no GraphQL operation")),
    }
}

fn to_type(tree: Option<&Value>) -> Made<Type> {
    let Some(tree) = tree else {
        return refuse("GraphQL tree: a type is missing");
    };
    let named = text(tree, "NamedType");
    let non_null = flag(tree, "NonNull");
    if named.is_empty() {
        let inner = Box::new(to_type(tree.get_str("Elem"))?);
        return Ok(match non_null {
            true => Type::NonNullList(inner),
            false => Type::List(inner),
        });
    }
    let named = to_name(named);
    Ok(match non_null {
        true => Type::NonNullNamed(named),
        false => Type::Named(named),
    })
}

/// Returns whether the text is a GraphQL number. A tree that a policy built can
/// have any text there.
fn is_number(raw: &str, float: bool) -> bool {
    let mut lexer = super::lexer::Lexer::new(raw);
    let kind = lexer.next().map(|token| (token.kind, token.text == raw));
    let end = lexer
        .next()
        .is_ok_and(|t| t.kind == super::lexer::Kind::End);
    let wanted = match float {
        true => super::lexer::Kind::Float,
        false => super::lexer::Kind::Int,
    };
    end && kind == Ok((wanted, true))
}

/// The enum value that stands for a number that Go can't represent.
pub const OUT_OF_RANGE: &str = "__out_of_range";

fn out_of_range() -> ast::Value {
    ast::Value::Enum(Name::new_static_unchecked(OUT_OF_RANGE))
}

fn value(tree: Option<&Value>) -> Made<Node<ast::Value>> {
    let Some(tree) = tree else {
        return refuse("GraphQL tree: a value is missing");
    };
    let raw = text(tree, "Raw");
    let kind = match tree.get_str("Kind") {
        Some(Value(Repr::Number(kind))) => kind.to_i64().unwrap_or(-1),
        _ => kinds::VARIABLE,
    };
    let children = list(tree, "Children");
    Ok(Node::new(match kind {
        kinds::VARIABLE => ast::Value::Variable(to_name(raw)),
        // Go parses an integer into 64 bits, whatever type is expected. A
        // larger integer is valid only for a scalar that the schema defines,
        // and so is an undefined enum value, which therefore replaces the
        // integer.
        kinds::INT if is_number(raw, false) => match raw.parse::<i64>() {
            Ok(_) => ast::Value::Int(ast::IntValue::new_parsed(raw)),
            Err(_) => out_of_range(),
        },
        kinds::FLOAT if raw.parse().is_ok_and(f64::is_infinite) => out_of_range(),
        kinds::FLOAT if is_number(raw, true) => ast::Value::Float(ast::FloatValue::new_parsed(raw)),
        kinds::STRING | kinds::BLOCK => ast::Value::String(raw.into()),
        kinds::BOOLEAN => ast::Value::Boolean(raw == "true"),
        kinds::NULL => ast::Value::Null,
        kinds::ENUM => ast::Value::Enum(to_name(raw)),
        kinds::LIST => {
            let items = children.iter().map(|child| value(child.get_str("Value")));
            ast::Value::List(items.collect::<Made<_>>()?)
        }
        kinds::OBJECT => {
            let fields = children
                .iter()
                .map(|child| Ok((name(child, "Name"), value(child.get_str("Value"))?)));
            ast::Value::Object(fields.collect::<Made<_>>()?)
        }
        _ => return refuse(format!("the GraphQL value {raw:?} cannot be read")),
    }))
}

fn arguments(tree: &Value) -> Made<Vec<Node<ast::Argument>>> {
    each(list(tree, "Arguments"), |argument| {
        Ok(ast::Argument {
            name: name(argument, "Name"),
            value: value(argument.get_str("Value"))?,
        })
    })
}

fn directives(tree: &Value) -> Made<ast::DirectiveList> {
    let made = each(list(tree, "Directives"), |directive| {
        Ok(ast::Directive {
            name: name(directive, "Name"),
            arguments: arguments(directive)?,
        })
    });
    Ok(ast::DirectiveList(made?))
}

/// Converts the tree of a query. gqlparser parses variables of a fragment but
/// has no rule for them, so they are left out.
pub fn query(tree: &Value) -> Made<ast::Document> {
    let mut document = ast::Document::new();
    for operation in list(tree, "Operations") {
        let name = match text(operation, "Name") {
            "" => None,
            name => Some(to_name(name)),
        };
        let variables = each(list(operation, "VariableDefinitions"), |variable| {
            Ok(ast::VariableDefinition {
                name: self::name(variable, "Variable"),
                ty: Node::new(to_type(variable.get_str("Type"))?),
                default_value: default(variable)?,
                directives: directives(variable)?,
            })
        })?;
        let made = ast::OperationDefinition {
            operation_type: operation_type(operation)?,
            name,
            variables,
            directives: directives(operation)?,
            selection_set: selections(operation)?,
        };
        let made = Definition::OperationDefinition(Node::new(made));
        document.definitions.push(made);
    }
    for fragment in list(tree, "Fragments") {
        let made = ast::FragmentDefinition {
            name: name(fragment, "Name"),
            type_condition: name(fragment, "TypeCondition"),
            directives: directives(fragment)?,
            selection_set: selections(fragment)?,
        };
        let made = Definition::FragmentDefinition(Node::new(made));
        document.definitions.push(made);
    }
    Ok(document)
}

fn default(tree: &Value) -> Made<Option<Node<ast::Value>>> {
    let given = tree.get_str("DefaultValue");
    given.map(|given| value(Some(given))).transpose()
}

fn selections(tree: &Value) -> Made<Vec<ast::Selection>> {
    let make = |tree: &Value| {
        let directives = directives(tree)?;
        if tree.get_str("Alias").is_some() {
            let own = name(tree, "Name");
            let alias = Some(name(tree, "Alias")).filter(|alias| *alias != own);
            return Ok(ast::Selection::Field(Node::new(ast::Field {
                alias,
                name: own,
                arguments: arguments(tree)?,
                directives,
                selection_set: selections(tree)?,
            })));
        }
        if tree.get_str("Name").is_some() {
            return Ok(ast::Selection::FragmentSpread(Node::new(
                ast::FragmentSpread {
                    fragment_name: name(tree, "Name"),
                    directives,
                },
            )));
        }
        let type_condition = match text(tree, "TypeCondition") {
            "" => None,
            name => Some(to_name(name)),
        };
        Ok(ast::Selection::InlineFragment(Node::new(
            ast::InlineFragment {
                type_condition,
                directives,
                selection_set: selections(tree)?,
            },
        )))
    };
    list(tree, "SelectionSet").iter().map(make).collect()
}

/// A type's definition together with its extensions.
struct Merged<'v> {
    kind: &'v str,
    name: &'v str,
    is_own: bool,
    parts: Vec<&'v Value>,
}

impl<'v> Merged<'v> {
    fn all(&self, name: &str) -> Vec<Value> {
        let parts = self.parts.iter().flat_map(|part| list(part, name));
        parts.cloned().collect()
    }

    fn names(&self, field: &str) -> Vec<&'v str> {
        let parts = self.parts.iter().flat_map(|part| list(part, field));
        parts.filter_map(Value::as_str).collect()
    }
}

/// Converts the tree of a schema.
pub fn schema(tree: &Value) -> Made<ast::Document> {
    let types = merged(tree)?;
    let mut document = ast::Document::new();
    // If a built-in directive is defined again, the last definition counts.
    let mut seen = HashMap::new();
    for definition in list(tree, "Directives") {
        let name = text(definition, "Name");
        if seen.insert(name, definition).is_some() && !DIRECTIVES.contains(&name) {
            return refuse(format!("Cannot redeclare directive {name}."));
        }
    }
    let repeatable = seen.iter().filter(|(_, made)| flag(made, "IsRepeatable"));
    let builder = Builder {
        repeatable: repeatable.map(|(name, _)| *name).collect(),
        types: types.iter().map(|made| (made.name, made)).collect(),
    };
    for (name, definition) in &seen {
        let made = builder.directive_definition(definition)?;
        let refers = list(definition, "Arguments").iter().any(|argument| {
            let used = list(argument, "Directives");
            used.iter().any(|used| text(used, "Name") == *name)
        });
        if refers {
            return refuse(format!("Directive {name} cannot refer to itself."));
        }
        let made = Definition::DirectiveDefinition(Node::new(made));
        document.definitions.push(made);
    }
    if !seen.contains_key("defer") {
        document.definitions.push(defer());
    }
    if !seen.contains_key("oneOf") {
        document.definitions.push(one_of());
    }
    document.definitions.extend(builder.roots(tree)?);
    for made in &types {
        document.definitions.push(builder.definition(made)?);
    }
    // apollo-compiler doesn't check the extensions of GraphQL's own scalars.
    // Each extension therefore becomes a scalar of its own, whose name can't
    // occur in a document.
    let own = |extension: &&Value| TYPES[..5].contains(&text(extension, "Name"));
    let extensions = list(tree, "Extensions").iter().filter(own);
    for (at, extension) in extensions.enumerate() {
        let made = ast::ScalarTypeDefinition {
            description: None,
            name: Name::new_unchecked(&format!("{at} extended")),
            directives: directives(extension)?,
        };
        let made = Definition::ScalarTypeDefinition(Node::new(made));
        document.definitions.push(made);
    }
    Ok(document)
}

fn merged(tree: &Value) -> Made<Vec<Merged<'_>>> {
    let mut types: Vec<Merged> = Vec::new();
    let mut places = HashMap::new();
    for definition in list(tree, "Definitions") {
        let name = text(definition, "Name");
        if TYPES.contains(&name) || places.insert(name, types.len()).is_some() {
            return refuse(format!("Cannot redeclare type {name}."));
        }
        types.push(Merged {
            kind: text(definition, "Kind"),
            name,
            is_own: flag(definition, "BuiltIn"),
            parts: vec![definition],
        });
    }
    for extension in list(tree, "Extensions") {
        let (name, kind) = (text(extension, "Name"), text(extension, "Kind"));
        if TYPES[..5].contains(&name) && kind == "SCALAR" {
            continue;
        }
        if TYPES.contains(&name) {
            return refuse(format!("the built-in type {name} cannot be extended"));
        }
        // Extending a type that isn't defined creates the type.
        let place = *places.entry(name).or_insert(types.len());
        if place == types.len() {
            types.push(Merged {
                kind,
                name,
                is_own: false,
                parts: Vec::new(),
            });
        }
        if types[place].kind != kind {
            return refuse(format!("Cannot extend type {name}: it is no {kind}."));
        }
        types[place].parts.push(extension);
    }
    Ok(types)
}

/// The definition of `@defer`, which gqlparser has and apollo-compiler lacks.
fn defer() -> Definition {
    let argument = |name: &'static str, ty: &'static str, default| {
        Node::new(ast::InputValueDefinition {
            description: None,
            name: Name::new_static_unchecked(name),
            ty: Node::new(Type::Named(Name::new_static_unchecked(ty))),
            default_value: default,
            directives: ast::DirectiveList::default(),
        })
    };
    let on = Some(Node::new(ast::Value::Boolean(true)));
    Definition::DirectiveDefinition(Node::new(ast::DirectiveDefinition {
        description: None,
        name: Name::new_static_unchecked("defer"),
        arguments: vec![
            argument("if", "Boolean", on),
            argument("label", "String", None),
        ],
        repeatable: false,
        locations: vec![
            DirectiveLocation::FragmentSpread,
            DirectiveLocation::InlineFragment,
        ],
    }))
}

/// The definition of `@oneOf`, which apollo-compiler lacks too.
fn one_of() -> Definition {
    Definition::DirectiveDefinition(Node::new(ast::DirectiveDefinition {
        description: None,
        name: Name::new_static_unchecked("oneOf"),
        arguments: Vec::new(),
        repeatable: false,
        locations: vec![DirectiveLocation::InputObject],
    }))
}

struct Builder<'v> {
    repeatable: HashSet<&'v str>,
    types: HashMap<&'v str, &'v Merged<'v>>,
}

impl Builder<'_> {
    /// Returns the directives of one place. Fails if a directive occurs twice
    /// there and isn't repeatable. The directives of a type aren't checked
    /// here, because they come from both its definition and its extensions.
    fn once(&self, tree: &Value) -> Made<ast::DirectiveList> {
        let mut seen = HashSet::new();
        for directive in list(tree, "Directives") {
            let name = text(directive, "Name");
            if !seen.insert(name) && !self.repeatable.contains(name) {
                return refuse(format!("The directive {name} can only be used once."));
            }
            if name.starts_with("__") {
                return refuse(format!("Name \"{name}\" must not begin with \"__\""));
            }
        }
        directives(tree)
    }

    fn inputs(&self, items: &[Value]) -> Made<Vec<Node<ast::InputValueDefinition>>> {
        each(items, |input| {
            Ok(ast::InputValueDefinition {
                description: None,
                name: new_name(input)?,
                ty: Node::new(to_type(input.get_str("Type"))?),
                default_value: default(input)?,
                directives: self.once(input)?,
            })
        })
    }

    fn directive_definition(&self, tree: &Value) -> Made<ast::DirectiveDefinition> {
        let locations = list(tree, "Locations").iter().filter_map(Value::as_str);
        let locations = locations.map(|location| {
            let known = LOCATIONS.iter().find(|known| known.name() == location);
            known
                .copied()
                .ok_or_else(|| format!("{location:?} is no GraphQL directive location"))
        });
        Ok(ast::DirectiveDefinition {
            description: None,
            name: new_name(tree)?,
            arguments: self.inputs(list(tree, "Arguments"))?,
            repeatable: flag(tree, "IsRepeatable"),
            locations: locations.collect::<Made<_>>()?,
        })
    }

    /// Combines the `schema` definition and its extensions. Returns `None`
    /// if both are absent. Without an explicit definition, the usual type
    /// names supply any roots that the extensions omit.
    fn roots(&self, tree: &Value) -> Made<Option<Definition>> {
        let (own, extensions) = (list(tree, "Schema"), list(tree, "SchemaExtension"));
        if own.len() > 1 {
            return refuse("Cannot have multiple schema entry points.");
        }
        if own.is_empty() && extensions.is_empty() {
            return Ok(None);
        }
        let mut roots: [Option<Name>; 3] = [None, None, None];
        let mut all = Vec::new();
        for part in own.iter().chain(extensions) {
            for root in list(part, "OperationTypes") {
                let name = name(root, "Type");
                if !self.types.contains_key(&*name) && !TYPES.contains(&&*name) {
                    return refuse(format!("Schema root refers to a type {name} not there."));
                }
                roots[operation_type(root)? as usize] = Some(name);
            }
            all.extend(self.once(part)?.0);
        }
        let kinds = [
            (OperationType::Query, "Query"),
            (OperationType::Mutation, "Mutation"),
            (OperationType::Subscription, "Subscription"),
        ];
        let mut root_operations = Vec::new();
        for (root, (kind, usual)) in roots.into_iter().zip(kinds) {
            let usual = own.is_empty() && self.types.contains_key(usual);
            let usual = usual.then(|| {
                Name::new_static_unchecked(match kind {
                    OperationType::Query => "Query",
                    OperationType::Mutation => "Mutation",
                    OperationType::Subscription => "Subscription",
                })
            });
            if let Some(name) = root.or(usual) {
                root_operations.push(Node::new((kind, name)));
            }
        }
        Ok(Some(Definition::SchemaDefinition(Node::new(
            ast::SchemaDefinition {
                description: None,
                directives: ast::DirectiveList(all),
                root_operations,
            },
        ))))
    }

    fn definition(&self, made: &Merged) -> Made<Definition> {
        let name = to_name(made.name);
        if name.starts_with("__") && !made.is_own {
            return refuse(format!("Name \"{name}\" must not begin with \"__\""));
        }
        let mut directives_ = Vec::new();
        for part in &made.parts {
            directives_.extend(directives(part)?.0);
        }
        let directives = ast::DirectiveList(directives_);
        let description = None;
        let interfaces = made.names("Interfaces");
        for interface in &interfaces {
            self.implements(made, interface)?;
        }
        // gqlparser allows a type to name the same interface twice.
        let mut seen = HashSet::new();
        let interfaces = interfaces.into_iter().filter(|name| seen.insert(*name));
        let implements_interfaces = interfaces.map(to_name).collect();
        let fields = made.all("Fields");
        Ok(match made.kind {
            "SCALAR" => Definition::ScalarTypeDefinition(Node::new(ast::ScalarTypeDefinition {
                description,
                name,
                directives,
            })),
            "OBJECT" => Definition::ObjectTypeDefinition(Node::new(ast::ObjectTypeDefinition {
                description,
                name,
                implements_interfaces,
                directives,
                fields: self.fields(&fields)?,
            })),
            "INTERFACE" => {
                Definition::InterfaceTypeDefinition(Node::new(ast::InterfaceTypeDefinition {
                    description,
                    name,
                    implements_interfaces,
                    directives,
                    fields: self.fields(&fields)?,
                }))
            }
            "UNION" => Definition::UnionTypeDefinition(Node::new(ast::UnionTypeDefinition {
                description,
                name,
                directives,
                members: names(&made.all("Types")),
            })),
            "ENUM" => Definition::EnumTypeDefinition(Node::new(ast::EnumTypeDefinition {
                description,
                name,
                directives,
                values: each(&made.all("EnumValues"), |value| {
                    Ok(ast::EnumValueDefinition {
                        description: None,
                        value: enum_name(value)?,
                        directives: self.once(value)?,
                    })
                })?,
            })),
            "INPUT_OBJECT" => {
                Definition::InputObjectTypeDefinition(Node::new(ast::InputObjectTypeDefinition {
                    description,
                    name,
                    directives,
                    fields: self.inputs(&fields)?,
                }))
            }
            other => return refuse(format!("{other:?} is no kind of GraphQL type")),
        })
    }

    fn fields(&self, items: &[Value]) -> Made<Vec<Node<ast::FieldDefinition>>> {
        each(items, |field| {
            Ok(ast::FieldDefinition {
                description: None,
                name: new_name(field)?,
                arguments: self.inputs(list(field, "Arguments"))?,
                ty: to_type(field.get_str("Type"))?,
                directives: self.once(field)?,
            })
        })
    }

    /// Checks the one interface rule that gqlparser applies less strictly than
    /// apollo-compiler: the type of an argument may omit the `!` that the
    /// interface has.
    fn implements(&self, made: &Merged, interface: &str) -> Made<()> {
        let Some(interface) = self.types.get(interface) else {
            return refuse(format!("Undefined type {interface:?}."));
        };
        let own = made.parts.iter().flat_map(|part| list(part, "Fields"));
        let own: HashMap<_, _> = own.map(|field| (text(field, "Name"), field)).collect();
        for wanted in interface.all("Fields") {
            let Some(field) = own.get(text(&wanted, "Name")) else {
                return refuse("a field of the interface is missing");
            };
            let arguments = list(field, "Arguments").iter();
            let arguments = arguments.rev().map(|found| (text(found, "Name"), found));
            let arguments: HashMap<_, _> = arguments.collect();
            for argument in list(&wanted, "Arguments") {
                let Some(found) = arguments.get(text(argument, "Name")) else {
                    return refuse("an argument of the interface is missing");
                };
                let (a, b) = (argument.get_str("Type"), found.get_str("Type"));
                if !is_compatible(a, b) {
                    return refuse("an argument of the interface has another type");
                }
            }
        }
        Ok(())
    }
}

fn enum_name(tree: &Value) -> Made<Name> {
    let name = name(tree, "Name");
    if ["true", "false", "null"].contains(&&*name) {
        return refuse(format!("non-enum value {name}"));
    }
    Ok(name)
}

/// gqlparser's `IsCompatible`.
fn is_compatible(wanted: Option<&Value>, found: Option<&Value>) -> bool {
    let (Some(wanted), Some(found)) = (wanted, found) else {
        return wanted.is_none() && found.is_none();
    };
    let (a, b) = (wanted.get_str("Elem"), found.get_str("Elem"));
    text(wanted, "NamedType") == text(found, "NamedType")
        && (a.is_none() || is_compatible(a, b))
        && (!flag(found, "NonNull") || flag(wanted, "NonNull"))
}
