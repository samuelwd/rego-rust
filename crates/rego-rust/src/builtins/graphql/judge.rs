//! Whether a schema holds together, and whether a query fits one.
//!
//! apollo-compiler applies GraphQL's rules. Where gqlparser's answer is
//! another one, gqlparser's counts, since OPA gives that: `LOOSE` lists what
//! only apollo-compiler refuses, and `query` below checks what only
//! gqlparser does.

use super::super::{Context, Failure};
use super::build::{self, list, text};
use super::values;
use crate::error::{EvalCode, Fault};
use crate::value::Value;
use apollo_compiler::ast;
use apollo_compiler::ast::{DirectiveList, FieldDefinition, Type};
use apollo_compiler::schema::{Component, ExtendedType, ScalarType};
use apollo_compiler::validation::{DiagnosticList, Valid, WithErrors};
use apollo_compiler::{Name, Node};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// How deep a tree from a policy may nest.
pub const MAX_DEPTH: usize = 1000;

/// The stack apollo-compiler gets: its own limits stop it well before.
const STACK: usize = 16 * 1024 * 1024;

/// How deep lists may nest in what a query asks of a schema about itself.
const MAX_LISTS: usize = 3;

/// What is an error to apollo-compiler alone.
const LOOSE: [&str; 8] = [
    // A schema for gqlparser may have no queries.
    "QueryRootOperationType",
    // `query` below counts the fields of a subscription.
    "SubscriptionUsesMultipleFields",
    "SubscriptionUsesConditionalSelection",
    // gqlparser reads a whole number into 64 bits, not 32.
    "IntCoercionError",
    // gqlparser knows `@defer`, but none of its rules.
    "DuplicateDeferLabel",
    "DeferLabelMustNotBeVariable",
    "DeferOnRootMutationOrSubscriptionField",
    "DeferInSubscriptionMustBeConditional",
];

/// The same for a schema alone.
const LOOSE_IN_SCHEMA: [&str; 14] = [
    // One type may answer both queries and mutations.
    "DuplicateRootOperationType",
    // `build.rs` checks each place, and a type may repeat what extends it.
    "UniqueDirective",
    // Only a directive on its own argument counts, and `build.rs` finds it.
    "RecursiveDirectiveDefinition",
    // No value in a schema is held to its type.
    "UnsupportedValueType",
    "UndefinedEnumValue",
    "UndefinedInputValue",
    "RequiredField",
    "UniqueInputObjectField",
    "UniqueArgument",
    "UndefinedVariable",
    // `build.rs` checks the names, and those of enum values are free.
    "ReservedName",
    // An argument may be defined twice, and must then fit the first.
    "UniqueInputValue",
    // An interface may name itself.
    "RecursiveInterfaceDefinition",
    // Any kind of type may be a root.
    "RootOperationObjectType",
];

/// Where apollo-compiler gave up. That is no answer.
const TOO_DEEP: [&str; 3] = ["RecursionError", "RecursionLimitError", "DeeplyNestedType"];

pub struct Schema {
    pub tree: Value,
    /// How many values the tree holds.
    pub parts: u64,
    judged: Valid<apollo_compiler::Schema>,
}

pub fn too_deep() -> Failure {
    Fault::new(EvalCode::Depth, "the GraphQL document nests too deep").into()
}

/// For what gqlparser takes and apollo-compiler does not: `false` would be
/// a wrong answer.
fn unable(what: &str) -> Failure {
    let message = format!("{what}, which this engine cannot judge");
    Fault::new(EvalCode::Internal, message).into()
}

/// The result, if only gqlparser's errors count.
fn passed<T>(made: Result<Valid<T>, WithErrors<T>>, loose: &[&str]) -> Result<Valid<T>, Failure> {
    let (partial, errors): (T, DiagnosticList) = match made {
        Ok(valid) => return Ok(valid),
        Err(with) => (with.partial, with.errors),
    };
    let mut first = None;
    for found in errors.iter() {
        let name = found.error.unstable_error_name().unwrap_or_default();
        if TOO_DEEP.contains(&name) {
            return Err(too_deep());
        }
        if !LOOSE.contains(&name) && !loose.contains(&name) && first.is_none() {
            first = Some(found.error.to_string());
        }
    }
    match first {
        Some(message) => Err(Failure::Failed(format!("GraphQL: {message}"))),
        None => Ok(Valid::assume_valid(partial)),
    }
}

/// The most that a part of a tree takes in the tree and in what is judged: 320 bytes, by
/// a measurement of selections with the same field many times.
const JUDGED: u64 = 512;

/// Runs what follows a document down, for which so many steps were counted.
fn with_stack<T: Send + 'static>(
    context: &Context,
    steps: u64,
    bytes: u64,
    run: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    let run = || stacker::maybe_grow(STACK / 2, STACK, run);
    if context.is_apart(steps) {
        return context.apart(bytes, run)?;
    }
    run()
}

/// Charges for the rules: they look at each part of a tree a few times.
fn charge(context: &mut Context, tree: &Value, times: u64) -> Result<u64, Failure> {
    let mut parts = 0;
    let mut left = vec![tree];
    while let Some(value) = left.pop() {
        context.tick(4 * times)?;
        parts += 1;
        if let Some(items) = value.items() {
            left.extend(items);
        }
        if let Some(fields) = value.pairs() {
            left.extend(fields.iter().map(|(_, value)| value));
        }
    }
    Ok(parts)
}

pub fn schema(context: &mut Context, tree: Value) -> Result<Schema, Failure> {
    let parts = charge(context, &tree, 1)?;
    for part in list(&tree, "Extensions") {
        let name = text(part, "Name");
        if name.starts_with("__") && build::TYPES.contains(&name) {
            return Err(unable("a schema extends one of GraphQL's own types"));
        }
    }
    let given = tree.clone();
    let judged = with_stack(context, 4 * parts, JUDGED * parts, move || {
        let document = build::schema(&given).map_err(Failure::Failed)?;
        passed(document.to_schema_validate(), &LOOSE_IN_SCHEMA)
    })?;
    let mut judged = judged.into_inner();
    complete(&mut judged);
    Ok(Schema {
        tree,
        parts,
        judged: Valid::assume_valid(judged),
    })
}

/// Adds what gqlparser's schemas all have, and apollo-compiler's have not:
/// GraphQL's own scalars where the schema uses none, and `isOneOf`.
fn complete(schema: &mut apollo_compiler::Schema) {
    for name in ["Int", "Float", "String", "Boolean", "ID"] {
        let name = Name::new_static_unchecked(name);
        let scalar = ScalarType {
            description: None,
            name: name.clone(),
            directives: apollo_compiler::schema::DirectiveList::default(),
        };
        let made = || ExtendedType::Scalar(Node::new(scalar));
        schema.types.entry(name).or_insert_with(made);
    }
    if let Some(ExtendedType::Object(object)) = schema.types.get_mut("__Type") {
        let name = Name::new_static_unchecked("isOneOf");
        let field = FieldDefinition {
            description: None,
            name: name.clone(),
            arguments: Vec::new(),
            ty: Type::Named(Name::new_static_unchecked("Boolean")),
            directives: DirectiveList::default(),
        };
        object.make_mut().fields.insert(name, Component::new(field));
    }
}

pub fn query(context: &mut Context, schema: &Arc<Schema>, tree: &Value) -> Result<(), Failure> {
    // Each operation is followed into its fragments apart.
    let times = 1 + list(tree, "Operations").len() as u64;
    let parts = charge(context, tree, times)?;
    let steps = parts.saturating_mul(4 * times);
    let (schema, tree) = (schema.clone(), tree.clone());
    with_stack(context, steps, JUDGED * parts, move || {
        let (schema, tree) = (&*schema, &tree);
        let fragments = list(tree, "Fragments").iter();
        let fragments = fragments.map(|fragment| (text(fragment, "Name"), fragment));
        let fragments: Fragments = fragments.collect();
        for operation in list(tree, "Operations") {
            let root = match text(operation, "Operation") {
                "mutation" => ast::OperationType::Mutation,
                "subscription" => ast::OperationType::Subscription,
                _ => ast::OperationType::Query,
            };
            let root = schema.judged.root_operation(root);
            if let Some(
                ExtendedType::Enum(_) | ExtendedType::InputObject(_) | ExtendedType::Scalar(_),
            ) = root.and_then(|name| schema.judged.types.get(name))
            {
                return Err(unable("a root of the schema is a type without fields"));
            }
            if text(operation, "Operation") == "subscription" {
                one_field(operation, &fragments).map_err(Failure::Failed)?;
            }
        }
        if asks_too_deep(tree, &fragments) {
            return Err(Failure::Failed(
                "Maximum introspection depth exceeded".into(),
            ));
        }
        let document = build::query(tree).map_err(Failure::Failed)?;
        let document = passed(document.to_executable_validate(&schema.judged), &[])?;
        values::check(&schema.judged, &document).map_err(Failure::Failed)
    })
}

type Fragments<'v> = HashMap<&'v str, &'v Value>;

/// A subscription asks for one field, by name.
fn one_field(operation: &Value, fragments: &Fragments) -> Result<(), String> {
    let (mut names, mut seen) = (HashSet::new(), HashSet::new());
    let mut left: Vec<&Value> = list(operation, "SelectionSet").iter().collect();
    while let Some(selection) = left.pop() {
        let name = text(selection, "Name");
        if selection.get_str("Alias").is_some() {
            names.insert(name);
        } else if name.is_empty() {
            left.extend(list(selection, "SelectionSet"));
        } else if let Some(fragment) = fragments.get(name)
            && seen.insert(name)
        {
            left.extend(list(fragment, "SelectionSet"));
        }
    }
    if names.len() > 1 {
        return Err("a subscription must select only one top level field".into());
    }
    Ok(())
}

/// Whether the query asks a schema about itself through too many lists. Each
/// fragment is looked at once, however often it is used.
fn asks_too_deep(tree: &Value, fragments: &Fragments) -> bool {
    let mut known = HashMap::new();
    let documents = list(tree, "Operations").iter();
    let documents = documents.chain(list(tree, "Fragments"));
    let mut left: Vec<&Value> = documents.collect();
    while let Some(node) = left.pop() {
        if ["__schema", "__type"].contains(&text(node, "Name"))
            && node.get_str("Alias").is_some()
            && lists(node, fragments, &mut known) >= MAX_LISTS
        {
            return true;
        }
        left.extend(list(node, "SelectionSet"));
    }
    false
}

/// How many lists nest in what a node selects.
fn lists<'v>(
    node: &'v Value,
    fragments: &Fragments<'v>,
    known: &mut HashMap<&'v str, usize>,
) -> usize {
    let mut most = 0;
    for selection in list(node, "SelectionSet") {
        let name = text(selection, "Name");
        let is_field = selection.get_str("Alias").is_some();
        let depth = if is_field || name.is_empty() {
            let own = ["fields", "interfaces", "possibleTypes", "inputFields"];
            usize::from(is_field && own.contains(&name)) + lists(selection, fragments, known)
        } else if let Some(depth) = known.get(name) {
            *depth
        } else if let Some(fragment) = fragments.get(name) {
            // A fragment within itself counts as nothing, and is refused.
            known.insert(name, 0);
            let depth = lists(fragment, fragments, known);
            known.insert(name, depth);
            depth
        } else {
            0
        };
        most = most.max(depth);
    }
    most
}
