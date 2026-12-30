//! Validates schemas, and queries against a schema.
//!
//! apollo-compiler applies GraphQL's rules. Where gqlparser's answer differs, the
//! result is gqlparser's, because OPA uses gqlparser: `LOOSE` lists the errors
//! that only apollo-compiler reports, and `query` below has the checks that only
//! gqlparser makes.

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

/// How deep a tree that a policy built may nest.
pub const MAX_DEPTH: usize = 1000;

/// The stack for apollo-compiler. Its own limits stop it well before the stack
/// is full.
const STACK: usize = 16 * 1024 * 1024;

/// The number of nested lists at which an introspection query is refused.
const MAX_LISTS: usize = 3;

/// The errors that apollo-compiler reports and gqlparser doesn't.
const LOOSE: [&str; 8] = [
    // gqlparser accepts a schema without a query type.
    "QueryRootOperationType",
    // `query` below counts the fields of a subscription.
    "SubscriptionUsesMultipleFields",
    "SubscriptionUsesConditionalSelection",
    // gqlparser parses an integer into 64 bits, not 32.
    "IntCoercionError",
    // gqlparser defines `@defer`, but applies none of its rules.
    "DuplicateDeferLabel",
    "DeferLabelMustNotBeVariable",
    "DeferOnRootMutationOrSubscriptionField",
    "DeferInSubscriptionMustBeConditional",
];

/// Further errors that only apollo-compiler reports, in a schema.
const LOOSE_IN_SCHEMA: [&str; 14] = [
    // The same type may be the root of queries and of mutations.
    "DuplicateRootOperationType",
    // `build.rs` checks each place where directives stand. An extension may
    // repeat a directive of its type.
    "UniqueDirective",
    // gqlparser refuses only a directive that is used on its own argument, and
    // `build.rs` checks that.
    "RecursiveDirectiveDefinition",
    // gqlparser doesn't check the values in a schema against their types.
    "UnsupportedValueType",
    "UndefinedEnumValue",
    "UndefinedInputValue",
    "RequiredField",
    "UniqueInputObjectField",
    "UniqueArgument",
    "UndefinedVariable",
    // `build.rs` checks reserved names. Enum values may start with `__`,
    // but `true`, `false`, and `null` are still forbidden.
    "ReservedName",
    // An argument may be defined twice. `build.rs` compares the first
    // definition with the interface.
    "UniqueInputValue",
    // An interface may implement itself.
    "RecursiveInterfaceDefinition",
    // A type of any kind may be a root.
    "RootOperationObjectType",
];

/// The errors that mean that apollo-compiler reached a limit, so the document
/// was neither accepted nor refused.
const TOO_DEEP: [&str; 3] = ["RecursionError", "RecursionLimitError", "DeeplyNestedType"];

pub struct Schema {
    pub tree: Value,
    /// The number of values in the tree.
    pub parts: u64,
    judged: Valid<apollo_compiler::Schema>,
}

pub fn too_deep() -> Failure {
    Fault::new(EvalCode::Depth, "the GraphQL document nests too deep").into()
}

/// The error for a document that gqlparser accepts and apollo-compiler can't
/// validate. The answer `false` would be wrong.
fn unable(what: &str) -> Failure {
    let message = format!("{what}, which this engine cannot judge");
    Fault::new(EvalCode::Internal, message).into()
}

/// Returns the validated document, or the first error that isn't one that only
/// apollo-compiler reports. An error in [`TOO_DEEP`] ends the evaluation, even
/// if another error came first.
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

/// The bytes to allow for each part of a tree, in the tree itself and in
/// apollo-compiler's document. The largest measured size is 320 bytes, for selections
/// that repeat one field many times.
const JUDGED: u64 = 512;

/// Runs `run` with enough stack to recurse into the document. The caller
/// has already counted `steps`. Long operations get a separate thread if
/// the evaluation has a deadline or can be canceled.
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

/// Counts steps for the validation, which visits each part of a tree a few
/// times. Returns the number of parts.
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

/// Adds what every schema of gqlparser has and apollo-compiler's may lack:
/// GraphQL's own scalars that the schema doesn't use, and `isOneOf`.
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
    // The fragments are visited again for each operation.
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

/// Checks that a subscription selects at most one top-level field, counted by
/// name.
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

/// Returns whether an introspection query nests too many lists. Each fragment
/// is visited once, however often it is used.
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

/// Returns the maximum nesting depth of `fields`, `interfaces`,
/// `possibleTypes`, and `inputFields` in the node's selections.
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
            // Counts 0 for a fragment that contains itself. Another rule
            // refuses the document.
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
