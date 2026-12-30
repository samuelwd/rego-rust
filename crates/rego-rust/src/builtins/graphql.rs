//! `graphql.*`.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/graphql>
//!
//! OPA parses and validates GraphQL with gqlparser, and returns gqlparser's
//! trees. Here, `parser.rs` makes the same trees, and apollo-compiler validates
//! them. `judge.rs` adjusts the result where gqlparser's rules differ.

mod build;
mod judge;
mod lexer;
mod parser;
mod shape;
mod values;

use super::kept::Exact;
use super::{Builtin, Context, Failure, Out, text, wrong};
use crate::value::{Repr, Value};
use std::sync::Arc;

pub use judge::Schema;

pub static TABLE: &[Builtin] = table! {
    "graphql.parse" 2 parse;
    "graphql.parse_and_verify" 2 parse_and_verify;
    "graphql.parse_query" 1 parse_query;
    "graphql.parse_schema" 1 parse_schema;
    "graphql.is_valid" 2 is_valid;
    "graphql.schema_is_valid" 1 schema_is_valid;
};

/// The approximate size in bytes of one part of a cached schema.
const PART: u64 = 512;

fn query_tree(context: &mut Context, args: &[Value]) -> Out {
    match &args[0] {
        Value(Repr::Object(_)) => read(context, &shape::QUERY, &args[0]),
        given => match given.as_str() {
            Some(text) => parser::query(context, text),
            None => Err(wrong(0, "one of {string, object}", given)),
        },
    }
}

fn schema_tree(context: &mut Context, args: &[Value], at: usize) -> Out {
    match &args[at] {
        Value(Repr::Object(_)) => read(context, &shape::SCHEMA, &args[at]),
        given => match given.as_str() {
            Some(text) => parser::schema(context, text),
            None => Err(wrong(at, "one of {string, object}", given)),
        },
    }
}

fn read(context: &mut Context, shape: &shape::Shape, tree: &Value) -> Out {
    if usize::from(tree.depth()) > judge::MAX_DEPTH {
        return Err(judge::too_deep());
    }
    let mut steps = 0;
    let made = shape::read(shape, tree, &mut steps);
    context.tick(steps)?;
    context.grow(steps * 8)?;
    made.map_err(Failure::Failed)
}

/// Returns the validated schema and its tree, from the cache if possible.
fn schema(context: &mut Context, args: &[Value], at: usize) -> Result<Arc<Schema>, Failure> {
    let cache = context.cache.clone();
    context.tick(args[at].reading())?;
    let key = Exact(args[at].clone());
    if let Some(kept) = cache.graphql.get(&key) {
        return Ok(kept);
    }
    let tree = schema_tree(context, args, at)?;
    let schema = Arc::new(judge::schema(context, tree)?);
    let weight = schema.parts * PART + args[at].size();
    cache.graphql.keep(key, schema.clone(), weight);
    Ok(schema)
}

/// Returns the trees of a query and a schema if the query is valid for the
/// schema.
fn verified(context: &mut Context, args: &[Value]) -> Result<[Value; 2], Failure> {
    let query = query_tree(context, args)?;
    let schema = schema(context, args, 1)?;
    judge::query(context, &schema, &query)?;
    Ok([query, schema.tree.clone()])
}

pub fn parse(context: &mut Context, args: &[Value]) -> Out {
    Ok(Value::array(verified(context, args)?.into()))
}

pub fn parse_and_verify(context: &mut Context, args: &[Value]) -> Out {
    let empty = || Value::object(Vec::new());
    let out = match verified(context, args) {
        Ok([query, schema]) => vec![Value(Repr::Bool(true)), query, schema],
        Err(Failure::Limit(error)) => return Err(Failure::Limit(error)),
        Err(_) => vec![Value(Repr::Bool(false)), empty(), empty()],
    };
    Ok(Value::array(out))
}

pub fn parse_query(context: &mut Context, args: &[Value]) -> Out {
    text(args, 0)?;
    query_tree(context, args)
}

pub fn parse_schema(context: &mut Context, args: &[Value]) -> Out {
    text(args, 0)?;
    schema_tree(context, args, 0)
}

pub fn is_valid(context: &mut Context, args: &[Value]) -> Out {
    is_ok(verified(context, args))
}

pub fn schema_is_valid(context: &mut Context, args: &[Value]) -> Out {
    is_ok(schema(context, args, 0))
}

/// Returns `true` for a valid document and `false` for an invalid one. A limit
/// isn't an answer, and still ends the evaluation.
fn is_ok<T>(made: Result<T, Failure>) -> Out {
    match made {
        Ok(_) => Ok(Value(Repr::Bool(true))),
        Err(Failure::Limit(error)) => Err(Failure::Limit(error)),
        Err(_) => Ok(Value(Repr::Bool(false))),
    }
}
