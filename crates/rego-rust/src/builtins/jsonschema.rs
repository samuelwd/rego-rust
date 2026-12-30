//! `json.match_schema` and `json.verify_schema`: JSON Schema drafts 4, 6, and 7,
//! as in OPA's copy of `gojsonschema`. Validation errors are part of the result.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/object>
//! <https://json-schema.org/draft-07/json-schema-validation>
//!
//! A `$ref` can refer to the schema itself and to the three drafts' own schemas.
//! OPA can fetch any other schema from the network, or read it from a file. Here,
//! such a reference is an error, with the message that OPA gives if its settings
//! allow no host.

mod compile;
mod decimal;
mod formats;
mod mail;
mod pool;
mod searchers;
mod validate;

use super::jsons::read_document;
use super::kept::Exact;
use super::{Builtin, Context, Failure, Out, failed};
use crate::json::{self, Layout};
use crate::stack::with_room;
use crate::value::{Repr, Value};
pub use compile::Schema;
pub use searchers::Taken;
use std::sync::Arc;

pub static TABLE: &[Builtin] = table! {
    "json.match_schema" 2 matches;
    "json.verify_schema" 1 verify;
};

/// Returns the JSON document that a string contains, with numbers of any size, or an object
/// or array converted to valid JSON.
fn document(context: &mut Context, value: &Value) -> Result<Value, Failure> {
    if let Some(text) = value.as_str() {
        let read = read_document(context, text)?;
        return read.map_err(|_| Failure::Failed("invalid JSON string".into()));
    }
    if !matches!(value, Value(Repr::Object(_)) | Value(Repr::Array(_))) {
        return failed("wrong type, expected string or object");
    }
    context.within(std::slice::from_ref(value))?;
    if is_json(context, value)? {
        return Ok(value.clone());
    }
    as_json(context, value)
}

fn is_json(context: &mut Context, value: &Value) -> Result<bool, Failure> {
    context.tick(1)?;
    if matches!(value, Value(Repr::Set(_))) {
        return Ok(false);
    }
    for item in value.items().unwrap_or_default() {
        if !with_room(|| is_json(context, item))? {
            return Ok(false);
        }
    }
    for (key, item) in value.pairs().unwrap_or_default() {
        if key.as_str().is_none() || !with_room(|| is_json(context, item))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The size in bytes of a list or an object without its members.
const LIST: u64 = 96;

fn as_json(context: &mut Context, value: &Value) -> Out {
    context.pulse(1)?;
    if let Some(entries) = value.pairs() {
        context.grow(LIST + 48 * entries.len() as u64)?;
        let mut out = Vec::with_capacity(entries.len());
        for (key, item) in entries {
            let key = match key {
                Value(Repr::String(..)) => key.clone(),
                other => {
                    let text = json::write(other, &Layout::default(), context.buffer())?;
                    context.grow(text.len() as u64)?;
                    context.tick(text.len() as u64 / 16)?;
                    text.into()
                }
            };
            out.push((key, with_room(|| as_json(context, item))?));
        }
        return Ok(Value::object(out));
    }
    let Some(items) = value.items() else {
        return Ok(value.clone());
    };
    context.grow(LIST + 24 * items.len() as u64)?;
    let items: Result<Vec<_>, _> = items
        .iter()
        .map(|item| with_room(|| as_json(context, item)))
        .collect();
    Ok(Value::array(items?))
}

pub fn verify(context: &mut Context, args: &[Value]) -> Out {
    let made = document(context, &args[0]).and_then(|schema| Schema::new(context, &schema));
    let (valid, why) = match made {
        Ok(_) => (true, Value(Repr::Null)),
        Err(Failure::Failed(why)) => (false, format!("jsonschema: {why}").into()),
        Err(other) => return Err(other),
    };
    Ok(Value::array(vec![Value(Repr::Bool(valid)), why]))
}

pub fn matches(context: &mut Context, args: &[Value]) -> Out {
    let given = document(context, &args[0])?;
    let schema = kept(context, &args[1])?;
    let problems = validate::problems(context, &schema, &given)?;
    let valid = Value(Repr::Bool(problems.is_empty()));
    let problems = problems.into_iter().map(|problem| {
        let error = format!("{}: {}", problem.field, problem.what);
        Value::object(vec![
            ("desc".into(), problem.what.into()),
            ("error".into(), error.into()),
            ("field".into(), problem.field.into()),
            ("type".into(), problem.kind.into()),
        ])
    });
    Ok(Value::array(vec![valid, Value::array(problems.collect())]))
}

/// Reuses a cached schema if available. Otherwise, compiles the schema and
/// caches it if it fits the cache's entry size limit.
fn kept(context: &mut Context, schema: &Value) -> Result<Arc<Schema>, Failure> {
    let cache = context.cache.clone();
    context.tick(schema.reading())?;
    let key = Exact(schema.clone());
    if let Some(found) = cache.schemas.get(&key) {
        return Ok(found);
    }
    let source = document(context, schema)?;
    let made = Arc::new(Schema::new(context, &source)?);
    let weight = made.weight() + schema.size();
    cache.schemas.keep(key, made.clone(), weight);
    Ok(made)
}
