//! The rules of gqlparser for the values in a query that apollo-compiler lacks:
//!
//! - An object for a `@oneOf` type has exactly one field, which isn't null.
//!   <https://spec.graphql.org/draft/#sec-OneOf-Input-Objects>
//! - An out-of-range number is refused anywhere in a value unless the
//!   value's innermost named type is a scalar defined by the schema.
//! - A non-null argument or input field whose default is null doesn't accept a
//!   variable that may be null.

use super::build::OUT_OF_RANGE;
use apollo_compiler::ast::{
    Argument, Directive, InputValueDefinition, Type, Value, VariableDefinition,
};
use apollo_compiler::executable::{Operation, Selection, SelectionSet};
use apollo_compiler::schema::ExtendedType;
use apollo_compiler::{ExecutableDocument, Node, Schema};
use std::collections::HashSet;

struct Rule<'d> {
    schema: &'d Schema,
    document: &'d ExecutableDocument,
    operation: &'d Operation,
    seen: HashSet<&'d str>,
}

fn defaults_to_null(input: &InputValueDefinition) -> bool {
    input.ty.is_non_null() && input.default_value.as_deref() == Some(&Value::Null)
}

pub fn check(schema: &Schema, document: &ExecutableDocument) -> Result<(), String> {
    for operation in document.operations.iter() {
        let mut rule = Rule {
            schema,
            document,
            operation,
            seen: HashSet::new(),
        };
        for variable in &operation.variables {
            if let Some(default) = &variable.default_value {
                rule.whole(&variable.ty, default)?;
            }
            rule.directives(&variable.directives)?;
        }
        rule.directives(&operation.directives)?;
        rule.selections(&operation.selection_set)?;
    }
    Ok(())
}

/// Returns whether a value contains a number that Go can't represent.
/// `build.rs` replaces such a number with [`OUT_OF_RANGE`].
fn has_large(value: &Value) -> bool {
    match value {
        Value::Enum(name) => name == OUT_OF_RANGE,
        Value::List(items) => items.iter().any(|item| has_large(item)),
        Value::Object(fields) => fields.iter().any(|(_, value)| has_large(value)),
        _ => false,
    }
}

impl<'d> Rule<'d> {
    fn selections(&mut self, set: &'d SelectionSet) -> Result<(), String> {
        for selection in &set.selections {
            match selection {
                Selection::Field(field) => {
                    self.arguments(&field.definition.arguments, &field.arguments)?;
                    self.directives(&field.directives)?;
                    self.selections(&field.selection_set)?;
                }
                Selection::InlineFragment(inline) => {
                    self.directives(&inline.directives)?;
                    self.selections(&inline.selection_set)?;
                }
                Selection::FragmentSpread(spread) => {
                    self.directives(&spread.directives)?;
                    let fragment = self.document.fragments.get(&spread.fragment_name);
                    if let Some(fragment) = fragment
                        && self.seen.insert(&fragment.name)
                    {
                        self.directives(&fragment.directives)?;
                        self.selections(&fragment.selection_set)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn directives(&self, used: &[Node<Directive>]) -> Result<(), String> {
        for directive in used {
            if let Some(known) = self.schema.directive_definitions.get(&directive.name) {
                self.arguments(&known.arguments, &directive.arguments)?;
            }
        }
        Ok(())
    }

    fn arguments(
        &self,
        known: &[Node<InputValueDefinition>],
        given: &[Node<Argument>],
    ) -> Result<(), String> {
        for argument in given {
            if let Some(known) = known.iter().find(|known| known.name == argument.name) {
                self.place(known, &argument.value)?;
                self.whole(&known.ty, &argument.value)?;
            }
        }
        Ok(())
    }

    fn whole(&self, ty: &Type, value: &Value) -> Result<(), String> {
        let name = ty.inner_named_type();
        let is_own = matches!(self.schema.types.get(name),
            Some(ExtendedType::Scalar(scalar)) if !scalar.is_built_in());
        if !is_own && has_large(value) {
            return Err("a number is out of range".into());
        }
        self.value(ty, value)
    }

    fn variable(&self, name: &str) -> Option<&'d Node<VariableDefinition>> {
        let mut variables = self.operation.variables.iter();
        variables.find(|variable| variable.name == name)
    }

    fn place(&self, known: &InputValueDefinition, value: &Value) -> Result<(), String> {
        if defaults_to_null(known)
            && let Value::Variable(name) = value
            && let Some(variable) = self.variable(name)
            && !variable.ty.is_non_null()
            && matches!(variable.default_value.as_deref(), None | Some(Value::Null))
        {
            return Err(format!("Variable {name} may be null where null is refused"));
        }
        Ok(())
    }

    fn value(&self, ty: &Type, value: &Value) -> Result<(), String> {
        let fields = match value {
            Value::List(items) => {
                for item in items {
                    self.value(ty.item_type(), item)?;
                }
                return Ok(());
            }
            Value::Object(fields) => fields,
            _ => return Ok(()),
        };
        let name = ty.inner_named_type();
        let Some(ExtendedType::InputObject(object)) = self.schema.types.get(name) else {
            return Ok(());
        };
        if object.directives.has("oneOf") {
            let [(_, only)] = &fields[..] else {
                return Err(format!("OneOf Input Object {name} takes exactly one key"));
            };
            let is_null = match &**only {
                Value::Null => true,
                Value::Variable(name) => {
                    let variable = self.variable(name);
                    variable.is_some_and(|variable| !variable.ty.is_non_null())
                }
                _ => false,
            };
            if is_null {
                return Err(format!("the field of OneOf Input Object {name} is null"));
            }
        }
        for (name, value) in fields {
            if let Some(field) = object.fields.get(name) {
                self.place(field, value)?;
                self.value(&field.ty, value)?;
            }
        }
        Ok(())
    }
}
