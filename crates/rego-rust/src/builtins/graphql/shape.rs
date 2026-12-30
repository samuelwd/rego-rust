//! The trees that OPA returns for a GraphQL document: gqlparser's Go structures
//! as JSON, without positions, nulls, empty lists, and empty objects.
//!
//! A policy can also pass a tree of its own. Such a tree is read as Go reads JSON:
//! unknown fields are left out, and missing fields get default values.

use crate::value::{Repr, Value};

#[derive(Clone, Copy)]
pub enum Kind {
    Text,
    Flag,
    Number,
    Texts,
    One(&'static Shape),
    Many(&'static Shape),
    /// A selection set. OPA first tries to read each selection as a field,
    /// even when the selection represents a spread.
    Selections,
}

pub struct Shape {
    /// Whether the case of a field's name must match too.
    pub exact: bool,
    pub fields: &'static [(&'static str, Kind)],
}

use Kind::{Flag, Many, Number, One, Selections, Text, Texts};

macro_rules! shapes {
    ($($name:ident $exact:literal { $($field:ident: $kind:expr,)* })*) => {
        $(pub static $name: Shape = Shape {
            exact: $exact,
            fields: &[$((stringify!($field), $kind)),*],
        };)*
    };
}

shapes! {
    QUERY false {
        Operations: Many(&OPERATION),
        Fragments: Many(&FRAGMENT),
        Comment: One(&COMMENTS),
    }
    SCHEMA false {
        Schema: Many(&ROOTS),
        SchemaExtension: Many(&ROOTS),
        Directives: Many(&DIRECTIVE_DEFINITION),
        Definitions: Many(&DEFINITION),
        Extensions: Many(&DEFINITION),
        Comment: One(&COMMENTS),
    }
    COMMENTS false { List: Many(&COMMENT), }
    COMMENT false { Value: Text, }
    ROOTS false {
        Description: Text,
        Directives: Many(&DIRECTIVE),
        OperationTypes: Many(&ROOT),
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
        EndOfDefinitionComment: One(&COMMENTS),
    }
    ROOT false { Operation: Text, Type: Text, Comment: One(&COMMENTS), }
    DEFINITION false {
        Kind: Text,
        Description: Text,
        Name: Text,
        Directives: Many(&DIRECTIVE),
        Interfaces: Texts,
        Fields: Many(&FIELD_DEFINITION),
        Types: Texts,
        EnumValues: Many(&ENUM_VALUE),
        BuiltIn: Flag,
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
        EndOfDefinitionComment: One(&COMMENTS),
    }
    FIELD_DEFINITION false {
        Description: Text,
        Name: Text,
        Arguments: Many(&ARGUMENT_DEFINITION),
        DefaultValue: One(&VALUE),
        Type: One(&TYPE),
        Directives: Many(&DIRECTIVE),
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
    }
    ARGUMENT_DEFINITION false {
        Description: Text,
        Name: Text,
        DefaultValue: One(&VALUE),
        Type: One(&TYPE),
        Directives: Many(&DIRECTIVE),
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
    }
    ENUM_VALUE false {
        Description: Text,
        Name: Text,
        Directives: Many(&DIRECTIVE),
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
    }
    DIRECTIVE_DEFINITION false {
        Description: Text,
        Name: Text,
        Arguments: Many(&ARGUMENT_DEFINITION),
        Locations: Texts,
        IsRepeatable: Flag,
        BeforeDescriptionComment: One(&COMMENTS),
        AfterDescriptionComment: One(&COMMENTS),
    }
    DIRECTIVE false {
        Name: Text,
        Arguments: Many(&ARGUMENT),
        ParentDefinition: One(&DEFINITION),
        Definition: One(&DIRECTIVE_DEFINITION),
        Location: Text,
    }
    ARGUMENT false { Name: Text, Value: One(&VALUE), Comment: One(&COMMENTS), }
    OPERATION true {
        Operation: Text,
        Name: Text,
        VariableDefinitions: Many(&VARIABLE),
        Directives: Many(&DIRECTIVE),
        SelectionSet: Selections,
        Comment: One(&COMMENTS),
    }
    FRAGMENT true {
        Name: Text,
        VariableDefinition: Many(&VARIABLE),
        TypeCondition: Text,
        Directives: Many(&DIRECTIVE),
        SelectionSet: Selections,
        Definition: One(&DEFINITION),
        Comment: One(&COMMENTS),
    }
    VARIABLE false {
        Variable: Text,
        Type: One(&TYPE),
        DefaultValue: One(&VALUE),
        Directives: Many(&DIRECTIVE),
        Comment: One(&COMMENTS),
        Definition: One(&DEFINITION),
        Used: Flag,
    }
    FIELD true {
        Alias: Text,
        Name: Text,
        Arguments: Many(&ARGUMENT),
        Directives: Many(&DIRECTIVE),
        SelectionSet: Selections,
        Comment: One(&COMMENTS),
        Definition: One(&FIELD_DEFINITION),
        ObjectDefinition: One(&DEFINITION),
    }
    SPREAD false {
        Name: Text,
        Directives: Many(&DIRECTIVE),
        Comment: One(&COMMENTS),
    }
    INLINE true {
        TypeCondition: Text,
        Directives: Many(&DIRECTIVE),
        SelectionSet: Selections,
        Comment: One(&COMMENTS),
    }
    TYPE false { NamedType: Text, Elem: One(&TYPE), NonNull: Flag, }
    VALUE false {
        Raw: Text,
        Children: Many(&CHILD),
        Kind: Number,
        Comment: One(&COMMENTS),
        Definition: One(&DEFINITION),
        VariableDefinition: One(&VARIABLE),
        ExpectedType: One(&TYPE),
        ExpectedTypeHasDefault: Flag,
    }
    CHILD false { Name: Text, Value: One(&VALUE), Comment: One(&COMMENTS), }
}

/// Makes a tree of the given shape. Missing texts, flags, and numbers get Go's
/// zero values, and nulls, empty lists, and empty objects are left out.
pub fn complete(shape: &Shape, given: Vec<(&'static str, Value)>) -> Value {
    let mut out: Vec<(Value, Value)> = Vec::with_capacity(shape.fields.len());
    for (name, kind) in shape.fields {
        if given.iter().any(|(known, _)| known == name) {
            continue;
        }
        let value = match kind {
            Text => "".into(),
            Flag => Value(Repr::Bool(false)),
            Number => Value::int(0),
            Texts | One(_) | Many(_) | Selections => continue,
        };
        out.push(((*name).into(), value));
    }
    let kept = given.into_iter().filter(|(_, value)| match value {
        Value(Repr::Null) => false,
        Value(Repr::Array(_)) => value.items().is_some_and(|items| !items.is_empty()),
        Value(Repr::Object(_)) => value.pairs().is_some_and(|fields| !fields.is_empty()),
        _ => true,
    });
    out.extend(kept.map(|(name, value)| (name.into(), value)));
    Value::object(out)
}

fn wrong<T>(name: &str) -> Result<T, String> {
    Err(format!("GraphQL tree: {name} has the wrong type"))
}

/// Reads a tree that a policy built. Adds one step to `steps` for each node
/// that it tries to read, and one for each item of a list.
pub fn read(shape: &Shape, tree: &Value, steps: &mut u64) -> Result<Value, String> {
    *steps += 1;
    let Some(fields) = tree.pairs() else {
        return wrong("a node");
    };
    let mut out: Vec<(&'static str, Value)> = Vec::new();
    // The selections are read last, so that no time is spent on them if another
    // field is refused.
    let mut selected = None;
    for (key, value) in fields {
        let Some(key) = key.as_str() else { continue };
        if *value == Value(Repr::Null) {
            continue;
        }
        let same = |name: &str| name == key || !shape.exact && name.eq_ignore_ascii_case(key);
        if shape.exact && key == "Position" && value.pairs().is_none() {
            return wrong("Position");
        }
        let Some((name, kind)) = shape.fields.iter().find(|(name, _)| same(name)) else {
            continue;
        };
        // Go's decoder for these structures ignores the fields that it doesn't
        // list.
        if shape.exact && *name == "Comment" {
            continue;
        }
        let made = match kind {
            Text if value.as_str().is_some() => value.clone(),
            Flag if matches!(value, Value(Repr::Bool(_))) => value.clone(),
            Number if matches!(value, Value(Repr::Number(n)) if n.to_i64().is_some()) => {
                value.clone()
            }
            One(shape) => read(shape, value, steps)?,
            Text | Flag | Number => return wrong(name),
            Texts | Many(_) | Selections => {
                // JSON has no sets, so a set is read as an array.
                let Some(items) = value.items() else {
                    return wrong(name);
                };
                *steps += items.len() as u64;
                if matches!(kind, Selections) {
                    selected = Some(items);
                    continue;
                }
                let read = |item: &Value| match kind {
                    Many(shape) => read(shape, item, steps),
                    _ if item.as_str().is_some() => Ok(item.clone()),
                    _ => wrong(name),
                };
                Value::array(items.iter().map(read).collect::<Result<_, _>>()?)
            }
        };
        out.retain(|(known, _)| known != name);
        out.push((name, made));
    }
    if let Some(items) = selected {
        let items = items.iter().filter_map(|item| selection(item, steps));
        out.push(("SelectionSet", Value::array(items.collect())));
    }
    Ok(complete(shape, out))
}

/// Reads a selection as Go does: as a field first, then as a spread, and then
/// as an inline fragment. Most spreads and inline fragments therefore become
/// fields. Returns `None` if no kind fits, and the selection is left out.
fn selection(item: &Value, steps: &mut u64) -> Option<Value> {
    if *item == Value(Repr::Null) {
        return Some(complete(&FIELD, Vec::new()));
    }
    let kinds = [&FIELD, &SPREAD, &INLINE];
    kinds.iter().find_map(|kind| read(kind, item, steps).ok())
}
