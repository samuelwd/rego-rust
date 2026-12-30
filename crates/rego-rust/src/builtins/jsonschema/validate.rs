//! Validates a value against a schema as gojsonschema's `validation.go` does:
//! with the same errors in the same order, and the same choice of errors to
//! report if none of several schemas matches. Where Go iterates over a map in
//! random order, this module follows the order of the keys.

use super::compile::{Dependency, More, Part, Schema};
use super::decimal::{self, Decimal};
use super::formats;
use super::pool::canonical;
use super::searchers::Searchers;
use crate::builtins::{Context, Failure};
use crate::error::{EvalCode, Fault};
use crate::number::Number;
use crate::value::{Repr, Value};
use std::cmp::Ordering;
use std::collections::HashMap;

/// How deep validation may nest. A reference can lead back to its own schema.
const MAX_DEPTH: usize = 5000;

type Entries = [(Value, Value)];

/// One error, with OPA's message.
pub struct Problem {
    pub kind: &'static str,
    pub field: String,
    pub what: String,
}

/// The position in the document that is being validated.
struct Place<'p> {
    name: &'p str,
    above: Option<&'p Place<'p>>,
}

impl Place<'_> {
    /// Returns the path to this position, joined with dots. The root's name is
    /// included only if the position is the root.
    fn field(&self) -> String {
        let mut names = Vec::new();
        let mut place = Some(self);
        while let Some(at) = place {
            names.push(at.name);
            place = at.above;
        }
        if names.len() > 1 {
            names.pop();
        }
        names.reverse();
        names.join(".")
    }
}

/// The result of a validation. A higher score means that more of the schema
/// matched.
#[derive(Default)]
struct Found {
    problems: Vec<Problem>,
    score: i64,
}

impl Found {
    fn merge(&mut self, other: Found) {
        self.problems.extend(other.problems);
        self.score += other.score;
    }
}

struct Checker<'s, 'c> {
    context: &'c mut Context,
    schema: &'s Schema,
    searchers: Searchers,
    depth: usize,
}

type Done = Result<(), Failure>;

pub fn problems(
    context: &mut Context,
    schema: &Schema,
    value: &Value,
) -> Result<Vec<Problem>, Failure> {
    let mut checker = Checker {
        context,
        schema,
        searchers: schema.idle.take(),
        depth: 0,
    };
    let root = Place {
        name: "(Root)",
        above: None,
    };
    let found = checker.sub(0, value, &root);
    schema.idle.leave(checker.searchers);
    Ok(found?.problems)
}

/// Keeps the failed attempt with the highest score, and the first of those with
/// equal scores.
fn keep(best: &mut Option<Found>, found: Found) {
    if best.as_ref().is_none_or(|b| found.score > b.score) {
        *best = Some(found);
    }
}

fn length(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

impl Checker<'_, '_> {
    fn sub(&mut self, part: usize, value: &Value, place: &Place) -> Result<Found, Failure> {
        let mut found = Found::default();
        self.check(part, value, &mut found, place)?;
        Ok(found)
    }

    fn problem(
        &mut self,
        found: &mut Found,
        place: &Place,
        kind: &'static str,
        what: impl Into<String>,
    ) -> Done {
        let (field, what) = (place.field(), what.into());
        let size = (field.len() + what.len()) as u64;
        self.context.tick(2 + size / 16)?;
        // The problem becomes an object that contains the text twice.
        self.context.grow(320 + 2 * size)?;
        found.problems.push(Problem { kind, field, what });
        found.score -= 2;
        Ok(())
    }

    fn check(&mut self, part: usize, value: &Value, found: &mut Found, place: &Place) -> Done {
        self.context.tick(5)?;
        if self.depth >= MAX_DEPTH {
            let message = "a JSON Schema's checks nest too deep";
            return Err(Fault::new(EvalCode::Depth, message).into());
        }
        self.depth += 1;
        let done = crate::stack::with_room(|| self.check_here(part, value, found, place));
        self.depth -= 1;
        done
    }

    fn check_here(&mut self, part: usize, value: &Value, found: &mut Found, place: &Place) -> Done {
        let part = &self.schema.parts[part];
        if let Some(pass) = part.pass {
            if !pass {
                self.problem(found, place, "false", "False always fails validation")?;
            }
            return Ok(());
        }
        if let Some(reference) = part.reference {
            return self.check(reference, value, found, place);
        }
        let given = match value {
            Value(Repr::Null) => "null",
            Value(Repr::Bool(_)) => "boolean",
            Value(Repr::Number(n)) if decimal::is_integer(n) => "integer",
            Value(Repr::Number(_)) => "number",
            Value(Repr::Array(_)) | Value(Repr::Set(_)) => "array",
            Value(Repr::Object(_)) => "object",
            _ => "string",
        };
        let fits =
            part.types.contains(&given) || given == "integer" && part.types.contains(&"number");
        if !part.types.is_empty() && !fits {
            let expected = match &part.types[..] {
                [one] => (*one).to_string(),
                many => format!("[{}]", many.join(",")),
            };
            let what = format!("Invalid type. Expected: {expected}, given: {given}");
            return self.problem(found, place, "invalid_type", what);
        }
        self.combined(part, value, found, place)?;
        match value {
            Value(Repr::Number(n)) => {
                self.number(part, n, found, place)?;
                self.common(part, value, found, place)?;
            }
            Value(Repr::Array(_)) | Value(Repr::Set(_)) => {
                self.array(part, value.items().unwrap_or_default(), found, place)?;
                self.common(part, value, found, place)?;
            }
            Value(Repr::Object(_)) => {
                self.object(part, value.pairs().unwrap_or_default(), found, place)?;
                self.common(part, value, found, place)?;
                for (name, schema) in &part.properties {
                    if let Some(inner) = value.get_str(name) {
                        self.context.tick(1)?;
                        let place = Place {
                            name,
                            above: Some(place),
                        };
                        self.check(*schema, inner, found, &place)?;
                    }
                }
            }
            _ => {
                self.common(part, value, found, place)?;
                if let Some(text) = value.as_str() {
                    self.text(part, text, found, place)?;
                }
            }
        }
        found.score += 1;
        Ok(())
    }

    fn combined(&mut self, part: &Part, value: &Value, found: &mut Found, place: &Place) -> Done {
        if !part.any_of.is_empty() {
            let mut best = None;
            let mut valid = false;
            for schema in &part.any_of {
                let tried = self.sub(*schema, value, place)?;
                valid = tried.problems.is_empty();
                if valid {
                    break;
                }
                keep(&mut best, tried);
            }
            if !valid {
                let what = "Must validate at least one schema (anyOf)";
                self.problem(found, place, "number_any_of", what)?;
                found.merge(best.unwrap_or_default());
            }
        }
        if !part.one_of.is_empty() {
            let mut best = None;
            let mut valid = 0;
            for schema in &part.one_of {
                let tried = self.sub(*schema, value, place)?;
                if tried.problems.is_empty() {
                    valid += 1;
                } else if valid == 0 {
                    keep(&mut best, tried);
                }
            }
            if valid != 1 {
                let what = "Must validate one and only one schema (oneOf)";
                self.problem(found, place, "number_one_of", what)?;
                if valid == 0 {
                    found.merge(best.unwrap_or_default());
                }
            }
        }
        if !part.all_of.is_empty() {
            let mut all = true;
            for schema in &part.all_of {
                let tried = self.sub(*schema, value, place)?;
                all &= tried.problems.is_empty();
                found.merge(tried);
            }
            if !all {
                let what = "Must validate all the schemas (allOf)";
                self.problem(found, place, "number_all_of", what)?;
            }
        }
        if let Some(not) = part.not
            && self.sub(not, value, place)?.problems.is_empty()
        {
            let what = "Must not validate the schema (not)";
            self.problem(found, place, "number_not", what)?;
        }
        if !part.dependencies.is_empty() {
            self.dependencies(part, value, found, place)?;
        }
        if let Some(condition) = part.condition {
            let holds = self.sub(condition, value, place)?.problems.is_empty();
            let (then, kind, what) = if holds {
                let what = "Must validate \"then\" as \"if\" was valid";
                (part.then, "condition_then", what)
            } else {
                let what = "Must validate \"else\" as \"if\" was not valid";
                (part.otherwise, "condition_else", what)
            };
            if let Some(then) = then {
                let tried = self.sub(then, value, place)?;
                if !tried.problems.is_empty() {
                    self.problem(found, place, kind, what)?;
                    found.merge(tried);
                }
            }
        }
        found.score += 1;
        Ok(())
    }

    fn dependencies(
        &mut self,
        part: &Part,
        value: &Value,
        found: &mut Found,
        place: &Place,
    ) -> Done {
        for (key, _) in value.pairs().unwrap_or_default() {
            self.context.tick(1)?;
            match part.dependencies.get(key.as_str().unwrap_or_default()) {
                None => {}
                Some(Dependency::Schema(schema)) => self.check(*schema, value, found, place)?,
                Some(Dependency::Names(names)) => {
                    for name in names {
                        self.context.tick(1)?;
                        if value.get_str(name).is_none() {
                            let what = format!("Has a dependency on {name}");
                            self.problem(found, place, "missing_dependency", what)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns the value's text for comparisons, and counts the steps for
    /// writing it.
    fn canonical(&mut self, value: &Value) -> Result<String, Failure> {
        let mut out = self.context.buffer();
        self.context
            .tick(1 + value.reading().min(out.left() / 256 + 1))?;
        canonical(value, &mut out).map_err(|error| match error {
            // The number is outside the range of a `float64`.
            Failure::Failed(why) => Fault::new(EvalCode::Size, why).into(),
            error => error,
        })?;
        let text = out.done();
        self.context.tick(text.len() as u64 / 16)?;
        Ok(text)
    }

    fn common(&mut self, part: &Part, value: &Value, found: &mut Found, place: &Place) -> Done {
        if part.constant.is_some() || part.allowed.is_some() {
            let text = self.canonical(value)?;
            if let Some(constant) = part.constant.as_ref().filter(|c| **c != text) {
                let what = format!("{} does not match: {constant}", place.field());
                self.problem(found, place, "const", what)?;
            }
            if let Some(allowed) = &part.allowed {
                self.context.tick(allowed.len() as u64)?;
                if !allowed.contains(&text) {
                    let what = format!(
                        "{} must be one of the following: {}",
                        place.field(),
                        allowed.join(", ")
                    );
                    self.problem(found, place, "enum", what)?;
                }
            }
        }
        if let (Some(format), Some(text)) = (&part.format, value.as_str())
            && !formats::fits(self.context, format, text)?
        {
            let what = format!("Does not match format '{format}'");
            self.problem(found, place, "format", what)?;
        }
        found.score += 1;
        Ok(())
    }

    /// Validates the item at an index of the array.
    fn item(
        &mut self,
        schema: usize,
        items: &[Value],
        at: usize,
        above: &Place,
    ) -> Result<Found, Failure> {
        let name = at.to_string();
        let place = Place {
            name: &name,
            above: Some(above),
        };
        self.sub(schema, &items[at], &place)
    }

    fn array(&mut self, part: &Part, items: &[Value], found: &mut Found, place: &Place) -> Done {
        for at in 0..items.len() {
            let schema = match (part.items.get(at), part.more_items) {
                _ if part.one_item => part.items[0],
                (Some(schema), _) => *schema,
                (None, More::Schema(schema)) if !part.items.is_empty() => schema,
                (None, More::None) if !part.items.is_empty() => {
                    let what = "No additional items allowed on array";
                    self.problem(found, place, "array_no_additional_items", what)?;
                    break;
                }
                _ => break,
            };
            let tried = self.item(schema, items, at, place)?;
            found.merge(tried);
        }
        let count = length(items.len());
        if let Some(least) = part.min_items.filter(|least| count < *least) {
            let what = format!("Array must have at least {least} items");
            self.problem(found, place, "array_min_items", what)?;
        }
        if let Some(most) = part.max_items.filter(|most| count > *most) {
            let what = format!("Array must have at most {most} items");
            self.problem(found, place, "array_max_items", what)?;
        }
        if part.unique {
            let mut seen: HashMap<String, usize> = HashMap::new();
            let mut held = 0;
            for (at, item) in items.iter().enumerate() {
                let text = self.canonical(item)?;
                held += 64 + text.len();
                self.context.room(held)?;
                if let Some(before) = seen.insert(text, at) {
                    let what = format!("array items[{before},{at}] must be unique");
                    self.problem(found, place, "unique", what)?;
                }
            }
        }
        if let Some(contains) = part.contains {
            let mut best = None;
            let mut valid = false;
            for at in 0..items.len() {
                let tried = self.item(contains, items, at, place)?;
                valid = tried.problems.is_empty();
                if valid {
                    break;
                }
                keep(&mut best, tried);
            }
            if !valid {
                let what = "At least one of the items must match";
                self.problem(found, place, "contains", what)?;
                found.merge(best.unwrap_or_default());
            }
        }
        found.score += 1;
        Ok(())
    }

    fn object(&mut self, part: &Part, entries: &Entries, found: &mut Found, place: &Place) -> Done {
        let count = length(entries.len());
        if let Some(least) = part.min_properties.filter(|least| count < *least) {
            let what = format!("Must have at least {least} properties");
            self.problem(found, place, "array_min_properties", what)?;
        }
        if let Some(most) = part.max_properties.filter(|most| count > *most) {
            let what = format!("Must have at most {most} properties");
            self.problem(found, place, "array_max_properties", what)?;
        }
        let names =
            |(key, _): &(Value, Value), name: &str| key.as_str().unwrap_or_default().cmp(name);
        for name in &part.required {
            self.context.tick(1)?;
            if entries.binary_search_by(|e| names(e, name)).is_ok() {
                found.score += 1;
            } else {
                self.problem(found, place, "required", format!("{name} is required"))?;
            }
        }
        for (key, value) in entries {
            let name = key.as_str().unwrap_or_default();
            self.context.tick(1)?;
            let inner = Place {
                name,
                above: Some(place),
            };
            let mut known = false;
            for (regex, schema) in &part.patterns {
                if self.searchers.is_match(self.context, regex, name)? {
                    known = true;
                    let tried = self.sub(*schema, value, &inner)?;
                    found.merge(tried);
                }
            }
            found.score += i64::from(known);
            if known || part.properties.contains_key(name) {
                continue;
            }
            match part.more_properties {
                More::Any => {}
                More::None => {
                    let what = format!("Additional property {name} is not allowed");
                    self.problem(found, place, "additional_property_not_allowed", what)?;
                }
                More::Schema(schema) => {
                    let tried = self.sub(schema, value, &inner)?;
                    found.merge(tried);
                }
            }
        }
        if let Some(schema) = part.names {
            for (key, _) in entries {
                let tried = self.sub(schema, key, place)?;
                if !tried.problems.is_empty() {
                    let name = key.as_str().unwrap_or_default();
                    let what = format!("Property name of \"{name}\" does not match");
                    self.problem(found, place, "invalid_property_name", what)?;
                    found.merge(tried);
                }
            }
        }
        found.score += 1;
        Ok(())
    }

    fn text(&mut self, part: &Part, text: &str, found: &mut Found, place: &Place) -> Done {
        if part.min_length.is_some() || part.max_length.is_some() {
            self.context.tick(1 + text.len() as u64 / 16)?;
            let count = length(text.chars().count());
            if let Some(least) = part.min_length.filter(|least| count < *least) {
                let what = format!("String length must be greater than or equal to {least}");
                self.problem(found, place, "string_gte", what)?;
            }
            if let Some(most) = part.max_length.filter(|most| count > *most) {
                let what = format!("String length must be less than or equal to {most}");
                self.problem(found, place, "string_lte", what)?;
            }
        }
        if let Some((pattern, regex)) = &part.pattern
            && !self.searchers.is_match(self.context, regex, text)?
        {
            let what = format!("Does not match pattern '{pattern}'");
            self.problem(found, place, "pattern", what)?;
        }
        found.score += 1;
        Ok(())
    }

    fn number(&mut self, part: &Part, n: &Number, found: &mut Found, place: &Place) -> Done {
        let bounds = [&part.maximum, &part.below, &part.minimum, &part.above];
        if part.multiple_of.is_none() && bounds.iter().all(|bound| bound.is_none()) {
            found.score += 1;
            return Ok(());
        }
        let n = &Decimal::of_document(self.context, n)?;
        if let Some(by) = &part.multiple_of {
            self.context.tick(n.work(by))?;
            if !n.is_multiple_of(by) {
                let what = format!("Must be a multiple of {}", by.text());
                self.problem(found, place, "multiple_of", what)?;
            }
        }
        let bounds = [
            (
                &part.maximum,
                Ordering::Greater,
                false,
                "number_lte",
                "less than or equal to",
            ),
            (
                &part.below,
                Ordering::Greater,
                true,
                "number_lt",
                "less than",
            ),
            (
                &part.minimum,
                Ordering::Less,
                false,
                "number_gte",
                "greater than or equal to",
            ),
            (
                &part.above,
                Ordering::Less,
                true,
                "number_gt",
                "greater than",
            ),
        ];
        for (bound, wrong, exclusive, kind, words) in bounds {
            let Some(bound) = bound else { continue };
            let order = n.compare(self.context, bound)?;
            if order == wrong || exclusive && order == Ordering::Equal {
                let what = format!("Must be {words} {}", bound.text());
                self.problem(found, place, kind, what)?;
            }
        }
        found.score += 1;
        Ok(())
    }
}
