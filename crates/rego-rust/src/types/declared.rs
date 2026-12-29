//! The types that functions declare: the built-in ones' in a table, and those
//! of the host's with them.

use super::{Known, Meter, Type};
use crate::function::{self, Function, Signature};
use crate::value::Value;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Every built-in function of OPA 1.22.2 with its type, a line for each.
/// Written by `scripts/builtin-types.py`.
const TABLE: &str = include_str!("builtins.txt");

static TYPES: LazyLock<HashMap<&'static str, Type>> = LazyLock::new(|| {
    let meter = Meter::new(0);
    let line = |line: &'static str| {
        let (name, rest) = line.split_once('(')?;
        Some((name, Reader { rest }.function(&meter)?))
    };
    TABLE.lines().filter_map(line).collect()
});

/// The type of a built-in function.
pub fn builtin(name: &str) -> Option<&'static Type> {
    TYPES.get(name)
}

/// Each function that a host adds, with its type.
pub type Added = Vec<(String, Type)>;

pub fn added(functions: &[Function]) -> Added {
    let meter = Meter::new(0);
    let kind = |signature: &Signature| {
        let args = signature.parameters.iter().map(|one| Some(plain(*one)));
        let result = Some(plain(signature.result));
        Type::function(&meter, args.collect(), result, None)
    };
    let functions = functions.iter();
    let added = functions.map(|one| (one.name.clone(), kind(&one.signature)));
    added.collect()
}

/// What a function declares: an array, an object and a set may hold anything.
fn plain(of: function::Type) -> Type {
    let meter = Meter::new(0);
    let any = || Some(Type::Any);
    match of {
        function::Type::Any => Type::Any,
        function::Type::Null => Type::Null,
        function::Type::Boolean => Type::Boolean,
        function::Type::Number => Type::Number,
        function::Type::String => Type::String,
        function::Type::Array => Type::array(&meter, Vec::new(), any()),
        function::Type::Object => Type::object(&meter, Vec::new(), Some((any(), any()))),
        function::Type::Set => Type::set(&meter, any()),
    }
}

/// Reads a type as OPA writes one: `array<string, number>[any]`.
struct Reader<'t> {
    rest: &'t str,
}

impl<'t> Reader<'t> {
    fn take(&mut self, text: &str) -> bool {
        let rest = self.rest.strip_prefix(text);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn word(&mut self) -> &'t str {
        let end = self.rest.find(|c: char| !c.is_ascii_lowercase());
        let (word, rest) = self.rest.split_at(end.unwrap_or(self.rest.len()));
        self.rest = rest;
        word
    }

    /// What `one` reads, over and over, up to `end`.
    fn list<T>(&mut self, end: &str, one: impl Fn(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut list = Vec::new();
        while !self.take(end) {
            list.push(one(self)?);
            self.take(", ");
        }
        Some(list)
    }

    /// A function's type from its first argument on.
    fn function(&mut self, meter: &Meter) -> Option<Type> {
        let args = self.list(")", |r| Some((r.one(meter)?, r.take("..."))))?;
        let more = args.iter().find(|(_, more)| *more).map(|(t, _)| t.clone());
        let args = args.into_iter().filter(|(_, more)| !more);
        let args = args.map(|(t, _)| Some(t)).collect();
        let result: Known = match self.take(" ") {
            true => Some(self.one(meter)?),
            false => None,
        };
        Some(Type::function(meter, args, result, more))
    }

    fn one(&mut self, meter: &Meter) -> Option<Type> {
        let word = self.word();
        match word {
            "any" if self.take("<") => {
                let of = self.list(">", |r| r.one(meter))?;
                of.into_iter()
                    .fold(None, |of, one| super::or(meter, of, Some(one)))
            }
            "array" => {
                let fixed = match self.take("<") {
                    true => self.list(">", |r| Some(Some(r.one(meter)?)))?,
                    false => Vec::new(),
                };
                let rest = match self.take("[") {
                    true => Some(self.one(meter)?),
                    false => None,
                };
                self.take("]");
                Some(Type::array(meter, fixed, rest))
            }
            "object" => {
                let entry = |r: &mut Self| {
                    let (key, rest) = r.rest.strip_prefix('"')?.split_once("\": ")?;
                    r.rest = rest;
                    Some((Value::string(key), Some(r.one(meter)?)))
                };
                let fixed = match self.take("<") {
                    true => self.list(">", entry)?,
                    false => Vec::new(),
                };
                let mut rest = None;
                if self.take("[") {
                    let key = self.one(meter)?;
                    self.take(": ");
                    rest = Some((Some(key), Some(self.one(meter)?)));
                    self.take("]");
                }
                Some(Type::object(meter, fixed, rest))
            }
            "set" => {
                let of = match self.take("[") {
                    true => Some(self.one(meter)?),
                    false => None,
                };
                self.take("]");
                Some(Type::set(meter, of))
            }
            "any" => Some(Type::Any),
            "null" => Some(Type::Null),
            "boolean" => Some(Type::Boolean),
            "number" => Some(Type::Number),
            "string" => Some(Type::String),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins;

    #[test]
    fn every_line_of_the_table_is_read() {
        for line in TABLE.lines() {
            let (name, rest) = line.split_once('(').unwrap();
            let kind = builtin(name).unwrap_or_else(|| panic!("{line}"));
            // Written again it is the same, but for a union of one type.
            let rest = rest.replace("any<string>", "string");
            assert_eq!(kind.to_string(), format!("({rest}"));
        }
    }

    #[test]
    fn every_function_has_a_type_with_as_many_arguments() {
        for function in builtins::all() {
            let kind = builtin(function.name).unwrap_or_else(|| panic!("{}", function.name));
            let Type::Function(kind) = &kind else {
                panic!("{kind}");
            };
            assert_eq!(kind.args.len(), function.arity, "{}", function.name);
            assert!(kind.result.is_some(), "{}", function.name);
        }
    }
}
