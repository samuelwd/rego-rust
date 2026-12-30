//! Writes types as text in OPA's format, such as `any<number, string>`.

use super::{Function, Known, Type};
use crate::error::cut;
use std::fmt::{self, Display, Formatter, Write};

/// The most bytes of a type, a key, or a path that an error shows.
pub const SHOWN: usize = 200;

impl Display for Type {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Type::Null => f.write_str("null"),
            Type::Boolean => f.write_str("boolean"),
            Type::Number => f.write_str("number"),
            Type::String => f.write_str("string"),
            Type::Any => f.write_str("any"),
            Type::OneOf(one) => {
                f.write_str("any<")?;
                list(f, &one.of, |f, one| one.fmt(f))?;
                f.write_str(">")
            }
            Type::Array(array) => {
                f.write_str("array")?;
                if !array.fixed.is_empty() {
                    f.write_str("<")?;
                    list(f, &array.fixed, known)?;
                    f.write_str(">")?;
                }
                match &array.rest {
                    Some(rest) => write!(f, "[{rest}]"),
                    None => Ok(()),
                }
            }
            Type::Object(object) => {
                f.write_str("object")?;
                if !object.fixed.is_empty() {
                    f.write_str("<")?;
                    list(f, &object.fixed, |f, (key, value)| {
                        write!(f, "{key}: ")?;
                        known(f, value)
                    })?;
                    f.write_str(">")?;
                }
                if let Some((key, value)) = &object.rest {
                    f.write_str("[")?;
                    known(f, key)?;
                    f.write_str(": ")?;
                    known(f, value)?;
                    f.write_str("]")?;
                }
                Ok(())
            }
            Type::Set(set) => {
                f.write_str("set")?;
                match &set.of {
                    Some(of) => write!(f, "[{of}]"),
                    None => Ok(()),
                }
            }
            Type::Function(function) => {
                write_args(f, function)?;
                match &function.result {
                    Some(result) => write!(f, " {result}"),
                    None => Ok(()),
                }
            }
        }
    }
}

fn write_args(f: &mut Formatter<'_>, function: &Function) -> fmt::Result {
    f.write_str("(")?;
    list(f, &function.args, known)?;
    if let Some(more) = &function.more {
        let comma = if function.args.is_empty() { "" } else { ", " };
        write!(f, "{comma}{more}...")?;
    }
    f.write_str(")")
}

fn list<T>(
    f: &mut Formatter<'_>,
    all: &[T],
    one: impl Fn(&mut Formatter<'_>, &T) -> fmt::Result,
) -> fmt::Result {
    for (at, item) in all.iter().enumerate() {
        if at > 0 {
            f.write_str(", ")?;
        }
        one(f, item)?;
    }
    Ok(())
}

fn known(f: &mut Formatter<'_>, one: &Known) -> fmt::Result {
    match one {
        Some(one) => one.fmt(f),
        None => f.write_str("unknown"),
    }
}

/// Returns a type as text for an error message, or `unknown` for `None`.
/// Keeps up to `SHOWN` bytes and appends `...` if the text was longer.
pub fn short(one: Option<&Type>) -> String {
    struct Cut(String);
    impl Write for Cut {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.push_str(text);
            // The error stops the formatting, so that a very large type isn't
            // written in full.
            if self.0.len() > SHOWN {
                return Err(fmt::Error);
            }
            Ok(())
        }
    }
    let Some(one) = one else {
        return "unknown".into();
    };
    let mut out = Cut(String::new());
    let _ = write!(out, "{one}");
    cut(out.0, SHOWN)
}
