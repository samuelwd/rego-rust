//! Functions of the program that runs policies, which policies can call.

use crate::builtins;
use crate::error::{LoadCode, LoadError, Location};
use crate::parser;
use crate::value::Value;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

/// The type of a parameter or of a result, as declared by a [`Function`].
///
/// The type check of a policy uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Type {
    /// A value of any type.
    Any,
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean,
    /// A number.
    Number,
    /// A string.
    String,
    /// An array of any items.
    Array,
    /// An object with any entries.
    Object,
    /// A set of any members.
    Set,
}

impl Type {
    /// Returns the name that OPA gives the type, such as `boolean`.
    pub fn as_str(self) -> &'static str {
        match self {
            Type::Any => "any",
            Type::Null => "null",
            Type::Boolean => "boolean",
            Type::Number => "number",
            Type::String => "string",
            Type::Array => "array",
            Type::Object => "object",
            Type::Set => "set",
        }
    }

    pub(crate) fn has(self, value: &Value) -> bool {
        self == Type::Any || self.as_str() == value.type_name()
    }
}

/// What a function takes and gives.
#[derive(Clone, Debug)]
pub(crate) struct Signature {
    pub parameters: Vec<Type>,
    pub result: Type,
}

/// The error that a [`Function`] returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionError {
    pub(crate) message: String,
    pub(crate) ends: bool,
}

impl FunctionError {
    /// Creates an error that is treated like an error in a built-in function: the
    /// call is undefined, or, in [strict mode](crate::Options::strict), the
    /// evaluation returns [`EvalCode::Builtin`](crate::EvalCode::Builtin).
    pub fn new(message: impl Into<String>) -> FunctionError {
        FunctionError {
            message: message.into(),
            ends: false,
        }
    }

    /// Creates an error that ends the evaluation with
    /// [`EvalCode::Builtin`](crate::EvalCode::Builtin), in strict mode or not.
    ///
    /// Use it if an undefined call could allow a request, for example in
    /// `not acme.is_blocked(input.user)`. It's the same as OPA's `HaltError`.
    pub fn halt(message: impl Into<String>) -> FunctionError {
        FunctionError {
            message: message.into(),
            ends: true,
        }
    }
}

impl fmt::Display for FunctionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FunctionError {}

/// What a [`Function`] gives for one call: a value, `None` if it's undefined, or
/// an error.
type Given = Result<Option<Value>, FunctionError>;

type Run = dyn Fn(&[Value]) -> Given + Send + Sync;

/// A function that policies can call like a built-in function.
///
/// Add it with [`Host::with_function`](crate::Host::with_function). It's similar
/// to `rego.Function` in OPA's Go API.
///
/// Within one evaluation, a second call with the same arguments returns the first
/// result, even if it's an error. See [`Function::with_nondeterministic`].
///
/// # Examples
///
/// ```
/// use rego_rust::{Engine, Function, FunctionError, Host, Options, Type, Value};
///
/// let risk = Function::new("acme.risk", [Type::String], Type::Number, |args| {
///     match args[0].as_str() {
///         Some("ann") => Ok(Some(Value::from(3))),
///         Some("") => Err(FunctionError::halt("the name is empty")),
///         _ => Ok(None),
///     }
/// });
/// let policy = r#"
///     package example
///     allow if acme.risk(input.user) < 5
/// "#;
/// let host = Host::default().with_function(risk);
/// let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
/// let query = engine.query("data.example.allow = x")?;
/// let input = rego_rust::json::parse(r#"{"user": "ann"}"#)?;
/// let results = engine.eval(&query, &Value::null(), Some(&input), &Options::default())?;
/// assert_eq!(results[0]["x"], Value::from(true));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Function {
    pub(crate) name: String,
    pub(crate) signature: Signature,
    pub(crate) nondeterministic: bool,
    // A closure that panics can leave its own things half done, but nothing of
    // the engine's: no lock is held while it runs.
    run: Arc<AssertUnwindSafe<Box<Run>>>,
}

impl fmt::Debug for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Function")
            .field("name", &self.name)
            .field("signature", &self.signature)
            .field("nondeterministic", &self.nondeterministic)
            .finish_non_exhaustive()
    }
}

/// How long a function's name may be, in bytes.
const MAX_NAME: usize = 256;

/// How many arguments a function may take.
const MAX_PARAMETERS: usize = 100;

/// How many functions a host may add.
const MAX_FUNCTIONS: usize = 1000;

impl Function {
    /// Creates a function from its name, the types of its parameters and of its
    /// result, and what it does.
    ///
    /// The name can have several parts, such as `acme.risk`. It can't be the name
    /// of a built-in function of OPA.
    ///
    /// `run` gets one value for each parameter. It returns a value, `None` if the
    /// call is undefined, or an error. It isn't called if an argument has another
    /// type than declared: that's an error like in a built-in function. If its
    /// result has another type, the evaluation returns
    /// [`EvalCode::Internal`](crate::EvalCode::Internal).
    ///
    /// Several threads can call `run` at the same time. The evaluation can't
    /// interrupt it, so give anything that it waits for a time limit. A panic in
    /// `run` isn't caught.
    pub fn new<F>(
        name: impl Into<String>,
        parameters: impl IntoIterator<Item = Type>,
        result: Type,
        run: F,
    ) -> Function
    where
        F: Fn(&[Value]) -> Result<Option<Value>, FunctionError> + Send + Sync + 'static,
    {
        Function {
            name: name.into(),
            signature: Signature {
                parameters: parameters.into_iter().collect(),
                result,
            },
            nondeterministic: false,
            run: Arc::new(AssertUnwindSafe(Box::new(run))),
        }
    }

    /// Sets whether the function can return different results for the same
    /// arguments, for example because it reads a clock.
    ///
    /// Defaults to `false`. If it's `true`, every call in an evaluation runs the
    /// function again. A rule, and a policy's function with the same arguments, still
    /// keeps its value for the whole evaluation.
    #[must_use]
    pub fn with_nondeterministic(mut self, nondeterministic: bool) -> Function {
        self.nondeterministic = nondeterministic;
        self
    }

    pub(crate) fn run(&self, args: &[Value]) -> Given {
        (self.run)(args)
    }

    /// Why a policy could not call the function by its name, or something else
    /// has the name.
    fn wrong(&self) -> Option<String> {
        if self.name.len() > MAX_NAME {
            return Some(format!("a name can have up to {MAX_NAME} bytes"));
        }
        if self.signature.parameters.len() > MAX_PARAMETERS {
            return Some(format!(
                "a function can have up to {MAX_PARAMETERS} parameters"
            ));
        }
        let plain = |part: &str| {
            let mut letters = part.bytes();
            letters
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && letters.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let known = builtins::find(&self.name).is_some()
            || builtins::unsupported(&self.name).is_some()
            || builtins::is_reserved(&self.name);
        if known {
            return Some("the name is a built-in function's".into());
        }
        let good = self.name.split('.').all(plain) && parser::calls(&self.name);
        (!good).then(|| "a policy can't call a function with this name".into())
    }
}

/// Puts the functions in the order of their names, which finds them, and refuses
/// those that a policy could not call.
pub(crate) fn prepare(functions: &mut [Function]) -> Result<(), LoadError> {
    let refuse = |message: String| {
        let nowhere = Location::default();
        Err(LoadError::new(LoadCode::Function, &nowhere, message))
    };
    if functions.len() > MAX_FUNCTIONS {
        return refuse(format!("a host can add up to {MAX_FUNCTIONS} functions"));
    }
    for function in functions.iter() {
        if let Some(why) = function.wrong() {
            // The name can be anything, and of any length.
            let name: String = function.name.chars().take(MAX_NAME).collect();
            return refuse(format!("function {name:?}: {why}"));
        }
    }
    functions.sort_by(|a, b| a.name.cmp(&b.name));
    match functions.windows(2).find(|two| two[0].name == two[1].name) {
        Some(two) => refuse(format!("function {:?} is added twice", two[0].name)),
        None => Ok(()),
    }
}

/// Where a function is among those that were prepared.
pub(crate) fn find(functions: &[Function], name: &str) -> Option<usize> {
    let found = functions.binary_search_by(|f| f.name.as_str().cmp(name));
    found.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value's own name for its type is the type's.
    #[test]
    fn every_value_has_its_type() {
        for (value, own) in [
            (Value::null(), Type::Null),
            (Value::from(true), Type::Boolean),
            (Value::from(1), Type::Number),
            (Value::from("a"), Type::String),
            (Value::from_bytes(vec![0xff]), Type::String),
            (Value::array(vec![]), Type::Array),
            (Value::object(vec![]), Type::Object),
            (Value::set(vec![]), Type::Set),
        ] {
            assert!(Type::Any.has(&value));
            for of in [
                Type::Null,
                Type::Boolean,
                Type::Number,
                Type::String,
                Type::Array,
                Type::Object,
                Type::Set,
            ] {
                assert_eq!(of.has(&value), of == own, "{value} {of:?}");
            }
        }
    }
}
