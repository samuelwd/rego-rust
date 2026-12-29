//! [Rego v1](https://www.openpolicyagent.org/docs/policy-language) policy
//! engine, compatible with [Open Policy Agent](https://www.openpolicyagent.org/)
//! (OPA) 1.22.2.
//!
//! Use it from your Rust code to evaluate OPA policies without running an OPA
//! server.
//!
//! ```
//! use rego_rust::{Engine, Options, json};
//!
//! let policy = r#"
//!     package example
//!     default allow := false
//!     allow if "admin" in input.roles
//! "#;
//! let engine = Engine::load(&[("example.rego", policy)])?;
//! let query = engine.query("data.example.allow = x")?;
//!
//! let data = json::parse("{}")?;
//! let input = json::parse(r#"{"roles": ["admin"]}"#)?;
//! let results = engine.eval(&query, &data, Some(&input), &Options::default())?;
//!
//! // Only `true` allows the request. No result means no.
//! let allowed = results.first().and_then(|r| r["x"].as_bool()) == Some(true);
//! assert!(allowed);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! An undefined result is an empty list, not an error. Compare with
//! `Some(true)`, as above, so that undefined and non-boolean values deny. Deny
//! on every [`EvalError`] too.
//!
//! To serialize results from a policy that you don't trust, use
//! [`json::to_json_within`], which limits the length of the text.
//!
//! # Unsupported policies
//!
//! [`Engine::load`] returns [`LoadCode::Unsupported`] if a policy uses a
//! built-in function or language feature that isn't supported. The message names
//! it.
//!
//! Policies and queries are type checked, as with `opa check`. An expression that
//! can never succeed, such as `count(1)`, returns [`LoadCode::Type`]. `input`
//! and `data` can have any type, so a misspelled key of `input` isn't an error.
//! For the policies that only one of the two rejects, see
//! [Differences from OPA](https://github.com/samuelwd/rego-rust/blob/main/docs/differences.md).
//!
//! # serde_json
//!
//! This crate enables `serde_json/arbitrary_precision`, which applies to your
//! whole build and changes how `serde_json` compares, serializes, and
//! deserializes numbers. See
//! [serde_json compatibility](https://github.com/samuelwd/rego-rust#serde_json-compatibility).

#![warn(missing_docs)]

mod ast;
mod buffer;
mod builtins;
mod error;
mod eval;
mod function;
mod host;
mod index;
mod ir;
pub mod json;
mod lexer;
mod lookup;
mod lower;
mod number;
mod parser;
mod plan;
mod program;
mod resolve;
mod runes;
mod stack;
mod stop;
mod types;
mod value;
mod yaml;

pub use error::{
    ChangeCode, ChangeError, EvalCode, EvalError, LoadCode, LoadError, Location, ParseCode,
    ParseError,
};
pub use function::{Function, FunctionError, Type};
pub use host::{Host, Network, PrintHook};
pub use number::Number;
pub use stop::{Cancel, LongCalls};
pub use value::{Entries, Value, ValueRef};
pub use yaml::parse as parse_yaml;

use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;

/// Returns the path of a policy module's package, without the `data` that all
/// packages are below.
///
/// It reads the text as [`Engine::load`] does, up to the end of the package, so
/// that a host can check which package a module adds rules to. `name` is the file
/// name in an error.
///
/// # Errors
///
/// Returns [`LoadCode::Parse`] if the module doesn't start with a valid package, or
/// has a part that isn't Rego, such as an unterminated string. [`Engine::load`]
/// rejects such a module too, but can also reject a module that this function
/// accepts.
///
/// # Examples
///
/// ```
/// let path = rego_rust::package_path("a.rego", r#"package app["authz"].v1"#)?;
/// assert_eq!(path, ["app", "authz", "v1"]);
/// // `data` in a package is a name like any other.
/// assert_eq!(rego_rust::package_path("b.rego", "package data.app")?, ["data", "app"]);
/// # Ok::<(), rego_rust::LoadError>(())
/// ```
pub fn package_path(name: &str, text: &str) -> Result<Vec<String>, LoadError> {
    let path = parser::package(name, text)?;
    let names = path.iter().filter_map(Value::as_str);
    Ok(names.map(str::to_owned).collect())
}

/// Limits on one evaluation.
///
/// [`Engine::eval`] returns an error if the evaluation exceeds one of them. See
/// [Evaluation limits](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#evaluation-limits)
/// for how steps and size are counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Maximum number of steps. Exceeding it returns [`EvalCode::Budget`].
    ///
    /// An iteration counts one step for each value. A built-in function counts
    /// more for larger arguments. Defaults to 100,000,000.
    pub steps: u64,
    /// Maximum total size of the values that the evaluation creates, as an
    /// estimate in bytes. Exceeding it returns [`EvalCode::Size`].
    ///
    /// Defaults to 268,435,456 (256 MiB).
    pub size: u64,
    /// Maximum depth of nested rule and function evaluations. Exceeding it
    /// returns [`EvalCode::Depth`].
    ///
    /// Defaults to 1,000.
    pub depth: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            steps: 100_000_000,
            size: 256 * 1024 * 1024,
            depth: 1000,
        }
    }
}

impl Limits {
    /// Sets [`Limits::steps`].
    #[must_use]
    pub fn with_steps(mut self, steps: u64) -> Limits {
        self.steps = steps;
        self
    }

    /// Sets [`Limits::size`].
    #[must_use]
    pub fn with_size(mut self, size: u64) -> Limits {
        self.size = size;
        self
    }

    /// Sets [`Limits::depth`].
    #[must_use]
    pub fn with_depth(mut self, depth: u32) -> Limits {
        self.depth = depth;
        self
    }
}

/// Options for one evaluation.
///
/// # Examples
///
/// ```
/// use rego_rust::{Limits, Options};
///
/// let options = Options::default()
///     .with_strict(true)
///     .with_limits(Limits::default().with_steps(1_000_000));
/// assert_eq!(options.limits.steps, 1_000_000);
/// ```
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Options {
    /// The limits on steps, size, and depth.
    pub limits: Limits,
    /// Whether an error in a built-in function ends the evaluation, like OPA's
    /// `--strict-builtin-errors`.
    ///
    /// Defaults to `false`: the call is undefined, and the evaluation continues.
    pub strict: bool,
    /// The time that `time.now_ns` returns, in nanoseconds since January 1,
    /// 1970 UTC. Defaults to `None`, which uses the system clock.
    pub now_ns: Option<i64>,
    /// Lets another thread cancel the evaluation, which then returns
    /// [`EvalCode::Cancelled`]. Defaults to `None`.
    pub cancel: Option<Cancel>,
    /// The time at which the evaluation returns [`EvalCode::Cancelled`] if it
    /// hasn't ended. Defaults to `None`.
    ///
    /// It isn't exact. See
    /// [Cancellation](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation).
    pub deadline: Option<Instant>,
    /// Limits the long calls of the caller that the evaluation is for. Defaults to
    /// `None`: only the limits of the [`Engine`] apply.
    ///
    /// It counts only calls that can be abandoned, so it has no effect without
    /// `cancel` or `deadline`, except on lookups.
    pub long_calls: Option<LongCalls>,
    /// Disables lookups in loops, so that tests can compare the results. The
    /// results, errors, and steps are the same.
    #[cfg(feature = "unstable")]
    pub plain: bool,
    /// Disables the [`EvalCode::DataConflict`] check, for OPA's compliance
    /// tests. OPA's own test runner doesn't make this check, but its server and
    /// `opa eval` do. The data can then override a rule.
    #[cfg(feature = "unstable")]
    pub data_over_rules: bool,
}

impl Options {
    /// Sets [`Options::limits`].
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Options {
        self.limits = limits;
        self
    }

    /// Sets [`Options::strict`].
    #[must_use]
    pub fn with_strict(mut self, strict: bool) -> Options {
        self.strict = strict;
        self
    }

    /// Sets [`Options::now_ns`], in nanoseconds since January 1, 1970 UTC.
    #[must_use]
    pub fn with_now_ns(mut self, now_ns: i64) -> Options {
        self.now_ns = Some(now_ns);
        self
    }

    /// Sets [`Options::cancel`]. Keep a clone to cancel the evaluation with.
    #[must_use]
    pub fn with_cancel(mut self, cancel: Cancel) -> Options {
        self.cancel = Some(cancel);
        self
    }

    /// Sets [`Options::deadline`].
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::Options;
    /// use std::time::{Duration, Instant};
    ///
    /// let options = Options::default().with_deadline(Instant::now() + Duration::from_millis(50));
    /// ```
    #[must_use]
    pub fn with_deadline(mut self, deadline: Instant) -> Options {
        self.deadline = Some(deadline);
        self
    }

    /// Sets [`Options::long_calls`].
    #[must_use]
    pub fn with_long_calls(mut self, long_calls: LongCalls) -> Options {
        self.long_calls = Some(long_calls);
        self
    }

    /// Sets [`Options::plain`].
    #[cfg(feature = "unstable")]
    #[must_use]
    pub fn with_plain(mut self, plain: bool) -> Options {
        self.plain = plain;
        self
    }

    /// Sets [`Options::data_over_rules`].
    #[cfg(feature = "unstable")]
    #[must_use]
    pub fn with_data_over_rules(mut self, data_over_rules: bool) -> Options {
        self.data_over_rules = data_over_rules;
        self
    }

    fn lets_data_over_rules(&self) -> bool {
        #[cfg(feature = "unstable")]
        return self.data_over_rules;
        #[cfg(not(feature = "unstable"))]
        false
    }

    fn is_plain(&self) -> bool {
        #[cfg(feature = "unstable")]
        return self.plain;
        #[cfg(not(feature = "unstable"))]
        false
    }
}

/// Returns the name and number of arguments of every built-in function.
#[cfg(feature = "unstable")]
pub fn builtins() -> Vec<(&'static str, usize)> {
    builtins::all().map(|b| (b.name, b.arity)).collect()
}

/// One result of a query: the values of its variables, by name.
pub type Bindings = BTreeMap<String, Value>;

/// A set of loaded policies.
///
/// An `Engine` holds no data or input. Threads can share one.
pub struct Engine {
    program: program::Program,
}

/// A query prepared by [`Engine::query`].
///
/// It works only with the [`Engine`] that prepared it. Any other returns
/// [`EvalCode::WrongEngine`].
pub struct Query {
    query: program::Query,
}

// Neither says what is in the policy, which may hold data of its own.
impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Query").finish_non_exhaustive()
    }
}

impl Engine {
    /// Loads policy modules, each given as a file name and its source.
    ///
    /// A policy that calls `http.send`, `net.lookup_ip_addr`, or `opa.runtime`
    /// fails to load. To allow them, use [`Engine::load_with_host`].
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] if a module doesn't parse or compile, has an
    /// expression whose types can't match, uses an unsupported function or
    /// feature, or exceeds a fixed limit. The source of all modules together can
    /// have up to 16 MiB. [`LoadCode`] lists the codes.
    pub fn load(modules: &[(&str, &str)]) -> Result<Engine, LoadError> {
        Engine::load_with_host(modules, Host::default())
    }

    /// Loads policy modules that can use the network, `opa.runtime`, or custom
    /// functions, as configured in `host`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Engine::load`].
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::{Engine, Host, json};
    ///
    /// let host = Host::default().with_runtime(json::parse(r#"{"env": {"STAGE": "test"}}"#)?);
    /// let policy = r#"
    ///     package example
    ///     stage := opa.runtime().env.STAGE
    /// "#;
    /// assert!(Engine::load(&[("example.rego", policy)]).is_err());
    /// assert!(Engine::load_with_host(&[("example.rego", policy)], host).is_ok());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn load_with_host(modules: &[(&str, &str)], host: Host) -> Result<Engine, LoadError> {
        Ok(Engine {
            program: program::Program::load(modules, true, host)?,
        })
    }

    /// Loads policy modules without the rule index, so that tests can compare
    /// the results.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Engine::load`].
    #[cfg(feature = "unstable")]
    pub fn load_unindexed(modules: &[(&str, &str)]) -> Result<Engine, LoadError> {
        Ok(Engine {
            program: program::Program::load(modules, false, Host::default())?,
        })
    }

    /// Does the same as [`Engine::load_unindexed`], with a `Host`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Engine::load`].
    #[cfg(feature = "unstable")]
    pub fn load_unindexed_with_host(
        modules: &[(&str, &str)],
        host: Host,
    ) -> Result<Engine, LoadError> {
        Ok(Engine {
            program: program::Program::load(modules, false, host)?,
        })
    }

    /// Returns a description of each rule index, for tests.
    #[cfg(feature = "unstable")]
    pub fn indexes(&self) -> Vec<String> {
        self.program.indexes()
    }

    /// Prepares a query, such as `data.example.allow = x`.
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] for the same reasons as [`Engine::load`].
    pub fn query(&self, text: &str) -> Result<Query, LoadError> {
        self.query_with(text, &Options::default())
    }

    /// Does the same as [`Engine::query`], and ends when
    /// [`Options::cancel`] or [`Options::deadline`] says so. It ignores the other
    /// options.
    ///
    /// Use it for a query that a client sends. Preparing a long one can take
    /// seconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use rego_rust::{Engine, LoadCode, Options, Value};
    /// use std::time::{Duration, Instant};
    ///
    /// let engine = Engine::load(&[("example.rego", "package example\nallow := true")])?;
    /// let options = Options::default().with_deadline(Instant::now() + Duration::from_secs(60));
    /// let query = engine.query_with("data.example.allow = x", &options)?;
    /// let results = engine.eval(&query, &Value::null(), None, &options)?;
    /// assert_eq!(results.len(), 1);
    ///
    /// let passed = Options::default().with_deadline(Instant::now());
    /// let error = engine.query_with("data.example.allow = x", &passed).unwrap_err();
    /// assert_eq!(error.code, LoadCode::Cancelled);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] for the same reasons as [`Engine::load`], and with
    /// [`LoadCode::Cancelled`] if it was cancelled or the deadline has passed.
    pub fn query_with(&self, text: &str, options: &Options) -> Result<Query, LoadError> {
        let stop = stop::Stop::of(options);
        Ok(Query {
            query: self.program.query(text, &stop)?,
        })
    }

    /// Evaluates a query against `data` and `input`.
    ///
    /// Returns one [`Bindings`] for each solution, or an empty list if the query
    /// is undefined. If `input` is `None`, `input` is undefined in the policy,
    /// which isn't the same as `null`.
    ///
    /// # Errors
    ///
    /// Returns an [`EvalError`] if:
    ///
    /// - Rules conflict ([`EvalCode::Conflict`])
    /// - `data` has a value at the path of a rule ([`EvalCode::DataConflict`])
    /// - The evaluation exceeds a limit ([`EvalCode::Budget`], [`EvalCode::Size`],
    ///   or [`EvalCode::Depth`])
    /// - [`Options::cancel`] or [`Options::deadline`] ended the evaluation
    ///   ([`EvalCode::Cancelled`])
    /// - Another `Engine` prepared the query ([`EvalCode::WrongEngine`])
    /// - A built-in function fails in strict mode ([`EvalCode::Type`] or
    ///   [`EvalCode::Builtin`])
    /// - A built-in function doesn't support the value that it's called with
    ///   ([`EvalCode::Internal`])
    pub fn eval(
        &self,
        query: &Query,
        data: &Value,
        input: Option<&Value>,
        options: &Options,
    ) -> Result<Vec<Bindings>, EvalError> {
        let result = eval::run(&self.program, &query.query, data, input, options);
        result.map_err(|fault| fault.placed(&self.program.places, &query.query.places))
    }
}
