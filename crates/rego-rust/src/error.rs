//! The errors of loading and evaluation, with OPA's own error codes where OPA
//! has one.

use std::fmt;

/// A position in a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Location {
    /// The file name that was passed to [`Engine::load`](crate::Engine::load). It's
    /// `query` for a query, and empty if the error has no position.
    pub file: std::sync::Arc<str>,
    /// The line, starting at 1. It's 0 if the error has no position.
    pub row: u32,
    /// The column in bytes, starting at 1. It's 0 if the error has no position.
    pub col: u32,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.row, self.col)
    }
}

/// The code of a [`LoadError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadCode {
    /// `rego_parse_error`: the source isn't valid Rego.
    Parse,
    /// `rego_compile_error`: a compile-time check failed, for example because of
    /// an unused variable.
    Compile,
    /// `rego_type_error`: an expression has types that can never match, or calls
    /// a function that doesn't exist or takes other arguments.
    Type,
    /// `rego_unsafe_var_error`: a variable is never bound to a value.
    UnsafeVar,
    /// `rego_recursion_error`: a rule depends on itself.
    Recursion,
    /// `unsupported`: the policy uses a function or language feature that isn't
    /// supported, or that [`Host`](crate::Host) or a Cargo feature doesn't
    /// enable. The message names it.
    Unsupported,
    /// `policy_too_large`: the policy exceeds one of the
    /// [fixed limits](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#evaluation-limits),
    /// such as 16 MiB of source or 250 levels of nesting.
    TooLarge,
    /// `invalid_function`: a [`Function`](crate::Function) of the
    /// [`Host`](crate::Host) has a name that a policy can't call or that's already
    /// taken, or too many parameters, or the host has more than 1,000 functions.
    Function,
    /// `cancelled`: [`Options::cancel`](crate::Options::cancel) or
    /// [`Options::deadline`](crate::Options::deadline) ended
    /// [`Engine::query_with`](crate::Engine::query_with).
    Cancelled,
    /// `fips_module_unavailable`: the crate was built with the `fips` feature,
    /// and the OpenSSL FIPS module can't be used or isn't the default for SHA256,
    /// or another provider could be used instead of it. The message says which
    /// check failed. See [FIPS
    /// mode](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md).
    Fips,
}

impl LoadCode {
    /// Returns the code as a string, such as `rego_parse_error`. Codes that start
    /// with `rego_` are the same as OPA's.
    pub fn as_str(self) -> &'static str {
        match self {
            LoadCode::Parse => "rego_parse_error",
            LoadCode::Compile => "rego_compile_error",
            LoadCode::Type => "rego_type_error",
            LoadCode::UnsafeVar => "rego_unsafe_var_error",
            LoadCode::Recursion => "rego_recursion_error",
            LoadCode::Unsupported => "unsupported",
            LoadCode::TooLarge => "policy_too_large",
            LoadCode::Function => "invalid_function",
            LoadCode::Cancelled => "cancelled",
            LoadCode::Fips => "fips_module_unavailable",
        }
    }
}

/// The error returned when a policy or query fails to load.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadError {
    /// The error code.
    pub code: LoadCode,
    /// A description of the error. The wording can change in any release.
    pub message: String,
    /// The position of the error.
    pub location: Location,
}

/// The maximum bytes retained from a [`LoadError`] message before appending `...`.
/// Names and keys in the original message can be as long as the source.
const MOST_SHOWN: usize = 2000;

/// Shortens a text that is longer than `most` bytes, and adds `...`.
pub(crate) fn cut(mut text: String, most: usize) -> String {
    if text.len() > most {
        text.truncate(text.floor_char_boundary(most));
        text.push_str("...");
    }
    text
}

impl LoadError {
    pub(crate) fn new(
        code: LoadCode,
        location: &Location,
        message: impl Into<String>,
    ) -> LoadError {
        LoadError {
            code,
            message: cut(message.into(), MOST_SHOWN),
            location: location.clone(),
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}: {}",
            self.location,
            self.code.as_str(),
            self.message
        )
    }
}

impl std::error::Error for LoadError {}

/// The code of an [`EvalError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvalCode {
    /// `eval_conflict_error`: a complete rule, a function, or an object key has
    /// two different values, or a template string has more than one output.
    Conflict,
    /// `eval_type_error`: a built-in function got an argument of the wrong type.
    /// Strict mode only.
    Type,
    /// `eval_builtin_error`: a built-in or host function failed in strict mode,
    /// or a host function returned [`FunctionError::halt`](crate::FunctionError::halt)
    /// in either mode.
    Builtin,
    /// `budget_exceeded`: the evaluation exceeded
    /// [`Limits::steps`](crate::Limits::steps), or a request or time limit in
    /// [`Network`](crate::Network).
    Budget,
    /// `size_exceeded`: the evaluation exceeded
    /// [`Limits::size`](crate::Limits::size), or a value, key, or HTTP body
    /// exceeded its own limit.
    Size,
    /// `depth_exceeded`: the evaluation exceeded
    /// [`Limits::depth`](crate::Limits::depth), or a value is nested deeper than
    /// 1,000 levels.
    Depth,
    /// `cancelled`: [`Options::cancel`](crate::Options::cancel) or
    /// [`Options::deadline`](crate::Options::deadline) ended the evaluation.
    Cancelled,
    /// `engine_busy`: the [`Engine`](crate::Engine), or the caller's
    /// [`LongCalls`](crate::LongCalls), runs as many long calls or requests as it
    /// may at a time. See
    /// [Cancellation](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation).
    Busy,
    /// `data_conflict`: the data has a value at the path of a rule. OPA rejects
    /// the policy and data when it loads them.
    DataConflict,
    /// `wrong_engine`: another [`Engine`](crate::Engine) prepared the query.
    WrongEngine,
    /// `eval_internal_error`: a built-in function doesn't support the value or
    /// option that it's called with, such as a string that isn't UTF-8, or the
    /// evaluator has a bug.
    Internal,
    /// `fips_module_unavailable`: the OpenSSL FIPS module passed the checks when
    /// the policy was loaded, and later failed one of them or failed in an
    /// operation. For example, it may no longer be the default for SHA256. Only
    /// with the `fips` feature.
    Fips,
}

impl EvalCode {
    /// Returns the code as a string, such as `eval_conflict_error`. Codes that
    /// start with `eval_` are the same as OPA's.
    pub fn as_str(self) -> &'static str {
        match self {
            EvalCode::Conflict => "eval_conflict_error",
            EvalCode::Type => "eval_type_error",
            EvalCode::Builtin => "eval_builtin_error",
            EvalCode::Budget => "budget_exceeded",
            EvalCode::Size => "size_exceeded",
            EvalCode::Depth => "depth_exceeded",
            EvalCode::Cancelled => "cancelled",
            EvalCode::Busy => "engine_busy",
            EvalCode::DataConflict => "data_conflict",
            EvalCode::WrongEngine => "wrong_engine",
            EvalCode::Internal => "eval_internal_error",
            EvalCode::Fips => "fips_module_unavailable",
        }
    }
}

/// The error returned when an evaluation fails. Deny the request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvalError {
    /// The error code.
    pub code: EvalCode,
    /// A description of the error. The wording can change in any release.
    ///
    /// It can contain values from the data and input, so be careful where you log
    /// it.
    pub message: String,
    /// The position of the rule, call, or comprehension that failed. It's `None`
    /// if the error has no position, for example because the evaluation exceeded a
    /// limit.
    ///
    /// The file name is `query` if the position is in the query.
    pub location: Option<Location>,
}

/// An error during an evaluation. It has only the number of its position, which
/// keeps every `Result` small. [`Places`] has the positions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fault {
    pub code: EvalCode,
    at: At,
    pub message: String,
}

impl Fault {
    pub fn new(code: EvalCode, message: impl Into<String>) -> Fault {
        Fault {
            code,
            at: NOWHERE,
            message: message.into(),
        }
    }

    /// Sets the position of a conflict, type, built-in, or internal error, unless the
    /// error already has one. Other errors get none. For example, the position where a
    /// limit is reached says little about what used it up.
    #[cold]
    pub fn at(mut self, at: At) -> Fault {
        let placed = matches!(
            self.code,
            EvalCode::Conflict | EvalCode::Type | EvalCode::Builtin | EvalCode::Internal
        );
        if placed && self.at == NOWHERE {
            self.at = at;
        }
        self
    }

    /// Returns the error for the caller, with its position.
    pub fn placed(self, policy: &Places, query: &Places) -> EvalError {
        let location = policy.get(self.at).or_else(|| query.get(self.at)).cloned();
        EvalError {
            code: self.code,
            message: self.message,
            location,
        }
    }
}

impl From<Fault> for EvalError {
    fn from(fault: Fault) -> EvalError {
        fault.placed(&Places::default(), &Places::default())
    }
}

/// The number of a position in a policy or a query.
pub(crate) type At = u32;

/// The number for an error without a position.
pub(crate) const NOWHERE: At = At::MAX;

/// Source positions for evaluation errors and input path analysis. The plan
/// stores only their numbers. Callers look up the full positions when needed.
#[derive(Debug, Default)]
pub(crate) struct Places {
    /// The number of the first position. The numbers of a query continue those
    /// of its policy.
    first: At,
    all: Vec<Location>,
}

impl Places {
    /// Returns an empty list whose numbers continue this one's.
    pub fn after(&self) -> Places {
        Places {
            first: self.next(),
            all: Vec::new(),
        }
    }

    fn next(&self) -> At {
        let count = At::try_from(self.all.len()).unwrap_or(NOWHERE);
        self.first.saturating_add(count)
    }

    pub fn add(&mut self, location: &Location) -> At {
        let next = self.next();
        if next != NOWHERE {
            self.all.push(location.clone());
        }
        next
    }

    pub fn get(&self, at: At) -> Option<&Location> {
        self.all.get(at.checked_sub(self.first)? as usize)
    }
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for EvalError {}

/// The code of a [`ParseError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseCode {
    /// `invalid_document`: the text isn't valid JSON or YAML, or it has a value
    /// that Rego can't represent, such as a number out of range.
    Invalid,
    /// `depth_exceeded`: the document is nested deeper than 1,000 levels in JSON
    /// or 200 levels in YAML.
    Depth,
    /// `size_exceeded`: the values of a YAML document would take more than 1 GiB,
    /// or a number's exponent is too large.
    Size,
}

impl ParseCode {
    /// Returns the code as a string, such as `invalid_document`.
    pub fn as_str(self) -> &'static str {
        match self {
            ParseCode::Invalid => "invalid_document",
            ParseCode::Depth => "depth_exceeded",
            ParseCode::Size => "size_exceeded",
        }
    }
}

/// The error returned when a JSON or YAML document fails to parse.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseError {
    /// The error code.
    pub code: ParseCode,
    /// A description of the error. The wording can change in any release.
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ParseError {}

/// The code of a [`ChangeError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeCode {
    /// `storage_not_found_error`: there is no value at the path.
    NotFound,
    /// `storage_write_conflict_error`: a parent in the path isn't an object.
    Conflict,
    /// `storage_invalid_patch_error`: the change isn't valid, for example because
    /// it removes the root or uses an unsupported patch operation.
    InvalidPatch,
    /// `depth_exceeded`: the result would be nested deeper than 1,000 levels, or
    /// the path has more than 1,000 keys.
    Depth,
    /// `size_exceeded`: the patch has more than 100,000 operations, or copies,
    /// moves, or checks more than 100,000,000 members of arrays and objects. Each
    /// key of a path counts as 32 members.
    Size,
}

impl ChangeCode {
    /// Returns the code as a string, such as `storage_not_found_error`. Codes that
    /// start with `storage_` are the same as OPA's.
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeCode::NotFound => "storage_not_found_error",
            ChangeCode::Conflict => "storage_write_conflict_error",
            ChangeCode::InvalidPatch => "storage_invalid_patch_error",
            ChangeCode::Depth => "depth_exceeded",
            ChangeCode::Size => "size_exceeded",
        }
    }
}

/// The error returned when a value can't be changed. The value is then the same as
/// before.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChangeError {
    /// The error code.
    pub code: ChangeCode,
    /// A description of the error. The wording can change in any release.
    ///
    /// It can contain the first 200 characters of the path.
    pub message: String,
}

impl ChangeError {
    pub(crate) fn new(code: ChangeCode, message: impl Into<String>) -> ChangeError {
        ChangeError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ChangeError {}
