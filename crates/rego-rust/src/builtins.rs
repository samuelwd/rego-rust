//! The built-in functions, from the table in OPA's `capabilities.json`.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins>
//!
//! A call that fails is undefined, or ends the evaluation in strict mode. A call that
//! exceeds a limit, or whose result this engine can't compute, always ends the
//! evaluation. If a policy calls a function that this engine doesn't support, the load
//! fails with an error that names the function.

mod collections;
mod glob;
mod globs;
// Some features use only a part of this module.
#[cfg_attr(
    not(all(feature = "json-schema", feature = "network")),
    allow(dead_code)
)]
mod gourl;
mod graph;
mod jsons;
pub(crate) mod kept;
mod net;
mod numbers;
mod order;
mod primitives;
pub(crate) mod raw;
pub(crate) mod regexes;
pub mod rego;
mod sprintf;
mod strings;
mod template;
mod time;
mod units;
mod uri;

use crate::buffer::Buffer;
use crate::error::{EvalCode, Fault, LoadError};
use crate::host::Host;
use crate::number::{Digits, Number};
use crate::stop::{Places, Stop};
use crate::value::{Repr, Value};
use crate::{Limits, Options};
#[cfg(any(feature = "graphql", feature = "json-schema"))]
use kept::Exact;
use kept::Kept;
use std::collections::HashMap;
use std::num::NonZero;
use std::sync::{Arc, LazyLock};

/// Why a call returns no value.
#[derive(Debug)]
pub enum Failure {
    /// An argument of the wrong type.
    Type(String),
    /// Any other error, such as an invalid argument or a result that is out of range.
    Failed(String),
    /// The call is undefined, and this isn't an error even in strict mode.
    Nothing,
    /// The evaluation ends, whether or not it's strict.
    Limit(Fault),
}

impl From<Fault> for Failure {
    fn from(error: Fault) -> Failure {
        Failure::Limit(error)
    }
}

pub type Out = Result<Value, Failure>;

#[derive(Debug)]
pub struct Builtin {
    pub name: &'static str,
    pub arity: usize,
    pub run: Run,
    /// The function that runs instead of `run` if the arguments contain a string that
    /// isn't UTF-8. Without one, the evaluation ends.
    pub raw: Option<Run>,
}

impl Builtin {
    /// Returns the function for arguments with a string that isn't UTF-8.
    #[cold]
    pub fn for_raw(&self) -> Result<Run, Fault> {
        self.raw.ok_or_else(|| raw::unread(self.name))
    }
}

pub type Run = fn(&mut Context, &[Value]) -> Out;

/// What an engine shares between evaluations, such as compiled patterns and schemas.
#[derive(Default)]
pub struct Cache {
    pub host: Host,
    regexes: Kept<regexes::Key, regexes::Pattern>,
    #[cfg(feature = "json-schema")]
    schemas: Kept<Exact, Arc<jsonschema::Schema>>,
    /// Buffers of finished schema searches, for reuse by later ones.
    #[cfg(feature = "json-schema")]
    searchers: jsonschema::Taken,
    #[cfg(feature = "graphql")]
    graphql: Kept<Exact, Arc<graphql::Schema>>,
    #[cfg(feature = "network")]
    responses: network::Kept,
    #[cfg(feature = "network")]
    look_ups: Arc<Places>,
    #[cfg(feature = "network")]
    requests: Arc<Places>,
    /// The long calls of evaluations that can be stopped.
    apart: Arc<Places>,
}

impl Cache {
    pub fn new(host: Host) -> Cache {
        Cache {
            host,
            ..Cache::default()
        }
    }
}

/// The number of steps between two checks of whether to stop an evaluation. They take
/// at most 10 ms, and usually far less.
const TURN: u64 = 10_000;

/// If an evaluation can be stopped, a call that can't be interrupted runs on its own
/// thread when it needs more steps than this. This many steps take up to 50 ms.
const LONG: u64 = 50_000;

/// The limit on such calls that run at the same time for one engine, including those
/// whose evaluation has already ended. The first number is the limit per processor, and
/// the second is the minimum for the engine.
const APART: (usize, usize) = (4, 16);

fn most_apart() -> usize {
    static MOST: LazyLock<usize> = LazyLock::new(|| {
        let processors = std::thread::available_parallelism().map_or(1, NonZero::get);
        APART.1.max(processors.saturating_mul(APART.0))
    });
    *MOST
}

/// The memory that a result kept for one evaluation takes in addition to its key.
const KEPT: u64 = 160;

/// The state that built-in functions share during one evaluation: its budget, the time,
/// and results that must stay the same until it ends.
pub struct Context {
    /// The steps that are left. If the evaluation can be stopped, this contains only
    /// the steps until the next check, and `Watched::kept` contains the rest.
    steps: u64,
    /// `None` for most evaluations, so that they have no extra cost.
    watched: Option<Box<Watched>>,
    size: u64,
    now_ns: Option<i64>,
    /// The results of `rand.intn` and `uuid.rfc4122`, by their arguments.
    drawn: HashMap<Value, Value>,
    cache: Arc<Cache>,
    /// Created by the first request, because most evaluations make none.
    #[cfg(feature = "network")]
    used: Option<Box<network::Used>>,
}

/// What can stop an evaluation, and when to check it next.
struct Watched {
    stop: Stop,
    /// The steps left after the next check.
    kept: u64,
    /// The work since the last check for which no steps were counted at the time.
    worked: u64,
}

impl Watched {
    /// Leaves in `steps` only the steps until the first check.
    #[cold]
    fn new(options: &Options, steps: &mut u64) -> Box<Watched> {
        let first = TURN.min(*steps);
        let kept = std::mem::replace(steps, first) - first;
        Box::new(Watched {
            stop: Stop::of(options),
            kept,
            worked: 0,
        })
    }

    fn pulse(&mut self, work: u64) -> Result<(), Fault> {
        self.worked = self.worked.saturating_add(work);
        if self.worked > TURN {
            self.worked = 0;
            return self.stop.check();
        }
        Ok(())
    }
}

impl Context {
    #[inline]
    pub fn new(options: &Options, cache: Arc<Cache>) -> Context {
        let mut steps = options.limits.steps;
        let is_watched =
            options.cancel.is_some() || options.deadline.is_some() || options.long_calls.is_some();
        let watched = is_watched.then(|| Watched::new(options, &mut steps));
        Context {
            steps,
            watched,
            size: options.limits.size,
            now_ns: options.now_ns,
            drawn: HashMap::new(),
            #[cfg(feature = "network")]
            used: None,
            cache,
        }
    }

    #[cfg(feature = "network")]
    fn used(&mut self) -> &mut network::Used {
        let new = || {
            let cache = &self.cache;
            let places = (cache.look_ups.clone(), cache.requests.clone());
            let stop = self.watched.as_ref().map(|watched| watched.stop.clone());
            Box::new(network::Used::new(places, stop.unwrap_or_default()))
        };
        self.used.get_or_insert_with(new)
    }

    /// Counts steps, and ends the evaluation if not enough are left.
    #[inline]
    pub fn tick(&mut self, steps: u64) -> Result<(), Fault> {
        match self.steps.checked_sub(steps) {
            Some(left) => {
                self.steps = left;
                Ok(())
            }
            None => self.next_turn(steps),
        }
    }

    /// Checks whether to stop, and takes further steps from `Watched::kept`.
    #[cold]
    fn next_turn(&mut self, steps: u64) -> Result<(), Fault> {
        if let Some(watched) = &mut self.watched {
            watched.stop.check()?;
            watched.worked = 0;
        }
        let left = self.left().checked_sub(steps);
        self.leave(left.unwrap_or_default());
        match left {
            Some(_) => Ok(()),
            None => Err(Fault::new(
                EvalCode::Budget,
                "the evaluation took too many steps",
            )),
        }
    }

    /// Sets the number of steps that are left.
    fn leave(&mut self, steps: u64) {
        self.steps = steps;
        if let Some(watched) = &mut self.watched {
            self.steps = steps.min(TURN);
            watched.kept = steps - self.steps;
        }
    }

    /// Returns all steps that are left.
    fn left(&self) -> u64 {
        self.steps + self.watched.as_ref().map_or(0, |watched| watched.kept)
    }

    /// Checks whether to stop once enough work was done since the last check. `work` is
    /// measured in steps, which must have been counted before the work began. Long
    /// operations call this function.
    #[inline]
    pub fn pulse(&mut self, work: u64) -> Result<(), Fault> {
        match &mut self.watched {
            Some(watched) => watched.pulse(work),
            None => Ok(()),
        }
    }

    /// Returns whether a call with this many steps, which can't be interrupted, must
    /// run through `apart`.
    pub fn is_apart(&self, steps: u64) -> bool {
        self.is_watched() && steps > LONG
    }

    /// Runs a call on its own thread. If the evaluation is stopped, it ends without
    /// waiting for the call. `bytes` estimates the most memory that the call can take,
    /// including the copies that `run` owns.
    #[cold]
    pub fn apart<T: Send + 'static>(
        &self,
        bytes: u64,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Fault> {
        self.cache
            .apart
            .apart(most_apart(), bytes, self.stop(), run)
    }

    /// Estimates the memory of the values that a call creates from a text or list of
    /// `bytes` bytes. This is `each` times `bytes`, but at most twice the remaining
    /// size limit.
    pub fn made_from(&self, bytes: usize, each: u64) -> u64 {
        (bytes as u64)
            .saturating_mul(each)
            .min(self.size.saturating_mul(2))
    }

    /// Like `apart`, for a call that counts steps and size while it runs.
    pub fn apart_with<T: Send + 'static>(
        &mut self,
        bytes: u64,
        run: impl FnOnce(&mut Context) -> T + Send + 'static,
    ) -> Result<T, Fault> {
        let options = Options {
            limits: Limits::default()
                .with_steps(self.left())
                .with_size(self.size),
            now_ns: self.now_ns,
            cancel: self.stop().cancel.clone(),
            deadline: self.stop().deadline,
            long_calls: self.stop().calls.clone(),
            ..Options::default()
        };
        let cache = self.cache.clone();
        let (made, steps, size) = self.apart(bytes, move || {
            let mut context = Context::new(&options, cache);
            let made = run(&mut context);
            (made, context.left(), context.size)
        })?;
        self.leave(steps);
        self.size = size;
        Ok(made)
    }

    /// Returns whether the evaluation can be stopped.
    #[inline]
    pub fn is_watched(&self) -> bool {
        self.watched.is_some()
    }

    /// Returns what can stop the evaluation, for code that can't access this context
    /// while it runs.
    pub fn stop(&self) -> &Stop {
        const NOTHING: &Stop = &Stop {
            cancel: None,
            deadline: None,
            calls: None,
        };
        self.watched
            .as_ref()
            .map_or(NOTHING, |watched| &watched.stop)
    }

    /// Checks now whether to stop.
    #[inline]
    pub fn check(&self) -> Result<(), Fault> {
        match &self.watched {
            Some(watched) => watched.stop.check(),
            None => Ok(()),
        }
    }

    /// Counts steps for the texts and lists inside the arguments. The steps already
    /// counted for the call cover only the number of members of each argument.
    pub fn within(&mut self, args: &[Value]) -> Result<(), Fault> {
        let size = args.iter().map(Value::size);
        self.tick(size.fold(0, u64::saturating_add) / 16)
    }

    /// Counts the size of a value before it's created.
    #[inline]
    pub fn grow(&mut self, size: u64) -> Result<(), Fault> {
        match self.size.checked_sub(size) {
            Some(left) => {
                self.size = left;
                Ok(())
            }
            None => Err(Fault::new(EvalCode::Size, "the values made are too large")),
        }
    }

    /// Fails if a value of this size would exceed the limit. The size isn't counted
    /// here, because the evaluator counts it once the value exists.
    pub fn room(&self, size: usize) -> Result<(), Fault> {
        if size as u64 > self.size {
            return Err(Fault::new(EvalCode::Size, "the values made are too large"));
        }
        Ok(())
    }

    /// Returns a buffer for a text, which may use all of the remaining size.
    pub fn buffer(&self) -> Buffer {
        self.buffer_within(self.size)
    }

    /// Like `buffer`, with a limit of `most` bytes.
    pub fn buffer_within(&self, most: u64) -> Buffer {
        Buffer::watched(most, self.stop())
    }
}

fn wrong(at: usize, wanted: &str, got: &Value) -> Failure {
    let got = got.type_name();
    Failure::Type(format!("operand {} must be {wanted} but got {got}", at + 1))
}

fn failed<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Failed(message.into()))
}

fn text(args: &[Value], at: usize) -> Result<&str, Failure> {
    args[at]
        .as_str()
        .ok_or_else(|| wrong(at, "string", &args[at]))
}

fn number(args: &[Value], at: usize) -> Result<&Number, Failure> {
    match &args[at] {
        Value(Repr::Number(n)) => Ok(n),
        other => Err(wrong(at, "number", other)),
    }
}

/// Returns an argument that must be a whole number of at most 64 bits.
fn whole(args: &[Value], at: usize) -> Result<i64, Failure> {
    let n = number(args, at)?;
    // As in OPA (`util.Atoi64`), the notation matters: `2.0` is a whole number, but
    // `1e3` and texts of more than 19 characters without the sign aren't.
    let written = n.to_i64().filter(|_| match n {
        Number(Digits::Int(_)) => true,
        Number(Digits::Big(_)) => {
            let text = n.to_string();
            text.strip_prefix('-').unwrap_or(&text).len() <= 19 && !text.contains(['e', 'E'])
        }
    });
    written.ok_or_else(|| {
        let message = format!(
            "operand {} must be integer number but got floating-point number",
            at + 1
        );
        Failure::Type(message)
    })
}

fn array(args: &[Value], at: usize) -> Result<&[Value], Failure> {
    match &args[at] {
        Value(Repr::Array(_)) => Ok(args[at].items().unwrap_or_default()),
        other => Err(wrong(at, "array", other)),
    }
}

fn set(args: &[Value], at: usize) -> Result<&[Value], Failure> {
    match &args[at] {
        Value(Repr::Set(_)) => Ok(args[at].items().unwrap_or_default()),
        other => Err(wrong(at, "set", other)),
    }
}

/// Returns the members of an array or a set.
fn list(args: &[Value], at: usize) -> Result<&[Value], Failure> {
    args[at]
        .items()
        .ok_or_else(|| wrong(at, "one of {array, set}", &args[at]))
}

fn object(args: &[Value], at: usize) -> Result<&[(Value, Value)], Failure> {
    args[at]
        .pairs()
        .ok_or_else(|| wrong(at, "object", &args[at]))
}

/// Returns the strings in an array or a set.
fn texts(args: &[Value], at: usize) -> Result<Vec<&str>, Failure> {
    list(args, at)?
        .iter()
        .map(|item| {
            item.as_str().ok_or_else(|| {
                let (all, one) = (args[at].type_name(), item.type_name());
                let message = format!(
                    "operand {} must be {all} of strings but got {all} containing {one}",
                    at + 1
                );
                Failure::Type(message)
            })
        })
        .collect()
}

fn computed(number: Option<Number>) -> Out {
    number
        .map(Value::from)
        .ok_or_else(|| Failure::Failed("the result is out of range".into()))
}

macro_rules! table {
    ($($name:literal $arity:literal $run:path $(, raw $raw:path)?;)*) => {
        &[$(Builtin {
            name: $name,
            arity: $arity,
            run: $run,
            raw: [$(Some($raw as crate::builtins::Run),)? None][0],
        }),*]
    };
}

// These modules use the macro, so they must come after it.
#[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
mod crypto;
mod encoding;
#[cfg(feature = "graphql")]
mod graphql;
#[cfg(feature = "json-schema")]
mod jsonschema;
#[cfg(feature = "network")]
mod network;

/// The tables of functions that depend on a feature of the crate.
static MORE: &[&[Builtin]] = &[
    #[cfg(any(feature = "digests", feature = "fips", feature = "fips-aws-lc"))]
    encoding::DIGESTS,
    #[cfg(all(
        feature = "digests",
        not(any(feature = "fips", feature = "fips-aws-lc"))
    ))]
    encoding::MD5,
    #[cfg(any(feature = "crypto", feature = "fips", feature = "fips-aws-lc"))]
    crypto::TABLE,
    #[cfg(feature = "graphql")]
    graphql::TABLE,
    #[cfg(feature = "json-schema")]
    jsonschema::TABLE,
    #[cfg(feature = "network")]
    network::TABLE,
];

static TABLE: &[Builtin] = table! {
    // The evaluator handles comparisons itself, but a `with` can name these functions.
    "equal" 2 collections::equal, raw collections::equal;
    "neq" 2 collections::neq, raw collections::neq;
    "lt" 2 collections::lt, raw collections::lt;
    "lte" 2 collections::lte, raw collections::lte;
    "gt" 2 collections::gt, raw collections::gt;
    "gte" 2 collections::gte, raw collections::gte;
    "plus" 2 numbers::plus, raw numbers::plus;
    "minus" 2 numbers::minus, raw numbers::minus;
    "mul" 2 numbers::mul, raw numbers::mul;
    "div" 2 numbers::div, raw numbers::div;
    "rem" 2 numbers::rem, raw numbers::rem;
    "abs" 1 numbers::abs, raw numbers::abs;
    "ceil" 1 numbers::ceil, raw numbers::ceil;
    "floor" 1 numbers::floor, raw numbers::floor;
    "round" 1 numbers::round, raw numbers::round;
    "bits.and" 2 numbers::bits_and, raw numbers::bits_and;
    "bits.or" 2 numbers::bits_or, raw numbers::bits_or;
    "bits.xor" 2 numbers::bits_xor, raw numbers::bits_xor;
    "bits.negate" 1 numbers::bits_negate, raw numbers::bits_negate;
    "bits.lsh" 2 numbers::bits_lsh, raw numbers::bits_lsh;
    "bits.rsh" 2 numbers::bits_rsh, raw numbers::bits_rsh;
    "numbers.range" 2 numbers::range, raw numbers::range;
    "numbers.range_step" 3 numbers::range_step, raw numbers::range_step;
    "rand.intn" 2 numbers::rand_intn, raw numbers::rand_intn;
    "format_int" 2 numbers::format_int, raw numbers::format_int;
    "to_number" 1 numbers::to_number, raw raw::unreadable;
    "units.parse" 1 units::parse, raw raw::unreadable;
    "units.parse_bytes" 1 units::parse_bytes, raw raw::unreadable;
    "count" 1 collections::count, raw raw::count;
    "sum" 1 collections::sum, raw collections::sum;
    "product" 1 collections::product, raw collections::product;
    "max" 1 collections::max, raw collections::max;
    "min" 1 collections::min, raw collections::min;
    "sort" 1 collections::sort, raw collections::sort;
    "and" 2 collections::and, raw collections::and;
    "or" 2 collections::or, raw collections::or;
    "union" 1 collections::union, raw collections::union;
    "intersection" 1 collections::intersection, raw collections::intersection;
    "internal.member_2" 2 collections::member, raw collections::member;
    "internal.member_3" 3 collections::member_pair, raw collections::member_pair;
    "array.concat" 2 collections::array_concat, raw collections::array_concat;
    "array.flatten" 1 collections::array_flatten, raw collections::array_flatten;
    "array.reverse" 1 collections::array_reverse, raw collections::array_reverse;
    "array.slice" 3 collections::array_slice, raw collections::array_slice;
    "object.get" 3 collections::object_get, raw collections::object_get;
    "object.keys" 1 collections::object_keys, raw collections::object_keys;
    "object.remove" 2 collections::object_remove, raw collections::object_remove;
    "object.filter" 2 collections::object_filter, raw collections::object_filter;
    "object.subset" 2 collections::object_subset, raw collections::object_subset;
    "object.union" 2 collections::object_union, raw collections::object_union;
    "object.union_n" 1 collections::object_union_n, raw collections::object_union_n;
    "is_array" 1 collections::is_array, raw collections::is_array;
    "is_boolean" 1 collections::is_boolean, raw collections::is_boolean;
    "is_null" 1 collections::is_null, raw collections::is_null;
    "is_number" 1 collections::is_number, raw collections::is_number;
    "is_object" 1 collections::is_object, raw collections::is_object;
    "is_set" 1 collections::is_set, raw collections::is_set;
    "is_string" 1 collections::is_string, raw collections::is_string;
    "type_name" 1 collections::type_name, raw collections::type_name;
    "trace" 1 collections::trace, raw collections::trace;
    "walk" 1 collections::walk, raw collections::walk;
    "concat" 2 strings::concat, raw raw::concat;
    "contains" 2 strings::contains, raw raw::contains;
    "startswith" 2 strings::startswith, raw raw::startswith;
    "endswith" 2 strings::endswith, raw raw::endswith;
    "indexof" 2 strings::indexof, raw raw::indexof;
    "indexof_n" 2 strings::indexof_n, raw raw::indexof_n;
    "lower" 1 strings::lower, raw raw::lower;
    "upper" 1 strings::upper, raw raw::upper;
    "replace" 3 strings::replace, raw raw::replace;
    "split" 2 strings::split, raw raw::split;
    "substring" 3 strings::substring, raw raw::substring;
    "trim" 2 strings::trim, raw raw::trim;
    "trim_left" 2 strings::trim_left, raw raw::trim_left;
    "trim_right" 2 strings::trim_right, raw raw::trim_right;
    "trim_prefix" 2 strings::trim_prefix, raw raw::trim_prefix;
    "trim_suffix" 2 strings::trim_suffix, raw raw::trim_suffix;
    "trim_space" 1 strings::trim_space, raw raw::trim_space;
    "strings.any_prefix_match" 2 strings::any_prefix_match, raw raw::any_prefix_match;
    "strings.any_suffix_match" 2 strings::any_suffix_match, raw raw::any_suffix_match;
    "strings.count" 2 strings::count, raw raw::strings_count;
    "strings.replace_n" 2 strings::replace_n, raw strings::replace_n;
    "strings.reverse" 1 strings::reverse, raw raw::reverse;
    "strings.split_n" 3 strings::split_n, raw raw::split_n;
    "sprintf" 2 sprintf::sprintf, raw sprintf::sprintf;
    "regex.match" 2 regexes::matches, raw raw::regex_match;
    "regex.is_valid" 1 regexes::is_valid, raw raw::no;
    "regex.find_n" 3 regexes::find_n, raw raw::find_n;
    "regex.find_all_string_submatch_n" 3 regexes::find_all_submatch, raw raw::find_all_submatch;
    "regex.replace" 3 regexes::replace, raw raw::regex_replace;
    "regex.split" 2 regexes::split, raw raw::regex_split;
    "regex.template_match" 4 regexes::template_match, raw raw::template_match;
    "regex.globs_match" 2 globs::matches;
    "strings.render_template" 2 template::render, raw raw::render_template;
    "rego.parse_module" 2 rego::parse_module;
    "opa.runtime" 0 runtime;
    "rego.metadata.chain" 0 rego::metadata_chain;
    "rego.metadata.rule" 0 rego::metadata_rule;
    "glob.match" 3 glob::matches, raw raw::glob_match;
    "glob.quote_meta" 1 glob::quote_meta, raw raw::quote_meta;
    "json.marshal" 1 jsons::marshal, raw jsons::marshal;
    "json.marshal_with_options" 2 jsons::marshal_with_options, raw raw::marshal_with_options;
    "json.unmarshal" 1 jsons::unmarshal, raw raw::json_unmarshal;
    "json.is_valid" 1 jsons::is_valid, raw raw::json_is_valid;
    "json.filter" 2 jsons::filter, raw jsons::filter;
    "json.remove" 2 jsons::remove, raw jsons::remove;
    "json.patch" 2 jsons::patch, raw jsons::patch;
    "yaml.marshal" 1 jsons::yaml_marshal, raw raw::yaml_marshal;
    "yaml.unmarshal" 1 jsons::yaml_unmarshal, raw raw::yaml_unmarshal;
    "yaml.is_valid" 1 jsons::yaml_is_valid, raw raw::yaml_is_valid;
    "base64.encode" 1 encoding::base64_encode, raw encoding::base64_encode;
    "base64.decode" 1 encoding::base64_decode, raw raw::unreadable;
    "base64.is_valid" 1 encoding::base64_is_valid, raw raw::no;
    "base64url.encode" 1 encoding::base64url_encode, raw encoding::base64url_encode;
    "base64url.encode_no_pad" 1 encoding::base64url_encode_no_pad, raw encoding::base64url_encode_no_pad;
    "base64url.decode" 1 encoding::base64url_decode, raw raw::unreadable;
    "hex.encode" 1 encoding::hex_encode, raw encoding::hex_encode;
    "hex.decode" 1 encoding::hex_decode, raw raw::unreadable;
    "uuid.parse" 1 encoding::uuid_parse, raw raw::uuid_parse;
    "uuid.rfc4122" 1 encoding::uuid_rfc4122, raw encoding::uuid_rfc4122;
    "urlquery.encode" 1 uri::encode, raw uri::encode;
    "urlquery.decode" 1 uri::decode, raw uri::decode;
    "urlquery.encode_object" 1 uri::encode_object, raw uri::encode_object;
    "urlquery.decode_object" 1 uri::decode_object, raw uri::decode_object;
    "uri.parse" 1 uri::parse;
    "uri.is_valid" 1 uri::is_valid;
    "net.cidr_contains" 2 net::cidr_contains, raw raw::unreadable;
    "net.cidr_contains_matches" 2 net::cidr_contains_matches;
    "net.cidr_expand" 1 net::cidr_expand, raw raw::unreadable;
    "net.cidr_intersects" 2 net::cidr_intersects, raw raw::unreadable;
    "net.cidr_is_valid" 1 net::cidr_is_valid, raw raw::no;
    "net.cidr_merge" 1 net::cidr_merge;
    "semver.compare" 2 net::semver_compare, raw raw::unreadable;
    "semver.is_valid" 1 net::semver_is_valid, raw raw::no;
    "graph.reachable" 2 graph::reachable, raw graph::reachable;
    "graph.reachable_paths" 2 graph::reachable_paths, raw graph::reachable_paths;
    "time.now_ns" 0 time::now_ns;
    "time.parse_ns" 2 time::parse_ns, raw raw::parse_ns;
    "time.parse_rfc3339_ns" 1 time::parse_rfc3339_ns, raw raw::unreadable;
    "time.parse_duration_ns" 1 time::parse_duration_ns, raw raw::unreadable;
    "time.format" 1 time::format;
    "time.date" 1 time::date;
    "time.clock" 1 time::clock;
    "time.weekday" 1 time::weekday;
    "time.add_date" 4 time::add_date;
    "time.diff" 2 time::diff;
};

static BY_NAME: LazyLock<HashMap<&'static str, &'static Builtin>> =
    LazyLock::new(|| all().map(|b| (b.name, b)).collect());

pub fn all() -> impl Iterator<Item = &'static Builtin> {
    TABLE.iter().chain(MORE.iter().copied().flatten())
}

/// Checks what the built-in functions need from the process: in a FIPS
/// build, a working module. Without it, loading fails even for a policy
/// that calls no such function.
pub fn ready() -> Result<(), LoadError> {
    #[cfg(any(feature = "fips", feature = "fips-aws-lc"))]
    if let Err(why) = primitives::ready() {
        let message = format!(
            "the {} FIPS module can't be used: {why}",
            primitives::MODULE
        );
        let at = crate::error::Location::default();
        return Err(LoadError::new(crate::error::LoadCode::Fips, &at, message));
    }
    Ok(())
}

pub fn find(name: &str) -> Option<&'static Builtin> {
    BY_NAME.get(name).copied()
}

const NETWORK: &str = "this was built without the `network` feature";
const KEYS: &str = "OPA has no such function, or this was built without the `crypto` feature";
/// Why a digest or HMAC function that doesn't use MD5 is missing.
const DIGESTS: &str = "this was built without the `digests` feature";
const MD5: &str = if primitives::FIPS {
    "FIPS mode has no MD5"
} else {
    DIGESTS
};
const DEPRECATED: &str = "it is deprecated, and Rego v1 refuses it";

const GRAPHQL: &str = "OPA has no such function, or this was built without the `graphql` feature";
const SCHEMA: &str = "this was built without the `json-schema` feature";

/// OPA's built-in functions that this engine doesn't support, each with the reason. A
/// name that ends with a dot applies to all functions below it.
static UNSUPPORTED: &[(&str, &str)] = &[
    ("http.send", NETWORK),
    ("net.lookup_ip_addr", NETWORK),
    ("graphql.", GRAPHQL),
    ("json.match_schema", SCHEMA),
    ("json.verify_schema", SCHEMA),
    ("crypto.md5", MD5),
    ("crypto.hmac.md5", MD5),
    ("crypto.sha1", DIGESTS),
    ("crypto.sha256", DIGESTS),
    ("crypto.hmac.", DIGESTS),
    ("crypto.x509.", KEYS),
    ("crypto.parse_private_keys", KEYS),
    ("io.jwt.", KEYS),
    ("providers.aws.", KEYS),
    ("internal.", "it is OPA's own"),
    ("all", DEPRECATED),
    ("any", DEPRECATED),
    ("cast_array", DEPRECATED),
    ("cast_boolean", DEPRECATED),
    ("cast_null", DEPRECATED),
    ("cast_object", DEPRECATED),
    ("cast_set", DEPRECATED),
    ("cast_string", DEPRECATED),
    ("net.cidr_overlap", DEPRECATED),
    ("re_match", DEPRECATED),
    ("set_diff", DEPRECATED),
];

/// Returns why a built-in function is off, if the host hasn't enabled it.
pub fn off(name: &str, host: &Host) -> Option<&'static str> {
    match name {
        "opa.runtime" if host.runtime.is_none() => Some("the host gives no runtime"),
        "http.send" | "net.lookup_ip_addr" if host.network.is_none() => {
            Some("the network is off, and only the host can turn it on")
        }
        _ => None,
    }
}

/// `opa.runtime`: returns the value that the host set, never the settings of the
/// machine.
fn runtime(context: &mut Context, _: &[Value]) -> Out {
    let given = context.cache.host.runtime.clone();
    given.ok_or_else(|| Failure::Failed("the host gives no runtime".into()))
}

/// Returns whether two calls with the same arguments can return different values in one
/// evaluation. Some signing algorithms use fresh randomness, and a network response is
/// kept only when OPA keeps it. The other functions that OPA calls nondeterministic
/// return the same value until the evaluation ends: `time.now_ns`, `rand.intn`,
/// `uuid.rfc4122`, and `opa.runtime`.
pub fn varies(name: &str) -> bool {
    matches!(
        name,
        "io.jwt.encode_sign" | "io.jwt.encode_sign_raw" | "http.send" | "net.lookup_ip_addr"
    )
}

/// Returns whether OPA's compiler handles this name itself.
pub fn is_reserved(name: &str) -> bool {
    matches!(name, "print" | "assign" | "eq" | "test.sleep") || name.starts_with("rego.metadata.")
}

/// The names of all functions in order, and `data`, which contains the functions that
/// policies define.
static NAMES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let mut names: Vec<_> = all().map(|b| b.name).chain(["data"]).collect();
    names.sort_unstable();
    names
});

/// Returns how many names in `NAMES` come before this one.
pub fn before(name: &str) -> usize {
    NAMES.partition_point(|known| *known < name)
}

/// Returns the last name in `NAMES` before a position that [`before`] returned.
pub fn last_before(place: usize) -> &'static str {
    let last = place.checked_sub(1).and_then(|at| NAMES.get(at));
    last.copied().unwrap_or_default()
}

/// Returns whether OPA has a built-in function with this name, including those that
/// this engine doesn't support. Every name below a prefix in `UNSUPPORTED` counts as
/// one.
pub fn is_known(name: &str) -> bool {
    find(name).is_some() || unsupported(name).is_some()
}

pub fn unsupported(name: &str) -> Option<&'static str> {
    UNSUPPORTED
        .iter()
        .find(|(known, _)| *known == name || (known.ends_with('.') && name.starts_with(known)))
        .map(|(_, why)| *why)
}
