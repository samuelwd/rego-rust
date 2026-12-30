# Reference

- [Values](#values)
- [Change data](#change-data)
- [Evaluation options](#evaluation-options)
- [Evaluation limits](#evaluation-limits)
- [Load errors](#load-errors)
- [Cancellation](#cancellation)
- [Evaluation errors](#evaluation-errors)
- [Document errors](#document-errors)
- [Change errors](#change-errors)
- [Network configuration](#network-configuration)
- [Allowed functions](#allowed-functions)
- [Custom functions](#custom-functions)
- [Input paths](#input-paths)
- [Print](#print)
- [Cargo features](#cargo-features)
- [Unsupported functions](#unsupported-functions)
- [Unsupported language features](#unsupported-language-features)
- [Tokens, certificates, and keys](#tokens-certificates-and-keys)
- [Nondeterministic functions](#nondeterministic-functions)

## Values

Data, input, and results are `Value`s.

| Operation | API |
|---|---|
| Parse a document | `json::parse`, `parse_yaml` |
| Build a value | `Value::from` (`bool`, `i64`, `Number`, or text), `Value::from_bytes`, `Value::null`, `Value::array`, `Value::set`, `Value::object` |
| Match on the type | `Value::view`, which returns a `ValueRef` |
| Read one type | `as_bool`, `as_number`, `as_str`, `as_bytes`, `is_null`, `items` (array or set), `entries` (object), `type_name` (the name of the type, as in Rego) |
| Look up a key | `get` (any `Value`), `get_str` (string key) |
| Change a part | `set_path`, `remove_path`, `apply_patch`. See [Change data](#change-data). |
| Parse or read a `Number` | `Number::parse`, `to_i64`, `to_f64`, `to_string`, `is_integer` |
| Serialize | `json::to_json_within` (JSON with a maximum length), `json::to_json` (JSON), `to_string` (Rego syntax) |

- Serialize results with `json::to_json_within`. It returns `size_exceeded` when the JSON is longer than the maximum. `json::to_json` has no maximum: it writes a non-string object key as JSON inside a string, and nested keys double their escape characters at each level, so a policy can turn a small result into gigabytes of JSON.
- `ValueRef` is `#[non_exhaustive]`. If you match on it to make a decision, deny in the `_` arm.
- `parse_yaml` returns only the first document of a multi-document file.
- `json::parse` and `Engine::eval` never return a value nested deeper than 1,000 levels. `Value::array`, `Value::set`, and `Value::object` don't check the depth: comparing, serializing, or dropping a value with many thousands of levels can overflow the stack and abort the process.

### Strings that aren't valid UTF-8

A Rego string can hold arbitrary bytes, for example from `base64.decode` or `Value::from_bytes`:

| API | Result for such a string |
|---|---|
| `as_str` | `None` |
| `as_bytes` | The bytes |
| `Value::view` | `ValueRef::Bytes` |
| `json::to_json`, `json::to_json_within` | U+FFFD for each invalid byte, so different strings can have the same JSON |
| `to_string` | An escape for each invalid byte, such as `\xff` |

Some built-in functions [end the evaluation](differences.md#strings-that-arent-utf-8) when they get one.

## Change data

To change a part of a large document without parsing it again, clone the `Value` and change the clone. Evaluations that use the old `Value` aren't affected:

```rust
use rego_rust::{Engine, Options, json};
use std::sync::RwLock;
use std::thread;

let policy = r#"
    package example
    default allow := false
    allow if data.users[input.user].role == "admin"
"#;
let engine = Engine::load(&[("example.rego", policy)])?;
let query = engine.query("data.example.allow = x")?;
let input = json::parse(r#"{"user": "alice"}"#)?;
let current = RwLock::new(json::parse(r#"{"users": {"alice": {"role": "dev"}}}"#)?);

thread::scope(|scope| {
    for _ in 0..4 {
        scope.spawn(|| {
            // The lock is released before the evaluation.
            let data = current.read().unwrap().clone();
            engine.eval(&query, &data, Some(&input), &Options::default())
        });
    }

    let mut next = current.read().unwrap().clone();
    next.set_path(["users", "alice", "role"], "admin".into())?;
    // The old version is dropped after the lock is released.
    let old = std::mem::replace(&mut *current.write().unwrap(), next);
    drop(old);
    Ok::<(), rego_rust::ChangeError>(())
})?;
```

If several threads change the data, use a `Mutex` around the clone, the change, and the assignment. Otherwise, one thread can overwrite the change of another.

| Method | Request to [OPA's Data API](https://www.openpolicyagent.org/docs/rest-api#data-api) | Effect |
|---|---|---|
| `set_path(path, value)` | `PUT` | Adds or replaces the value at the path. Creates objects for missing parents. |
| `remove_path(path)` | `DELETE` | Removes the value at the path. |
| `apply_patch(patch)` | `PATCH` | Applies a [JSON Patch](https://www.rfc-editor.org/rfc/rfc6902) with the operations `add`, `remove`, and `replace`: all of them, or none if one fails. |

- A path is a list of keys, such as `["users", "alice"]`. In a patch, it's a JSON Pointer, such as `/users/alice`.
- An array index is a string or a number, such as `"0"`. `set_path` can go through an array item, but can't add or replace one. To do that, use `add` or `replace` in a patch. `add` inserts the item before the index, and `-` is the end of the array.
- A number matches the string key with the same digits, as in a reference into `data`. New keys are always strings.
- Changes share everything except the containers on the path. If a clone shares such a container, its list of members is copied, but not the members, so the cost grows with the number of members. Otherwise, it's changed in place.
- The last thread that uses a replaced version frees it. That also takes time that grows with the number of members, so don't drop a version while you hold the lock.
- To make many changes to the same container, use one patch, which copies the container once.
- `add` and `remove` move every member after the changed one. In a container with a million members, a patch can do that about 100 times at the front before it reaches the [limit](#fixed-limits). `replace`, and `add` at the end of an array, move nothing. Split a larger patch into several.
- [Lookup tables](lookups.md#when-a-table-is-built) of the unchanged collections are kept.

[Differences from OPA](differences.md#changing-data) lists the requests that only OPA accepts. For errors, see [Change errors](#change-errors).

## Evaluation options

| `Options` method | Default | Effect |
|---|---|---|
| `with_limits` | See [Evaluation limits](#evaluation-limits) | Sets the step, size, and depth limits. |
| `with_strict` | `false` | Turns on [strict mode](#strict-mode). |
| `with_now_ns` | The system clock | Sets the result of `time.now_ns`, in nanoseconds since 1970 (UTC). |
| `with_deadline` | None | Ends the evaluation with `cancelled` at an `Instant`. See [Cancellation](#cancellation). |
| `with_cancel` | None | Ends the evaluation with `cancelled` when a `Cancel` is set. See [Cancellation](#cancellation). |
| `with_long_calls` | None | Limits the long calls of one caller. See [Cancellation](#cancellation). |

To evaluate without an input, pass `None` to `Engine::eval`. `input` is then undefined, not `null`.

## Evaluation limits

```rust
let limits = Limits::default().with_steps(1_000_000);
let options = Options::default().with_limits(limits);
```

| Limit | Default | Error code | What it counts |
|---|---|---|---|
| `steps` | 100,000,000 | `budget_exceeded` | Work, as listed in [Steps](#steps) |
| `size` | 268,435,456 (256 MiB) | `size_exceeded` | Estimated bytes of the values, rule results, and query results that the evaluation creates |
| `depth` | 1,000 | `depth_exceeded` | Nested rule evaluations and function calls |

Set `steps` from measurements of your own policies. To limit the time, set a [deadline](#cancellation).

### Steps

| Work | Steps |
|---|---|
| Iteration | 1 for each member, even if a [lookup](lookups.md) finds the matches without reading them all |
| Rules that the [rule index](rule-index.md) skips | 0 |
| Built-in function calls | More for larger arguments |
| Custom function calls | 1, plus 1 for each 16 bytes of the arguments and of the result |
| Comparing or sorting large values, or finding them in a set or an object | 1 for each 256 bytes read, unless they differ at once |
| Parsing JSON | 1 for each byte |
| Parsing YAML | 4 for each byte |
| Arithmetic on numbers of more than 64 bits | More for longer numbers |
| `http.send`, `net.lookup_ip_addr` | At least 100,000 for each call |

### Size

- A comprehension counts 24 bytes for each item that it collects, or 48 for each key and value, before it removes duplicates. The array, set, or object that it creates is then counted too. With the default limit, a comprehension can create an array or set of about 5.5 million numbers, or an object with about 2.7 million numbers as keys.
- What a parser holds while it reads counts too, before it starts. With a limit of 64 MiB, the default of `rego-rust-server`, these functions read texts of up to:

  | Text | Length |
  |---|---|
  | YAML without `[` and `{`, such as `k1: 1` in lines | 4 MB |
  | A list of Kubernetes objects in YAML, with some `[` or `{` | 1.7 MB |
  | Other ordinary YAML with a `[` or `{` anywhere, also in a comment or a URL | 760 KB |
  | YAML in brackets, such as `[{"k1": "value 1"}, ...]` | 1.3 MB |
  | YAML in brackets with short values, such as `{"a": "b", ...}` | 720 KB |
  | Rego with ordinary rules, in `rego.parse_module` | 990 KB |
  | Rego with rules such as `a if b` | 200 KB |

  Longer ones return `size_exceeded`. The lengths depend on the text. For longer texts, raise the limit with `with_size`, or with [`--evaluation-bytes`](server.md#settings) and the [memory](server.md#memory) of the server.
- `size` also limits the serialized size of each value. A shared part counts each time that it occurs, so `[x, x]` counts `x` twice.
- The policy, data, and input don't count.
- The [caches of an engine](security.md#hostile-policies-data-and-input) don't count. For the patterns of JSON schemas, it keeps search caches of up to 32 MiB in total. A schema pattern that needs more than 64 KiB for a search cache is slower.
- [Tests](testing.md#limits-and-memory) allow the process to use up to three times the limit. The most they measured was 1.3 times.

### Fixed limits

| Limit | Value |
|---|---|
| Source of all modules in one `Engine::load`, or of one query | 16 MiB |
| Nesting in a policy | 250 levels |
| Keys in one reference, such as `input.a.b` | 500 |
| Nested template strings | 16 levels |
| Nesting in a value | 1,000 levels |
| Nesting in YAML | 200 levels |
| Nesting in a type, such as an array in an object | 1,000 levels |
| [Custom functions](#custom-functions) in one `Host` | 1,000 |
| Parameters of a custom function | 100 |
| Name of a custom function | 256 bytes |
| Keys in the path of a change | 1,000 |
| Operations in a patch | 100,000 |
| Members of arrays and objects that a patch copies, moves, or checks. Each key of a path counts as 32. | 100,000,000 |

## Load errors

`Engine::load` and `Engine::query` return a `LoadError` with a `code`, a `message`, and a `location` (file, row, and column). So does `package_path`, which returns the package of one module without loading it. The `rego_` codes are OPA's.

| Code | Cause |
|---|---|
| `rego_parse_error` | Invalid syntax |
| `rego_compile_error` | A violated language rule, such as an unused variable |
| `rego_type_error` | An unknown function, a wrong number of arguments, or [types that can't match](#type-checking) |
| `rego_unsafe_var_error` | A variable that is never bound |
| `rego_recursion_error` | A rule that depends on itself |
| `unsupported` | A language feature or function that rego-rust doesn't support, that needs a disabled [Cargo feature](#cargo-features), or that the `Host` doesn't [allow](#network-configuration). The message names it. |
| `cancelled` | A [`Cancel` or the deadline](#cancellation) of `Engine::query_with` |
| `policy_too_large` | A policy that exceeds a [fixed limit](#fixed-limits), or that has too many possible statement orders, rule dependencies, or types to check |
| `fips_module_unavailable` | Only with a [FIPS feature](fips.md): the FIPS module can't be used |
| `invalid_function` | A [custom function](#custom-functions) with a name that a policy can't call, that OPA uses, or that another custom function has, or one that exceeds a fixed limit |

### Type checking

`Engine::load` and `Engine::query` infer the type of every rule, function, and variable, as `opa check` does. A policy with an expression that can never succeed fails to load with `rego_type_error`:

| Message | Cause | Example |
|---|---|---|
| `match error` | Two values that can never be equal | `"1" == count(input.xs)` |
| `invalid argument(s)` | An argument of the wrong type | `count(1)` |
| `undefined ref` | A key that a value doesn't have | `config.admn`, with `config := {"admin": "alice"}` |
| `arity mismatch` | A wrong number of arguments, or `with` that replaces a function with one that takes other arguments | `count()` |
| `undefined function` | A call to a function that doesn't exist | `nope(1)` |

The message has the location, and the types that were expected and found:

```text
policy.rego:5:5: rego_type_error: undefined ref: data.example.config.admn: there is no such key; it has "admin"
```

The type of `input` and of `data` without rules is `any`, which matches every other type. A misspelled key of `input` is therefore undefined, and not an error. If a policy has several type errors, the first one is returned.

[Custom functions](#custom-functions) are checked with the types that they declare. The arguments of `print` can have any type. They are only checked with [`Host::with_print`](#print).

## Cancellation

```rust
use rego_rust::{Cancel, Options};
use std::time::{Duration, Instant};

let cancel = Cancel::new();
let options = Options::default()
    .with_cancel(cancel.clone())
    .with_deadline(Instant::now() + Duration::from_millis(50));

// On any thread:
cancel.cancel();
```

The evaluation ends with the error code `cancelled`, never with a result. If it has already computed the result when the deadline passes or `cancel` is called, it returns `cancelled` too. The `Engine` and the `Query` stay usable.

- **Reuse:** A `Cancel` can't be reset. Create one for each evaluation, or share one among all the evaluations that you want to end together.
- **Delay:** An evaluation checks every 10,000 steps, and during long calls of built-in functions. A [test](testing.md#limits-and-memory) cancels calls of every function that doesn't need a `Host`. With arguments of up to 1 MB, the longest delay was 0.2 seconds. It grows with the length of the arguments and the memory in use.
- **Abandoned calls:** Some long calls can't be interrupted, such as one search with a large regular expression, or parsing a long JSON text. With a deadline or a `Cancel`, they run on a thread of their own. After a cancellation, that thread uses CPU and memory until the call ends. An `Engine` runs at most 4 of these calls at a time for each processor, or 16 if that is more, including abandoned ones. In a container with a lower CPU limit, that limit counts, rounded down. An evaluation that needs one more returns `engine_busy` at once.
- **Network calls:** `http.send` and `net.lookup_ip_addr` end within about 10 ms of `cancel`, and at the deadline. After `cancel`, a request that was already sent can still reach the server. Its connection closes when its own timeout passes at the latest. An `Engine` sends at most 256 requests at a time for evaluations with a `Cancel`, including abandoned ones. One more returns `engine_busy` at once.
- **Limit for each caller:** `Options::with_long_calls` takes a `LongCalls`, which limits the long calls, requests, and lookups of all evaluations that share it, including abandoned ones. One more returns `engine_busy`. Give each client its own, so that one client can't use up the places of the `Engine`.
- **Memory of abandoned calls:** Without a limit, abandoned calls can take more memory than all running evaluations. `LongCalls::with_bytes` limits what long calls take together, and `LongCalls::with_total` adds a limit for several `LongCalls` together:

  ```rust
  use rego_rust::{LongCalls, Options};

  let total = LongCalls::new(16).with_bytes(4 << 30);
  let alice = LongCalls::new(6).with_bytes(2 << 30).with_total(&total);
  let options = Options::default().with_long_calls(alice.clone());
  ```

  Each long call counts with the most that it can take, before it starts. While an abandoned call is running, one more that needs more than what is left ends its evaluation with `engine_busy`. Without abandoned calls, none is refused because of `with_bytes`. Set the limit of one caller to at least 3 times the `size` limit for each of its evaluations at the same time.
- **Custom functions:** A call can't be interrupted. The evaluation ends when the closure returns.
- **Queries:** `Engine::query_with` prepares a query with the same `cancel` and `deadline`, and returns a `LoadError` with the code `cancelled`. It took up to 0.3 seconds for each megabyte of the query to end.

## Evaluation errors

`Engine::eval` returns an `EvalError` with a `code`, a `message`, and a `location`. Deny the request for every code, including unknown ones: `EvalCode` is `#[non_exhaustive]`.

| Code | Cause |
|---|---|
| `budget_exceeded` | The `steps` limit, or the `max_requests`, `max_redirects`, or `time` limit of the [network configuration](#network-configuration) |
| `size_exceeded` | The `size` limit, `max_body`, or a fixed limit of a built-in function |
| `depth_exceeded` | The `depth` limit, or a value nested too deeply |
| `cancelled` | A [`Cancel` or the deadline](#cancellation) |
| `engine_busy` | Too many [long calls or requests](#cancellation) of the same `Engine` or `LongCalls` at the same time, including abandoned ones, or no memory left for one more beside abandoned ones. A later evaluation can succeed. |
| `eval_conflict_error` | Rules that produce different values for the same name |
| `eval_type_error` | A built-in or custom function argument of the wrong type, in strict mode |
| `eval_builtin_error` | A failed built-in or custom function, in strict mode, or a `FunctionError::halt` in either mode |
| `data_conflict` | [Data at the place of a rule](#data-at-the-place-of-a-rule) |
| `wrong_engine` | A `Query` that another `Engine` prepared |
| `fips_module_unavailable` | Only with a [FIPS feature](fips.md): the FIPS module can't be used anymore, or failed |
| `eval_internal_error` | A result of OPA's that rego-rust can't compute, a custom function whose result isn't of its declared type, or a bug. [Differences from OPA](differences.md) lists the known cases. |

The error message of `uri.parse` contains the whole URL, including any password in it, so don't return the message to a client or log it without checking it.

### Location of an error

`location` is the file, row, and column that OPA reports for the same error:

| Error | Location |
|---|---|
| Built-in or custom function | The call. For an operator such as `/`, its left operand. If the whole statement is a call in parentheses, the first parenthesis. |
| Two values for one rule or function | The definition that produced the second value |
| Two values for a key of a partial object | The definition that produced the second value |
| Two values for a key of an object comprehension | The key |

The file is the name that `Engine::load` received, or `query` for an error in the query. The column counts bytes. `location` is `None` for errors that no line causes, such as an exceeded limit or a cancellation.

### Data at the place of a rule

If data has a value at the path of a rule or function, every evaluation ends with `data_conflict`, whatever the query. With `package example` and a rule `allow`, the data `{"example": {"allow": true}}` causes this error:

```text
conflicting rule for data path example/allow found
```

OPA rejects the same policy and data when it loads them. To fix the conflict, rename the rule or move the data.

| Data for `package example` | Conflict |
|---|---|
| Any value at the path of a rule, including `null` and `{}`, even if the rule is undefined | Yes |
| A non-object above the rule, such as `{"example": 5}` | Yes |
| A value at `example.grants`, for a rule `grants[user] := role` | Yes |
| Other keys in the package, such as `{"example": {"users": []}}` | No |
| A value that [`with`](https://www.openpolicyagent.org/docs/policy-language#with-keyword) sets at the path of a rule | No. It replaces the rule. |

### Strict mode

By default, a built-in function that fails is undefined, as in OPA, and `not` can turn that into `true`. With `Options::with_strict(true)`, the evaluation ends with `eval_type_error` or `eval_builtin_error` instead, as with `opa eval --strict-builtin-errors`.

## Document errors

`json::parse` and `parse_yaml` return a `ParseError`:

| Code | Cause |
|---|---|
| `invalid_document` | Invalid JSON or YAML, or content that has no Rego value |
| `depth_exceeded` | Nesting of more than 1,000 levels in JSON or 200 in YAML |
| `size_exceeded` | A YAML document whose values need more than 1 GiB of memory, for example because of repeated aliases, or a number whose exponent is too large |

## Change errors

`set_path`, `remove_path`, and `apply_patch` return a `ChangeError`, and leave the value as it was. The `storage_` codes are OPA's.

| Code | Cause |
|---|---|
| `storage_not_found_error` | No value to remove or replace at the path, or a missing parent in a patch |
| `storage_write_conflict_error` | `set_path` with a parent that isn't an object |
| `storage_invalid_patch_error` | An invalid patch or an unsupported operation, or a root that would be removed or not be an object |
| `depth_exceeded` | A result nested deeper than 1,000 levels, or a path with more than 1,000 keys |
| `size_exceeded` | A patch with more than 100,000 operations, or one that copies, moves, or checks more than 100,000,000 members |

## Network configuration

`http.send` and `net.lookup_ip_addr` need the `network` Cargo feature and a `Host` with a `Network`. Without them, a policy that calls either function fails to load with `unsupported`.

```toml
[dependencies]
rego-rust = { version = "0.4", features = ["network"] }
```

```rust
use rego_rust::{Engine, Host, Network};

let network = Network::to(["api.example.com:443"]).with_max_requests(4);
let host = Host::default().with_network(network);
let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
```

`Network::to` sets `hosts`. Each other setting has a `with_` method, such as `with_max_requests`:

| Setting | Default | Description |
|---|---|---|
| `hosts` | Required | Hosts that a policy can reach, as `host` (every port) or `host:port`. No wildcards. |
| `private` | None | Non-public address ranges that the names in `hosts` can resolve to, as an address and a prefix length. An address that is itself in `hosts` doesn't need an entry. |
| `max_requests` | 16 | Requests, redirects, retries, and lookups in one evaluation |
| `max_redirects` | 10 | Redirects for one request |
| `max_body` | 4 MiB | Size of a request body and of a response body |
| `time` | 10 seconds | Total time of all requests in one evaluation, including reading the responses |
| `allow_unverified_tls` | `false` | Allows `tls_insecure_skip_verify` |
| `allow_other_names` | `false` | Allows a `Host` header or `tls_server_name` that isn't in `hosts` |
| `authorities` | The system's | CA certificates to trust instead, in PEM format |

| Event | Result |
|---|---|
| `max_requests` or `time` reached | The evaluation ends with `budget_exceeded`. |
| `max_redirects` reached | Below 10, the evaluation ends with `budget_exceeded`. At 10 or more, the call fails as in OPA. |
| Body larger than `max_body`, more than 128 response headers, or more than 64 KiB of them | The evaluation ends with `size_exceeded`. |
| Host or address not allowed | The [call fails](security.md#network-access), and the evaluation continues. |
| The request's own `timeout` reached | The call fails as in OPA. |

### `opa.runtime`

A policy that calls `opa.runtime` fails to load with `unsupported` unless you set the result with `Host::with_runtime`. rego-rust doesn't read the environment for it.

## Allowed functions

`Host::with_allowed_builtins` sets the built-in functions that policies and queries can call:

```rust
use rego_rust::{Engine, Host};

let host = Host::default().with_allowed_builtins(["eq", "equal", "internal.member_2", "lower"]);
let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
```

`Engine::load_with_host` and `Engine::query` refuse any other function with `rego_type_error`, such as `undefined function http.send`. This also applies to a function that `with` replaces, or uses as the replacement. A template string is refused with `rego_compile_error` and `template-strings are not supported`. Without the setting, all functions are allowed.

The names are those of a [capabilities file](https://www.openpolicyagent.org/docs/deployments#capabilities) in OPA. `opa capabilities --current` prints all of them. Operators and some other syntax are functions too:

| Syntax | Name |
|---|---|
| `=`, `:=` in a rule body or query, `some x in xs`, `every` | `eq` |
| `==`, `!=`, `<`, `<=`, `>`, `>=` | `equal`, `neq`, `lt`, `lte`, `gt`, `gte` |
| `+`, `-`, `*`, `/`, `%` | `plus`, `minus`, `mul`, `div`, `rem` |
| `&`, <code>&#124;</code> | `and`, `or` |
| `x in xs`, `k, v in xs` | `internal.member_2`, `internal.member_3` |
| `$"{x}"` | `internal.template_string` |
| `print`, with a [`print` hook](#print) | `internal.print` |

The `builtins()` function of the `unstable` feature doesn't return `eq`, `internal.print`, or `internal.template_string`. A list made from it alone refuses every `=` and `:=`.

- **Unknown names:** They have no effect. A misspelled name leaves out the function that you meant.
- **Custom functions:** The functions that you add with `Host::with_function` are always allowed, as in OPA.
- **Other settings:** The list doesn't turn anything on. `http.send` still needs the `network` feature and a `Network`.
- **Functions of the policy:** They don't need a name in the list, but the built-in functions that they call do.

## Custom functions

`Host::with_function` adds a function that policies call like a built-in function:

```rust
use rego_rust::{Engine, Function, FunctionError, Host, Type, Value};

let risk = Function::new("acme.risk", [Type::String], Type::Number, |args| {
    match args[0].as_str() {
        Some("ann") => Ok(Some(Value::from(3))),
        Some("") => Err(FunctionError::halt("the name is empty")),
        _ => Ok(None),
    }
});
let host = Host::default().with_function(risk);
let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
```

| The closure returns | Result of the call |
|---|---|
| `Ok(Some(value))` | The value |
| `Ok(None)` | Undefined |
| `Err(FunctionError::new(message))` | Undefined, or `eval_builtin_error` in [strict mode](#strict-mode) |
| `Err(FunctionError::halt(message))` | The evaluation ends with `eval_builtin_error` in both modes, like `HaltError` in OPA. |

- **Name:** One or more identifiers separated by dots, such as `acme.risk`. The name of an OPA built-in function isn't allowed, even if rego-rust doesn't support the function. A rule, variable, or import named `acme` in a policy hides `acme.risk`, as with built-in functions.
- **Types:** `Type` has `Any`, `Null`, `Boolean`, `Number`, `String`, `Array`, `Object`, and `Set`. As with built-in functions, a policy fails to load with `rego_type_error` if it calls the function with a wrong type or number of arguments, or uses the result as another type. See [Type checking](#type-checking).
- **Types during evaluation:** The type of a value from `input` or `data` isn't known when the policy loads. If an argument then has another type than declared, the closure isn't called: the call is undefined, or ends the evaluation with `eval_type_error` in strict mode. If the result has another type, the evaluation ends with `eval_internal_error`.
- **Repeated calls:** One evaluation calls the closure once for the same arguments and reuses the result, including undefined and errors. `1` and `1.0` are different arguments. `with_nondeterministic(true)` calls it every time. A policy function that calls it still has [one result](#nondeterministic-functions) for the same arguments.
- **`with`:** A function can be replaced by a value, a rule, or another function, and can replace one: `with acme.risk as 3`, `with count as acme.risk`.
- **Limits:** The size of the arguments and of the result counts toward `steps`, and the size of the result toward `size`. The time that the closure takes doesn't count, and a [cancellation](#cancellation) waits for it.
- **Strings that aren't UTF-8:** A call with one in its arguments ends the evaluation with `eval_internal_error`.
- **Threads:** The closure is `Send + Sync`, and evaluations on several threads can call it at the same time.

## Input paths

Experimental: the API and the paths can change in a minor version.

`Engine::input_paths` returns the paths in `input` that a query can read, so that you can check a policy before you use it:

```rust
use rego_rust::{Engine, Value};

let engine = Engine::load(&[("example.rego", policy)])?;
let query = engine.query("data.example.allow = x")?;
let known = [vec![Value::from("method")], vec![Value::from("user"), Value::from("roles")]];
for path in engine.input_paths(&query)? {
    if !known.contains(&path) {
        return Err(format!("the policy reads an unknown path: {path:?}").into());
    }
}
```

- **Query:** The result covers the query and every rule and function that it can reach. For all rules, use the query `data`. It reaches a function only if a rule can call it.
- **Path:** `input.user.roles` is `["user", "roles"]`, and `input.items[0]` is `["items", 0]`. A path stands for the value there and everything below it. The result can also contain a path below another one.
- **Guarantee:** Values of `input` outside the paths don't change the result of the evaluation. The exception is an `input` that exceeds the depth limit.
- **Reachable, not used:** A path is included even if the rule that reads it never applies. `data.example[input.name]` can reach every rule below `data.example`.
- **Loops:** `input.items[_].price` and `some item in input.items` read `input.items`.
- **No enforcement:** The engine doesn't refuse any path.

If the paths can't be determined, the function returns `UnknownInputPath` with the reason and the first location. The location is that of the rule, function call, or comprehension that contains the use of `input`. Causes:

| Use | Examples |
|---|---|
| `input` as a whole value | `x := input`, `f(input)`, `count(input)`, `walk(input)`, `input == {}`, or a rule with the value `input` |
| Loop over `input` | `input[_]`, `input[key]`, `some x in input`, `every x in input { ... }` |
| Computed key | `input[data.example.key]`, `input.items[input.index]`, or a key in a variable, even with a constant value. Also a number with a fraction or exponent, such as `input.items[1e0]`. |
| `with` that changes `input` | `with input as {}`, `with input.user as "a"` |

A variable, function, or rule can hold a value below `input`. For `user := input.user`, the path is `input.user`, whatever the policy reads of `user` later.

### Missing members

A reported path that is present in `input` can still lack a member that the policy reads. The path doesn't name that member, and a missing value makes `not` hold:

| Policy | Path | Holds or returns the default if |
|---|---|---|
| `some group in input.groups; not group.disabled` | `input.groups` | A group has no `disabled` |
| `user := input.user; not user.mfa` | `input.user` | `mfa` is missing |
| `object.get(input.user, "mfa", true)` | `input.user` | `mfa` is missing |

Accept only paths whose whole value you validate, or check that everything below a reported path is complete. `null` and `false` are values, not missing. `not` also holds for `false`, but not for `null`.

## Print

`Host::with_print` passes the messages of [`print`](https://www.openpolicyagent.org/docs/policy-reference/builtins/debugging) to a closure:

```rust
let host = Host::default().with_print(|location, message| {
    eprintln!("{}:{}: {message}", location.file, location.row);
});
let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
```

Without it, loading removes the `print` calls, as OPA's Go API does by default. Their arguments aren't evaluated or checked, and they cost nothing.

- **Message:** The same text as in OPA, without a newline: the arguments separated by spaces, strings without quotes, other values in Rego syntax, and `<undefined>` for an undefined argument. An argument with several values, such as `walk(input)`, gives one message for each value.
- **Errors:** A failed built-in function in an argument prints as `<undefined>`. In [strict mode](#strict-mode), the evaluation then ends with the error, after the message.
- **Variables:** An argument can only use variables that an earlier line binds. Otherwise the policy fails to load with `rego_compile_error`: `var x is undeclared`.
- **`with`:** A `with` on the `print` call itself has no effect, as in OPA.
- **Text:** A message contains strings from the input and data as they are, including line breaks and control characters. Before you write one to a log, escape them, or a client can forge log lines.
- **Limits:** A message counts 1,000 [steps](#evaluation-limits), and each byte of it counts 16 bytes of `size`. With the default limits, one evaluation can pass up to 100,000 messages and 16 MiB of text to the closure. After that, it ends with `budget_exceeded` or `size_exceeded`.
- **Speed:** The [rule index](rule-index.md) can't use a comparison after a `print` call in the same body.
- **Threads:** The closure is `Send + Sync`. It runs on the thread of the evaluation, which waits for it.

## Cargo features

| Feature | Default | Functions |
|---|---|---|
| `crypto` | On | `io.jwt.*`, `crypto.x509.*`, `crypto.parse_private_keys`, `providers.aws.sign_req`. Includes `digests`. |
| `digests` | On | `crypto.md5`, `crypto.sha1`, `crypto.sha256`, `crypto.hmac.*` |
| `graphql` | On | `graphql.*` |
| `json-schema` | On | `json.match_schema`, `json.verify_schema` |
| `network` | Off | `http.send`, `net.lookup_ip_addr` |
| `fips-aws-lc` | Off | Those of `crypto` and `digests` except MD5, with AWS-LC's FIPS module. Can't be combined with `crypto`, `digests`, or `fips`. Linux only. See [FIPS mode](fips.md). |
| `fips` | Off | Those of `crypto` and `digests` except MD5, with an OpenSSL FIPS module. Can't be combined with `crypto`, `digests`, `fips-aws-lc`, or `network`. See [FIPS mode](fips.md). |

A policy that calls a function from a disabled feature fails to load with `unsupported`. To build with only `json-schema`, for example:

```toml
[dependencies]
rego-rust = { version = "0.4", default-features = false, features = ["json-schema"] }
```

rego-rust also enables `serde_json/arbitrary_precision` for your whole build. See [serde_json compatibility](../README.md#serde_json-compatibility).

Don't use the `unstable` feature. It exposes internals to this repository's tests and benchmarks, and can change in any release.

## Unsupported functions

- `test.sleep` fails to load with `rego_type_error`.
- The functions that Rego v1 removed, such as `any`, `all`, and `re_match`, fail to load with `unsupported`.

## Unsupported language features

- Rego v0
- `with` that replaces a comparison function: `equal`, `neq`, `lt`, `lte`, `gt`, or `gte`
- Schemas in annotations. `# METADATA` with `schemas` is accepted and ignored.
- Partial evaluation

[`rego-rust-server`](server.md) has bundles, an audit log of decisions, and the REST API.

## Tokens, certificates, and keys

| Limit | Value | Past the limit |
|---|---|---|
| Text of a token, key, certificate, or certificate request | 1 MiB | `size_exceeded` |
| Request body for `providers.aws.sign_req` | 1 MiB | `size_exceeded` |
| Extensions of a certificate, or attributes of a certificate request | 1,000 | `size_exceeded` |
| RSA key that can be parsed | 16,384 bits | `size_exceeded` |
| Keys in a JSON Web Key (JWK) set | 1,000 | The call fails, as in OPA. |
| Nesting in a JWK set, or in the header for `io.jwt.encode_sign_raw` | 300 levels | The call fails, as in OPA. |
| Certificates in the `x5c` of a JWK | 10, of 256 KiB each | The call fails, as in OPA. |
| Signature checks for one certificate chain | 100 | The search for a valid chain stops, as in OPA. |

RSA key sizes for signatures:

| Operation | Supported | Smaller keys | Larger keys |
|---|---|---|---|
| Verify RS256 or RS512 | 1,024 to 8,192 bits | The signature is invalid. | `eval_internal_error` |
| Verify RS384, PS256, PS384, or PS512 | 2,048 to 8,192 bits | `eval_internal_error`. Below 1,024 bits, the signature is invalid. | `eval_internal_error` |
| Sign | 2,048 to 8,192 bits | `eval_internal_error`. Below 1,024 bits, the call fails. | `eval_internal_error` |

With a [FIPS feature](fips.md#what-fips-mode-refuses), verifying with a key of 1,024 to 2,047 bits, or of a larger odd number of bits, ends with `eval_internal_error`, unless the signature has the wrong length or the exponent is one that Go refuses. Then the signature is invalid. Signing with a key that has an odd number of bits also ends with `eval_internal_error`.

Signatures count toward `steps`, and larger RSA keys count more. The length of the JSON in a token or key and of the names in a certificate chain also counts.

## Nondeterministic functions

These functions can return different results for the same input and time:

- `rand.intn` and `uuid.rfc4122`
- `io.jwt.encode_sign` and `io.jwt.encode_sign_raw`, with PS and ES algorithms
- `http.send` and `net.lookup_ip_addr`
- [Allowed functions](#allowed-functions)
- [Custom functions](#custom-functions) that depend on anything besides their arguments

Within one evaluation, a rule or policy function that calls one of these has one result for the same arguments, as in OPA. A direct call of `io.jwt.encode_sign` returns a new token each time. `with` starts over: the results before it aren't used in its statement.
