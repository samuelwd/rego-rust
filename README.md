# rego-rust

[Rego v1](https://www.openpolicyagent.org/docs/policy-language) policy engine for Rust, compatible with [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) 1.22.2.

Evaluates policies in your process, without an OPA server, or over HTTP with [`rego-rust-server`](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md).

## Features

### Rego support

- The Rego v1 language, including `every`, `with`, partial rules, `else`, and template strings
- All OPA built-in functions except `test.sleep`, including `io.jwt.*`, `crypto.x509.*`, `graphql.*`, `json.match_schema`, `regex.*`, `glob.*`, `time.*`, and `http.send`
- Type checking of policies and queries at load, as with `opa check`
- OPA's error codes, and strict mode for built-in errors
- [Custom functions](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#custom-functions) in Rust, like `rego.Function` in OPA's Go API
- [`print`](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#print) messages, passed to your code with their location

It passes OPA's Rego v1 compliance tests. See [Conformance](https://github.com/samuelwd/rego-rust/blob/main/docs/conformance.md).

### Data updates

- Changes part of a document without parsing it again: `Value::set_path`, `Value::remove_path`, or a [JSON Patch](https://www.rfc-editor.org/rfc/rfc6902) with `Value::apply_patch`
- Other threads can evaluate with the previous version during a change

See [Change data](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#change-data).

### HTTP server

`rego-rust-server` is a separate program with the paths and responses of [OPA's REST API](https://www.openpolicyagent.org/docs/rest-api) for decisions, queries, data, policies, and health:

- Data API for decisions. The Query API is off until you set `--query-api on`.
- Changes of data and policies on an [admin listener](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md#admin-listener), or on the listener for decisions with `--data-writes` and `--policy-writes`
- [AuthZEN](https://github.com/samuelwd/rego-rust/blob/main/docs/authzen.md) evaluations, answered by a rule
- `system.authz`, bearer tokens, client certificates, TLS, and Unix sockets
- Bundles from disk or an HTTPS server, signed or not. `--bundle-persist` [saves a copy](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md#saved-bundles) of each download, so that the server can start while the bundle service is down.
- Reload of policies, data, tokens, and certificates without a restart
- [Audit log](https://github.com/samuelwd/rego-rust/blob/main/docs/audit-log.md) of decisions and changes, to standard output, files, syslog, or HTTP services
- Prometheus metrics and health on [their own listener](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md#monitoring), with `--metrics-listen`
- `Dockerfile`, Docker Compose example, and [Helm chart](https://github.com/samuelwd/rego-rust/blob/main/docs/deployment.md#helm-chart)

[Usage](#run-the-http-server) has an example.

### Safety

- Limits the steps, memory, and recursion depth of each evaluation
- Ends an evaluation at a [deadline](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation), or from another thread
- Limits how many long calls each caller can run at the same time (`LongCalls`)
- Can limit policies to the built-in functions that you [allow](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#allowed-functions)
- Can return the [paths in `input`](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#input-paths) that a policy reads (experimental)
- Restricts `http.send` and `net.lookup_ip_addr` to the hosts that you allow, and limits the number of requests, their total time, and the body size
- Matches regular expressions without backtracking, which prevents ReDoS, and counts long searches toward the step limit
- Contains no `unsafe` code. Some dependencies do.
- Can use a FIPS 140-3 validated module for its cryptography. See [FIPS mode](#fips-mode).

## Performance

rego-rust introduces notable performance gains by leveraging Rust and algorithmic improvements, such as a rule index and hash lookups, over the following implementations:

- [OPA](https://github.com/open-policy-agent/opa) 1.22.2: 14.6x to 6,820x in the table below, and 2.1x to 352x over HTTP
- [regorus](https://github.com/microsoft/regorus) 0.15.0: 2.9x to 1,440x in the table below

Median time per evaluation, compared with OPA 1.22.2 and [regorus](https://github.com/microsoft/regorus) 0.15.0:

| Policy | rego-rust | OPA | regorus | Speedup over OPA |
|---|---|---|---|---|
| Team membership check | 0.56 µs | 12.1 µs | 1.67 µs | 21.6x |
| Search in a list of 10,000 groups | 9.42 µs | 2,218 µs | 1,724 µs | 235x |
| RBAC with 1,000 roles and 10,000 bindings | 1.58 µs | 10,776 µs | 2,276 µs | 6,820x |
| 1,000 rules that compare with `==` | 0.47 µs | 8.34 µs | 231 µs | 17.7x |
| 1,000 rules that use `startswith` | 0.59 µs | 8.64 µs | 286 µs | 14.6x |
| 1,000 rules that use `contains` | 0.58 µs | 636 µs | 297 µs | 1,096x |

Measured on an Intel Xeon Platinum 8375C, with policies loaded and input already parsed. The `regorus` column has the faster of its interpreter and virtual machine. [Benchmarks](https://github.com/samuelwd/rego-rust/blob/main/docs/speed.md) has the method, the 99th percentiles, and memory use.

- [Rules are indexed](https://github.com/samuelwd/rego-rust/blob/main/docs/rule-index.md) by the input values that they compare.
- [Loops that search a list](https://github.com/samuelwd/rego-rust/blob/main/docs/lookups.md) use a hash lookup.
- Threads can share one `Engine`.

[Speed improvements](https://github.com/samuelwd/rego-rust/blob/main/docs/speed-improvements.md) describes each optimization.

### HTTP server performance

Requests per second with 32 connections, compared with `opa run --server` 1.22.2:

| Policy | rego-rust-server | OPA | Speedup |
|---|---|---|---|
| Team membership check | 28,649 | 11,049 | 2.5x |
| 1,000 rules that compare with `==` | 29,664 | 12,618 | 2.3x |
| Search in a list of 10,000 groups, sent with each request (150 KB) | 738 | 119 | 6.2x |
| RBAC with 1,000 roles and 10,000 bindings | 28,049 | 79.5 | 352x |
| Team membership check, with a log of decisions | 13,901 | 6,476 | 2.1x |
| RBAC, with a log of decisions | 15,204 | 78.2 | 194x |

Server and engine together, on one CPU of an Intel Xeon Platinum 8375C on December 25, 2026, after a warm-up. Both servers had their default settings, except that OPA ran with `--log-level error`, because it logs every request by default, and `--disable-telemetry`. The load came from oha 1.17.0. Neither server lost a record of the log. At a low request rate, the median latencies for small policies are close: 0.11 ms and 0.13 ms for the team membership check. [HTTP server benchmarks](https://github.com/samuelwd/rego-rust/blob/main/docs/speed.md#http-server) has the latencies, memory use, and method.

## FIPS mode

**rego-rust has no FIPS certificate, and using it doesn't make your program compliant.** FIPS 140-3 certificates are for cryptographic modules. rego-rust can use one of these for its cryptography:

| Module | Feature | FIPS 140-3 validation | Tested systems |
|---|---|---|---|
| AWS-LC 4 Cryptographic Module (static), version 4.0.0 | `fips-aws-lc` | Level 1, certificate [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), active until November 18, 2031 | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors |
| OpenSSL FIPS Provider, version 3.5.9 | `fips` | Level 1, certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), active until November 12, 2031 | Ubuntu, Debian 11.5 and 12, FreeBSD, Windows, and macOS, on the processors in the security policy |

- **`fips-aws-lc`:** The module becomes part of your program, on Linux. `http.send` also uses it for TLS. By default, the build compiles a later version than the certified one, so [build the certified version separately](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md#aws-lc).
- **`fips`:** You install and configure OpenSSL and its module. `http.send` and `net.lookup_ip_addr` aren't available.

Both features refuse MD5 and keys that are too short. `rego-rust-server` has a FIPS mode with AWS-LC's module, and a [Dockerfile](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md#rego-rust-server) for an image with the certified version on Amazon Linux 2023.

See [Compliance](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md#compliance) for the Rust libraries that call the module and what you must check, and [FIPS mode](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md) for the setup and all limits.

## Limitations

Not supported:

- Rego v0
- Partial evaluation, and in the [HTTP server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md#not-supported) the Compile API

For behavior that differs from OPA, see [Differences from OPA](https://github.com/samuelwd/rego-rust/blob/main/docs/differences.md).

## System requirements

- Rust 1.100 or later
- A C compiler
- OpenSSL 3.5 or later, and its FIPS module, for the feature `fips`
- CMake and Go, or a compiled FIPS module, for the feature `fips-aws-lc`
- Tested on Linux x86-64

## Usage

```toml
[dependencies]
rego-rust = "0.4"
```

To use the version in the repository instead of a release:

```toml
[dependencies]
rego-rust = { git = "https://github.com/samuelwd/rego-rust" }
```

Load the policies once at startup, and then evaluate queries against the `Engine`:

```rust
use rego_rust::{Engine, Options, json};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = r#"
        package example
        default allow := false
        allow if "admin" in input.roles
    "#;
    let engine = Engine::load(&[("example.rego", policy)])?;
    let query = engine.query("data.example.allow = x")?;

    let data = json::parse("{}")?;
    let input = json::parse(r#"{"roles": ["admin"]}"#)?;
    let results = engine.eval(&query, &data, Some(&input), &Options::default())?;

    // Only `true` allows the request. No result means no.
    let allowed = results.first().and_then(|r| r["x"].as_bool()) == Some(true);
    println!("{allowed}");
    Ok(())
}
```

An undefined result is an empty list, not an error. Compare with `Some(true)`, as above, so that undefined and non-boolean values deny.

Evaluation errors have a stable code:

```rust
use rego_rust::EvalCode;

match engine.eval(&query, &data, Some(&input), &Options::default()) {
    Ok(results) => { /* Read the results. */ }
    Err(error) if error.code == EvalCode::Budget => { /* Deny: the step limit was reached. */ }
    Err(error) => { /* Deny, and log error.code.as_str(). */ }
}
```

`error.message` can contain values from the input and data, so be careful where you log it. Codes and limits are listed in the [reference](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md).

### Custom functions

```rust
use rego_rust::{Engine, Function, FunctionError, Host, Type};

let group = Function::new("acme.group", [Type::String], Type::String, move |args| {
    let user = args[0].as_str().unwrap_or_default();
    directory.group_of(user).map_err(|e| FunctionError::halt(e.to_string()))
});
let host = Host::default().with_function(group);
let engine = Engine::load_with_host(&[("example.rego", policy)], host)?;
```

`group_of` returns a `Result<Option<Value>, E>`. A policy calls the function as `acme.group(input.user)`. `Ok(None)` is undefined.

`FunctionError::halt` ends the evaluation with an error. With `FunctionError::new`, a failed call is undefined. A condition such as `not acme.is_blocked(input.user)` is then true for every user while the directory is down.

### Deadlines

```rust
use std::time::{Duration, Instant};

let options = Options::default()
    .with_deadline(Instant::now() + Duration::from_millis(50));
```

An evaluation that passes the deadline ends with `EvalCode::Cancelled`. To end one from another thread, use [`Options::with_cancel`](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md#cancellation).

### Run the HTTP server

Requires Rust 1.100 or later, Linux or another Unix system, and a C compiler.

```sh
git clone https://github.com/samuelwd/rego-rust.git
cd rego-rust
mkdir -p policies
cat > policies/authz.rego <<'EOF'
package app.authz

default allow := false

allow if input.user == "alice"
EOF
cargo run --release --locked -p rego-rust-server -- --policies policies
```

In another terminal:

```sh
curl http://127.0.0.1:8181/v1/data/app/authz/allow -d '{"input": {"user": "alice"}}'
```

The response is `{"result":true}`. If no rule has a value at the path, it's `{}`, so allow a request only if `result` is `true`. [HTTP server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md) has all settings and limits, and [Differences from OPA's server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md#differences-from-opas-server) what it leaves out.

With the default settings, the server needs up to 4 GiB of memory. [Sizes](https://github.com/samuelwd/rego-rust/blob/main/docs/deployment.md#sizes) has settings for 1, 2, and 8 GiB.

### Cargo features

| Feature | Default | Functions |
|---|---|---|
| `crypto` | Yes | `io.jwt.*`, `crypto.x509.*`, `crypto.parse_private_keys`, `providers.aws.sign_req` |
| `digests` | Yes | `crypto.md5`, `crypto.sha1`, `crypto.sha256`, `crypto.hmac.*`. Included in `crypto`. |
| `graphql` | Yes | `graphql.*` |
| `json-schema` | Yes | `json.match_schema`, `json.verify_schema` |
| `network` | No | `http.send`, `net.lookup_ip_addr` |
| `fips-aws-lc` | No | Those of `crypto` and `digests` except MD5, with AWS-LC's FIPS module. See [FIPS mode](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md). |
| `fips` | No | Those of `crypto` and `digests` except MD5, with an OpenSSL FIPS module. See [FIPS mode](https://github.com/samuelwd/rego-rust/blob/main/docs/fips.md). |

A policy that calls a function from a disabled feature fails to load.

### serde_json compatibility

The crate enables `serde_json/arbitrary_precision` to preserve number literals. Cargo unifies features, so this applies to your whole build:

- `serde_json::Number` equality compares the literal: `1.10 != 1.1`.
- Numbers serialize as they were parsed, except that `1e2` becomes `1e+2`.
- Deserializing a float into a type with `#[serde(untagged)]` or `#[serde(flatten)]` fails.

The feature can't be turned off. If it breaks your code, run `rego-rust-server` instead of the library.

## Documentation

Library:

- [Reference](https://github.com/samuelwd/rego-rust/blob/main/docs/reference.md): values, options, limits, error codes, network access, and custom functions
- [Differences from OPA](https://github.com/samuelwd/rego-rust/blob/main/docs/differences.md)
- [Rule index](https://github.com/samuelwd/rego-rust/blob/main/docs/rule-index.md): which expressions are indexed
- [Loops and lookups](https://github.com/samuelwd/rego-rust/blob/main/docs/lookups.md): which loops use a hash lookup
- [API docs](https://docs.rs/rego-rust)

HTTP server:

- [HTTP server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md): requests, settings, limits, and metrics
- [AuthZEN](https://github.com/samuelwd/rego-rust/blob/main/docs/authzen.md)
- [Audit log](https://github.com/samuelwd/rego-rust/blob/main/docs/audit-log.md)
- [Deployment](https://github.com/samuelwd/rego-rust/blob/main/docs/deployment.md): container image, Docker Compose, and Kubernetes

Both:

- [Security](https://github.com/samuelwd/rego-rust/blob/main/docs/security.md)
- [Conformance](https://github.com/samuelwd/rego-rust/blob/main/docs/conformance.md): results on OPA's test cases
- [Testing](https://github.com/samuelwd/rego-rust/blob/main/docs/testing.md)
- [Benchmarks](https://github.com/samuelwd/rego-rust/blob/main/docs/speed.md)
- [Speed improvements](https://github.com/samuelwd/rego-rust/blob/main/docs/speed-improvements.md)
- [Dependencies](https://github.com/samuelwd/rego-rust/blob/main/docs/dependencies.md)
- [Changelog](https://github.com/samuelwd/rego-rust/blob/main/CHANGELOG.md)

## Support

Report bugs in the [issue tracker](https://github.com/samuelwd/rego-rust/issues). Include the crate version, a minimal policy, input, and data, and the output from both rego-rust and OPA.

Report vulnerabilities privately, as described in [SECURITY.md](https://github.com/samuelwd/rego-rust/blob/main/SECURITY.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/samuelwd/rego-rust/blob/main/CONTRIBUTING.md).

## License

[Apache License 2.0](https://github.com/samuelwd/rego-rust/blob/main/LICENSE). Copyright 2026 samuelwd. Some files are derived from other projects. See [THIRD-PARTY.md](https://github.com/samuelwd/rego-rust/blob/main/THIRD-PARTY.md).

This project isn't affiliated with Open Policy Agent.
