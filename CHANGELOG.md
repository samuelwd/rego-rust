# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version can contain breaking API changes.

## 0.4.0

- The new feature `fips-aws-lc` uses AWS-LC's FIPS module for all cryptography, and can be combined with `network`: `http.send` then uses the module for TLS. `rego-rust-server` has it too, with `Dockerfile.fips` for an image with the certified version. See [FIPS mode](docs/fips.md).
- **Breaking:** With `fips`, an RSA key with an odd number of bits ends the evaluation with `eval_internal_error`, because it isn't approved (FIPS 186-5).
- The feature `fips` can be combined with `graphql`. The seeds of hash tables in its parser come from the `getrandom` crate, and have no security function.
- `rego-rust-server` uses audit-log 0.4.0 and authzen-rust 0.3.0.

## 0.3.0

- `object.subset` never matches an array with a set if they are values of two objects, as in OPA: `object.subset({"x": ["a"]}, {"x": {"a"}})` is `false`. It returned `true`.
- If three or more values of a rule conflict at one key, the location of `eval_conflict_error` is the first rule that conflicts, as in OPA. It was the last one.
- `http.send` with `tls_insecure_skip_verify` accepts a `Host` header or `tls_server_name` with a port, as OPA does. The request failed with a TLS error.
- `rego-rust-server`: after a load that took more than 60 seconds:
  - The response of `/reload` and the log say that the new files are still used if the load succeeds later.
  - If another reload gave up waiting for that load, `last_reload` stays `failed` and `rego_last_load_failed` stays 1 until a reload succeeds. They became `ok` and 0 when the first load ended, even if the files had changed since it read them.
- `rego-rust-server` refuses a `--request-bytes`, `--gzip-request-bytes`, or `--response-bytes` of 2^62 or more, as `--buffer-bytes` can't be four times as large. The check overflowed.
- `rego-rust-server` returns 404 for a change of the data at an array item written as `01`, also below an object member with the name `-`. It changed the item `1`.
- `rego-rust-server`: while an uploaded policy has the ID `query`, the location of an evaluation error in a query still has an empty `file` and the right column. It named that policy.
- **Breaking:** `rego-rust-server` refuses an unpacked bundle folder if its data files and manifest together are longer than `--data-bytes`, or its other signed files together longer than 16 MB, as it does for an archive. Each file could have the whole limit. If a folder no longer loads, raise `--data-bytes`.
- `rego-rust-server`: if a result is within `--response-bytes`, but the response with `pretty` isn't, the audit log and `rego_decisions_total` have the error that the client gets. They had a successful decision.
- `yaml.unmarshal` and `yaml.is_valid` count lines that end with `\r` alone toward the `size` limit. The memory for them wasn't counted.
- `rego-rust-server` uses audit-log 0.3.0:
  - **Breaking:** The audit log format `opa` has no `input` if the input was left out of the record, as in OPA. `erased` names it, and the subject, action, and resource are under `audit_log`. Before, `input` had the subject, action, and resource.
  - Records for Splunk no longer count as sent because of an unreadable acknowledgment, or one for another record with the same ID.
  - Syslog with a timeout of one second or less delivers records again after the receiver closed several connections in a row.

## 0.2.1

- Fixes a stack overflow, which ends the process, when a policy has about 1,000 or more nested `every` bodies. `Engine::load` returns `policy_too_large`.
- `time.parse_ns` refuses these times, as OPA does. It returned a time:
  - An hour above 12 with a 12-hour layout: `13:04PM`
  - A day of the year that the year doesn't have: `2021-366`
  - A day of the year that isn't the given month and day
- `Engine::query` loads a query with a nested body that declares a name of the query again, as OPA does: `x := 1; y := [x | x := 2]`. It returned `arg x redeclared`.
- `strings.render_template` reads hexadecimal numbers of any length, and names with the letters of Go's version of Unicode. A text with an invalid escape makes the call fail, instead of ending the evaluation with `eval_internal_error`.
- `rego-rust-server` uses audit-log 0.2.1. A local syslog socket that fails partway through a batch no longer loses records of the audit log.

## 0.2.0

- The `fips` feature uses a FIPS 140-3 validated module, the OpenSSL FIPS Provider, for all cryptography. See [FIPS mode](docs/fips.md).
- `LoadCode::Fips` and `EvalCode::Fips`, both `fips_module_unavailable` as text. Only a build with `fips` returns them.
- `Host::with_allowed_builtins` sets the built-in functions that policies can call. See [Allowed functions](docs/reference.md#allowed-functions).
- `Engine::input_paths` returns the paths in `input` that a query can read. Experimental. See [Input paths](docs/reference.md#input-paths).
- **Breaking:** `crypto.md5`, `crypto.sha1`, `crypto.sha256`, and `crypto.hmac.*` need the new `digests` feature. It's on by default, and part of `crypto`. With `default-features = false` and without `crypto`, add `digests`.
- Fixes a stack overflow, which ends the process, when a value with hundreds of nested object keys (`{{{"a": 1}: 1}: 1}`) is written as JSON or YAML with 512 to 640 KiB of the thread's stack left. `json.marshal`, `yaml.marshal`, and `io.jwt.encode_sign` could do that in an optimized build.

Other results with the default features are the same.

## 0.1.1

- Loads more statements in which only a comprehension gives a variable its value, as OPA does: `{"name": n} := {k: v | some k, v in x}` and `y == [1 | x]`, with `x := input.x`. `Engine::load` returned `rego_unsafe_var_error`. [Policies that only rego-rust refuses](docs/differences.md#policies-that-only-rego-rust-refuses) has the exceptions.
- `Engine::load` returns `rego_unsafe_var_error`, as OPA does, for:
  - An object pattern in an array or object that gets a variable from an object comprehension: `[{"name": n}] := [{k: v | some k, v in input.x}]`
  - `_` in a negated comparison or call: `not input.x = _`, `not count(input.x, _)`
- `Engine::query` returns `rego_unsafe_var_error` for a query with a variable that never gets a value: `some x; input.n == 1`. Its evaluation ended with `eval_internal_error`.
- Loading counts `with`, calls, patterns, and references to `data` toward the limit on possible statement orders, so a policy with deeply nested comprehensions, or with hundreds of statements in reverse order, can fail with `policy_too_large`. A policy of 35 KB could take 6 GB of memory. The limit now grows with the size of the policy.

Other policies that 0.1.0 loads have the same results.

## 0.1.0

First release.

### Language

- Rego v1. All 2,400 Rego v1 test cases of OPA 1.22.2 pass.
- All built-in functions of OPA 1.22.2, except the [unsupported functions](docs/reference.md#unsupported-functions)
- Strings with any bytes, and numbers with all their digits, as in OPA
- Type checking when a policy or a query loads, with OPA's rules and its error code `rego_type_error`
- Policies that use an unsupported feature fail to load, with an error that names the feature.

### API

- `Engine` loads policies and evaluates queries. Threads can share one `Engine`.
- `Value` represents data, input, and results. `json::parse` and `parse_yaml` parse documents.
- `Value::set_path`, `Value::remove_path`, and `Value::apply_patch` [change part of a document](docs/reference.md#change-data). Clones keep the previous version.
- `LongCalls` [limits the long calls of one caller's evaluations](docs/reference.md#cancellation), by number and by memory.
- `json::to_json_within` serializes a result to JSON, up to a maximum length.
- `package_path` returns the package of a policy without loading it.
- `Host::with_function` adds [custom functions](docs/reference.md#custom-functions).
- `Host::with_print` receives the messages of [`print`](docs/reference.md#print).
- `LoadError`, `EvalError`, `ParseError`, and `ChangeError` each have a `code` to match on. `LoadError` and `EvalError` also have the [location](docs/reference.md#location-of-an-error) of the error in the policy.

### HTTP server

- `rego-rust-server`, a separate program with OPA's Data API, Query API, Policy API, and Health API. See [HTTP server](docs/server.md).
- Policies and data from a folder, files, and bundles on disk or from an HTTPS server. Bundles can be signed. The server can save a copy of each downloaded bundle, so that it can start while the bundle service is down. Files are reloaded on `SIGHUP`, from an admin listener, or when the files change. Tokens, certificates, and policies are reloaded separately.
- Status events for the bundle service
- The Access Evaluation and Access Evaluations APIs of [OpenID AuthZEN Authorization API 1.0](docs/authzen.md), answered by a rule. Off by default.
- TLS, client certificates, bearer tokens, Unix sockets, and `system.authz`
- Audit log of decisions, refused callers, loads, and changes, in the format of OPA's decision log and others, to standard output, files, syslog, and HTTP services, with `system.log.mask` and `system.log.drop`
- Limits on connections, also for each client address, on the time and memory of an evaluation, and on the share of the queue, the threads, and the memory for bodies that a client can use
- Checks of `Host`, `Origin`, and `Sec-Fetch-Site` against requests from web pages
- Health checks and Prometheus metrics, also on a listener of their own, and logs as text or JSON
- A `Dockerfile` for x86_64 and arm64, an example for Docker Compose, and a Helm chart. See [Deployment](docs/deployment.md).

### Limits and security

- Limits on the steps, size, and depth of each evaluation, each with its own error code
- `Options::with_deadline` and `Options::with_cancel` [end an evaluation](docs/reference.md#cancellation), also during a network call.
- `Engine::query_with` prepares a query under the same deadline or `Cancel`.
- No file access from policies. `http.send` and `net.lookup_ip_addr` need the `network` feature and a list of allowed hosts.
- No `unsafe` code. Some dependencies contain it.

### Performance

- [Rule index](docs/rule-index.md) for rules with many definitions
- [Hash lookups](docs/lookups.md) for loops over long lists

### Tests and tools

- Programs that run OPA's test cases, compare results with OPA on generated policies, and [benchmark](docs/speed.md) against OPA and regorus
- 451 cases of HTTP requests with the responses recorded from OPA's server, and a program that sends them to a server and compares
- 14 fuzz targets
