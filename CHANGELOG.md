# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version can contain breaking API changes.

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
