# Testing

| Test | Compared with | Latest result |
|---|---|---|
| [Unit and integration tests](#unit-and-integration-tests) | Results taken from the specification | 205 tests with the Cargo features `server` and `signed-metadata`, all pass |
| [Conformance suite](conformance.md#conformance-suite) of this repository | The 90 requirements of the specification, with 188 cases for a server and 83 for a client | None failed. One case has a [known difference](conformance.md#known-difference). |
| [OpenID Foundation's conformance suite](openid-suite.md) | The Foundation's expected responses | 4,033 tests, none failed |
| [Interop scenarios](openid-suite.md#interop-scenarios) of the AuthZEN Working Group | The working group's expected responses | 352 of 352 requests have the same result |
| [Fuzzing](#fuzzing) | `serde_json`, and rules that every response must follow | No failure in the latest runs |
| [Limits](#limits) | The configured limits | All pass |
| [Injected faults](#injected-faults) | No reference: checks the tests themselves | 118 of 119 caught |

## Run the tests

| Command | What it runs |
|---|---|
| `cargo test -p authzen-rust --features server,signed-metadata` | Unit, integration, and documentation tests of the library, and the conformance suite against its server and clients |
| `cargo test -p authzen-rust-conformance` | The tests of the conformance suite itself |
| `sh scripts/check.sh` | Both, with each set of Cargo features, `cargo fmt --check`, Clippy, and the documentation build |
| `sh scripts/check-fips.sh <module folder>` | The tests in [FIPS mode](fips.md#run-the-tests) with OpenSSL. With `AWS_LC_FIPS_SYS_SYSTEM_DIR` and `AWS_LC_FIPS_SYS_SYSTEM_BINDINGS` set, also those with AWS-LC. |
| `sh conformance/openid/run.sh` | [The OpenID Foundation's suite](openid-suite.md#run-it) |
| `sh conformance/interop/run.sh` | [The interop scenarios](openid-suite.md#interop-scenarios) |

## Unit and integration tests

The integration tests are in `crates/authzen-rust/tests/it`, with one file per subject:

| Tests | What they check |
|---|---|
| Types and JSON | Required and optional members, `null`, duplicate names, numbers, surrogates, and that a value is the same after writing and reading it |
| Server requests | Media types, body size and time, authentication, error statuses, `X-Request-ID` on every response, and metadata |
| Batches | Default values, the three semantics, errors and deadlines of single evaluations |
| Searches | Pages, and page tokens with another caller, request, API, limit, or key |
| Client responses | Wrong statuses, media types, and bodies, incomplete responses, and lost connections |
| Client connections | Certificates, client certificates, proxies, and redirects |
| Discovery | Well-known URLs, endpoints of another origin, caching, and `signed_metadata` with wrong keys, algorithms, issuers, and times |
| Documentation | The Rust examples in the README, the guide, and the API documentation |

The expected results come from this project's reading of the specification. A misreading can be in both the code and the test. The OpenID Foundation's suite and the interop scenarios are independent of it.

## Fuzzing

No run in this table failed:

| Target | Fails if | Inputs | Minutes | Commit |
|---|---|---|---|---|
| `json` | `json::parse` accepts what `serde_json` rejects, or returns another value | 2,394,201 | 1 | `197c3e7` |
| `batch` | A request changes when it's written and read again, or `read_response` accepts a length that the semantic doesn't allow | 482,816 | 1 | `197c3e7` |
| `service` | A body within the size limit gets a status other than 200 or 400, a wrong decision, or a page for a changed token | 12,981,551 | 45 | `6597b54` |
| `answer` | `Decision::from_slice` returns a permit without `"decision": true`, or a search response has another type | 781,042 | 1 | `197c3e7` |
| `signed_metadata` | The client accepts metadata without the issuer's signature, or uses an endpoint that isn't in the JWT | 22,543,709 | 45 | `6597b54` |

`json`, `batch`, and the parsing code in `answer` haven't changed since `197c3e7`, except for their tests.

The targets need [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) and a nightly toolchain. This runs one for 60 seconds:

```sh
cargo +nightly fuzz run json -- -max_total_time=60
```

## Limits

- **[Server limits](reference.md#server-limits):** Requests over each limit, methods that block or miss their deadline, and the number of requests and searches at the same time. A place must stay taken while a thread still runs.
- **Responses that nobody reads:** `tests/unread.rs` sends requests over HTTP and doesn't read the responses. Memory must stay within the limit, and the places must be free again after `response_timeout`.
- **Client limits:** Response size, time for a response and for all pages of a search, and the text read from an error.

## Injected faults

| Faults | Injected | Caught |
|---|---|---|
| In the server that tests the conformance suite | 82 | 82 by the suite |
| In the client that tests the conformance suite | 44 | 44 by the suite |
| In `certification-pdp` | 13 | [12 by the OpenID Foundation's suite](openid-suite.md#what-the-suite-detects) |

The OpenID Foundation's suite doesn't detect a PDP that ignores `page.limit`, because [pagination is optional](https://openid.net/specs/authorization-api-1_0.html#section-8.2). With this fault in the library, 14 of its own tests fail.

## What isn't covered

- [Features that authzen-rust doesn't support](conformance.md#not-covered)
- **Other platforms:** The tests ran only on Linux x86-64.
- **Your `Pdp`:** Test its decisions, and run the [conformance suite](../crates/authzen-rust-conformance/README.md#testing-a-server) against your server.
