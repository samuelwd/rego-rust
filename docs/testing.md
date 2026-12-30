# Testing

- [Run the tests](#run-the-tests)
- [OPA's compliance tests](#opas-compliance-tests)
- [Unit and integration tests](#unit-and-integration-tests)
- [Differential testing against OPA](#differential-testing-against-opa)
- [HTTP server](#http-server)
- [AuthZEN](#authzen)
- [Generated certificate chains](#generated-certificate-chains)
- [Index and lookups disabled](#index-and-lookups-disabled)
- [Input paths](#input-paths)
- [Fuzzing](#fuzzing)
- [Limits and memory](#limits-and-memory)
- [Mutation testing](#mutation-testing)
- [Not covered](#not-covered)
- [Speed measurements](#speed-measurements)

| Test | Compared with | Latest result |
|---|---|---|
| [OPA's compliance tests](#opas-compliance-tests) | Expected results of [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) 1.22.2 | All 2,400 pass |
| [Unit and integration tests](#unit-and-integration-tests) | Results recorded from OPA, and the documented behavior | All pass |
| [Differential tests](#differential-testing-against-opa) | OPA 1.22.2 | No unexplained difference in 728,000 calls, 52,600 rules, and 260,000 policies with their types |
| [HTTP server](#http-server) | Responses recorded from OPA 1.22.2 | 451 cases, 6 known differences |
| [AuthZEN](#authzen) | Requirements of the specification | 134 cases, no differences |
| [Generated certificate chains](#generated-certificate-chains) | Go's `crypto/x509` | No difference in 980,000 chains |
| [Index and lookups disabled](#index-and-lookups-disabled) | rego-rust with both enabled | No difference in 4.8 million evaluations |
| [Input paths](#input-paths) | The same evaluation with everything else in `input` changed | No difference in 191,000 pairs of evaluations |
| [Fuzzing](#fuzzing) | None. Finds crashes and slow inputs. | No failure in the latest runs |
| [Limits and memory](#limits-and-memory) | Fixed bounds on time and memory | All pass |
| [Mutation testing](#mutation-testing) | None. Tests the test suite. | 147 of 150 faults detected in one set, and the other 3 change no result. In a second set of 103, at least 10 still have no test. |

These tests don't rule out wrong results. Faults that all of them had missed were found later, including conditions that should have denied a request. Those faults are fixed and have tests, but others can remain. See [Not covered](#not-covered), and [compare your policies in both engines](differences.md#before-you-move-a-policy-to-rego-rust) before you switch.

## Run the tests

From the root of the repository:

| Command | Runs |
|---|---|
| `cargo test --workspace` | Unit and integration tests |
| `sh scripts/check.sh` | The same tests, the integration tests in a release build, `cargo fmt`, Clippy, and a build with each Cargo feature alone |
| `sh scripts/check-features.sh` | The tests without any Cargo feature |
| `sh scripts/check-fips.sh <module folder>` | The tests with the [FIPS features](fips.md#run-the-tests). Without a folder and the two settings of `build-aws-lc-fips.sh`, only a check of their dependencies, as in `check.sh`. |
| `sh quality.sh coverage` | The tests with line coverage. Needs `cargo-llvm-cov`. |

None of these run OPA's compliance tests or the comparisons with OPA and Go. The sections below have the commands for those.

## OPA's compliance tests

OPA has 2,400 test cases for Rego v1. Each has a policy, data, an input, and the expected result or error. All of them run, and the whole result is compared. [Conformance](conformance.md) has the comparison rules and [the command](conformance.md#run-the-cases).

## Unit and integration tests

| Tests | Coverage |
|---|---|
| [`cases/ours`](../cases/ours/README.md) | 61 cases in OPA's format, for behavior that OPA's cases don't cover |
| Recorded results | About 5,900 calls of built-in functions, compared with OPA's result. 1,758 of them are at or just past a limit. |
| Language | Examples from OPA's documentation, and policies that OPA rejects |
| `print` | 115 policies with the messages recorded from OPA |
| Changes of data | Requests to OPA's Data API, with OPA's result. Generated changes, compared with `json.patch` and with the same data parsed again. |
| Repeated calls | 29 policies that call a function whose result changes with each call, with OPA's results |
| Error locations | 134 policies with the file, row, and column recorded from OPA |
| Load errors | Policies that must not load, with the error for each |
| Type checking | 174 policies that OPA refuses for their types, or loads although they look alike, some with custom functions and `print` |
| Tokens, certificates, and keys | Rejected tokens, certificates, and keys, and that errors and memory don't reveal a key |
| Network | Requests to servers that the tests start on the same machine |
| Cancellation | Evaluations, long queries, and network calls that are ended by another thread or a deadline, and evaluations with the same `Engine` afterwards |

The integration tests are in `crates/rego-rust/tests/it`, with one file per subject.

Compare the recorded results with OPA again. Requires Python 3 and OPA 1.22.2:

```sh
OPA=<path to opa> python3 crates/rego-rust-bench/recorded.py
```

Each output line must end with `0 differ`.

## Differential testing against OPA

Generators create calls, rules, and policies from a seed, evaluate them with OPA and rego-rust, and compare the results. The same seed always generates the same policies.

| Generated | Amount |
|---|---|
| Calls of built-in functions, with unusual numbers, strings, patterns, dates, and documents | 567,072 calls |
| Calls of functions for tokens, certificates, keys, and AWS signing | 161,500 calls |
| Rules that combine keys, errors, undefined values, patterns, and loops | 45,000 rules |
| Loops over long lists, some with strings that aren't UTF-8 | 7,612 rules |
| Policies with many definitions of one rule, with eight inputs each | 4,800 policies |
| Policies and queries with types that match or almost match. Only whether each engine loads them is compared. | 260,000 policies, and three queries for each that loads |

Many generated rules have no result to compare. For seed 22, OPA returns a value for 227 of the 2,500 rules and an error for 835. 902 are undefined, and OPA rejects 536.

### Comparison rules

- Values must be equal, including the literal form of numbers.
- If OPA returns an error, rego-rust must too. The code can differ.
- The scripts count these cases separately and print the counts: calls that rego-rust rejects by design and the cases in [Differences from OPA](differences.md).
- For generated rules, OPA runs with `--disable-indexing`, so that both engines evaluate every rule.

### Run the comparisons

`differential.sh` and `crypto.sh` copy OPA from a Docker image. `joins.sh`, `policies.sh`, and `types.sh` use that copy, so run `differential.sh` first, or set `OPA=<path>` to use a local binary. A script fails on any difference that it can't attribute to a known one.

A known difference is counted and doesn't fail the script. [`known.rs`](../crates/rego-rust-bench/src/known.rs) has the conditions for one. For a few policies, only a look at the policy shows that the difference is known, and [`known.txt`](../crates/rego-rust-bench/src/known.txt) lists those. All seeds in this page pass. With another seed, compare each printed policy with [Differences from OPA](differences.md) first.

Built-in functions, rules, and policies with many definitions. The arguments are the seed, and the number of calls per function, rules, and policies:

```sh
sh crates/rego-rust-bench/differential.sh 22 100 2500 400
```

With 100 calls per function, 2,500 rules, and 100 policies, seeds 22 to 31 and 41 to 48 pass. Of their 45,000 rules, 69 differ for a known reason:

| Reason | Rules |
|---|---|
| [Only OPA refuses](differences.md#policies-that-only-opa-refuses) a call of a function in the policy before `in`. | 62 |
| [Only rego-rust refuses](differences.md#policies-that-only-rego-rust-refuses) `input` or `data` in a key before `in`. | 5 |
| Only rego-rust refuses a body in braces after a term. | 1 |
| Only OPA ends with an [error in strict mode](differences.md#errors-and-order). | 1 |

Loops over long lists. The arguments are the seed and the number of rules:

```sh
sh crates/rego-rust-bench/joins.sh 81 500
```

Policies that load in rego-rust but not in OPA, and rules that are true only in rego-rust. The arguments are the seed and the number of policies of each of five kinds:

```sh
sh crates/rego-rust-bench/policies.sh 1 1000
```

Policies and queries that load in one engine but not in the other, and the kind and line of each type error. Each also has to load, or fail, in the same way if custom functions replace some of its built-in functions. The arguments are the seed and the number of policies:

```sh
sh crates/rego-rust-bench/types.sh 1 10000
```

Seeds 1 to 20 and 41 to 46 pass. In the 100,000 policies of seeds 1, 7, 11, 20, and 41 to 46, 29 policies or queries differ for a known reason. rego-rust alone refuses 26 of them, 21 because of a [`with`](differences.md#policies-that-only-rego-rust-refuses) that replaces a function with one that takes a different number of arguments. OPA alone refuses 3.

Tokens, certificates, and keys. Needs Python 3 with the `cryptography` package. The arguments are the seed and the number of calls per group of functions:

```sh
sh crates/rego-rust-bench/crypto.sh 11 500
```

## HTTP server

[`rego-rust-server-suite`](../crates/rego-rust-server-suite/README.md) has 451 cases of one or more HTTP requests, with the responses recorded from OPA 1.22.2. The tests of the [HTTP server](server.md) send all of them over sockets, and compare the status, the headers, and the body:

| Result | Cases |
|---|---|
| The same as OPA's | 354 |
| The same status, with a difference that the case allows, such as no `stack_trace` | 48 |
| A refusal that the case allows, such as status 501 for the Compile API | 15 |
| Behavior of OPA that is only documented, and that the server doesn't have | 28 |
| Known difference | 6 |

The six known differences are three queries with an error, where OPA reports more details or several errors, a body that nests 1,001 levels, two `input` parameters, and a change of `data.system`. All differences are in [Differences from OPA's server](server.md#differences-from-opas-server). A second run sends the changes of data and policies to the admin listener.

```sh
cargo test -p rego-rust-server --test it suite -- --nocapture
```

The other tests in `crates/rego-rust-server/tests/it` start the program and cover slow and oversized requests, connection and queue limits, reloads under load and with one invalid part, client certificates that expire or whose CA is replaced, bearer tokens, `system.authz`, host names, bundles, downloads from a bundle service and their signatures, the Policy API, the audit log and its masks, full queues, and refused destinations, Unix sockets, and shutdown.

## AuthZEN

The conformance suite of [`authzen-rust`](../vendor/README.md) sends requests to the [AuthZEN paths](authzen.md) of the server, which answers from a policy for the suite's data. It has the cases of the working group's [certification scenario](https://github.com/openid/authzen/blob/main/certification/authorization-api-1_0-scenario.md) and its own. All 134 cases for evaluations, batches, credentials, and unsigned metadata pass, including those for what the specification only recommends. The cases for the Search APIs and for signed metadata aren't run, because the server has neither.

```sh
cargo test -p rego-rust-server --test it authzen -- --nocapture
```

## Generated certificate chains

rego-rust has its own implementation of X.509 path validation, which follows Go's `crypto/x509`. The test generates chains with random names, constraints, policies, key usages, dates, and keys, and alters one certificate in half of them. The signatures are valid, so the result depends on the validation rules alone.

rego-rust and Go agreed on all 980,000 chains. About 2% need a key type that rego-rust doesn't support, and end with an error.

Requires Go 1.27, and Python 3 with the `cryptography` package. The arguments are the seed and the number of chains:

```sh
sh crates/rego-rust-bench/chains.sh 1 20000
```

## Index and lookups disabled

A fault in the [rule index](rule-index.md) or in [lookups](lookups.md) could skip a rule that denies. Generated policies are evaluated with and without them, and every result, error, and the order of results must match.

`cargo test` does this for 800 policies and 3,200 loops. A longer run with 25,000 policies made 4.8 million evaluations, and 73% of its policies used the index. For a longer run, pass the number of policies and a seed:

```sh
cargo run --release -p rego-rust-bench --bin differential -- indexed 5000 7
```

## Input paths

A path that [`Engine::input_paths`](reference.md#input-paths) misses would let a policy read a value that the host doesn't know of. Generated policies are evaluated twice: with an `input`, and with the same `input` after everything outside the reported paths changed. The results must match. To check that the test detects a missing path, it also removes one path from the list of each policy.

`cargo test` does this for 1,000 generated policies. In a longer run with 40,000, 23,920 loaded and had known paths, and 191,000 pairs of evaluations had no difference. For a longer run, set the number of policies:

```sh
REGO_RUST_RUNS=40000 cargo test --release -p rego-rust --test it input_paths
```

## Fuzzing

A target fails on a panic, an integer overflow, or an input that takes more than 10 seconds. Some targets also check that a second evaluation, or a round trip through serialization, returns the same result.

Latest run of each target, with no failures:

| Target | Fuzzes | Seconds | Inputs |
|---|---|---|---|
| `parse` | Parsing of policies, queries, JSON, and YAML | 301 | 663,745 |
| `evaluate` | Evaluation of generated policies with low limits | 301 | 563,804 |
| `changes` | Changes of a document, compared with the same document parsed again | 603 | 118,189 |
| `builtins` | Functions that parse patterns, schemas, and formats | 301 | 29,982 |
| `numbers` | Every arithmetic function with two numbers | 301 | 31,189 |
| `jose` | Parsing, signing, and verification of tokens and keys | 301 | 157,123 |
| `x509_read` | Parsing of certificates, certificate requests, and private keys | 301 | 62,102 |
| `x509_chain` | Validation of certificate chains | 301 | 16,353 |
| `aws_sign` | AWS request signing | 301 | 290,919 |
| `server_body` | Request bodies as JSON, YAML, and gzip | 601 | 3,859,047 |
| `server_bundle` | Bundles | 601 | 374,673 |
| `server_settings` | Settings files, options, and token files | 601 | 1,451,877 |
| `server_signature` | Signatures of bundles | 601 | 1,611,675 |
| `server_path` | Path, parameters, and `Host` header of a request to the HTTP server | 601 | 1,583,223 |

Earlier runs of up to 50 minutes per target found three faults, all fixed: a small policy that took too long to load, a crash on a number with a very large exponent, and a server that accepted a `Host` header with text after an IPv6 address.

To run targets, pass the seconds for each and their names. Requires Linux, and Python 3 with the `cryptography` package for the seed corpus. Works with stable Rust, without `cargo-fuzz`:

```sh
sh fuzz/run.sh 60 parse evaluate changes builtins numbers
```

## Limits and memory

These tests evaluate policies and inputs that are built to exhaust time or memory. Each must finish quickly or return the error of a [limit](reference.md#evaluation-limits), and never a result in place of that error.

- **Built-in functions:** each function that works without host permission gets long, nested, and repeated arguments. The time and memory of each call must stay within the bounds in [What one call can take](security.md#what-one-call-can-take). The test fails if a function is missing from its list. The memory is also tested with the default limits of the server and arguments of 4 MB, and that of patterns and schemas with many groups or patterns.
- **Deadlines:** the same functions, with higher limits, so that a call can run for seconds. Each evaluation has a deadline of 10 ms to 1 second, and must end within 1 second of it (4 seconds in a debug build).
- **Policies that collect values:** 32 policies collect as much as they can. With the default `size` limit, the process used at most 1.3 times the limit.
- **Deep nesting:** values and policies nested almost to the depth limits, on a small stack.
- **Known slow inputs:** long lines, large patterns, and certificates with very many names.

To print the time and memory of each function, on Linux:

```sh
BOUNDS_REPORT=1 cargo test --release -p rego-rust --test bounds -- --nocapture
```

## Mutation testing

Faults were put into a copy of the code, one at a time, and the tests were run against each:

| Faults in | Faults | Detected at first | Now |
|---|---|---|---|
| All of the code | 150 | 99 by the unit and integration tests, and 15 more by OPA's compliance tests | The unit and integration tests detect 147. The other three change no result. |
| Code changed later | 103 | 83 by the unit and integration tests, and two more by OPA's compliance tests. One made the tests too slow to finish. 17 weren't detected, and one of those could have turned a denial into an approval. | Seven got a new test, including that one. At least 10 still have none. |
| Rule index, lookups, and strings that aren't UTF-8 | 51 | 45 | Four needed a better test, one changed nothing, and one has no test of its own. |

To reproduce one, delete this line from `crates/rego-rust/src/index/build.rs`:

```rust
always.extend(left.iter().map(|(at, _)| *at));
```

The index then skips every rule that it can't decide. Run `cargo test --workspace --no-fail-fast`: `the_index_changes_no_answer` and three other tests fail.

## Not covered

- **Policies unlike the generated ones:** the generators only produce the constructs that they were written for, and few of the generated rules have a result.
- **Faults shared with OPA or Go:** a comparison can't detect behavior that both sides have.
- **New kinds of hostile input:** the bounds on time and memory are tested only with the generated arguments. Limit the memory and CPU time of your process too.
- **Other platforms:** the Rust tests ran only on Linux x86-64. On arm64, only the container image is tested.
- **Dependencies:** tested only through rego-rust.

## Speed measurements

[Benchmarks](speed.md) has the results, the [method](speed.md#method), and the commands. The comparison follows these rules:

- All engines get the same policy, data, and input.
- No two engines run at the same time.
- The results of rego-rust and regorus are checked before they are timed.
- Each engine is called as its documentation recommends for repeated evaluations. Both execution modes of regorus are listed.
- New input, first evaluations, and load times are listed separately, because rego-rust is slower there.
- Every optimization is measured on all workloads.
