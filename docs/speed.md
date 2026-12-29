# Benchmarks

- [99th percentile](#99th-percentile)
- [Peak memory](#peak-memory)
- [New input per evaluation](#new-input-per-evaluation)
- [First evaluations with new data](#first-evaluations-with-new-data)
- [Policy loading](#policy-loading)
- [JWT verification](#jwt-verification)
- [HTTP server](#http-server)
- [Workloads](#workloads)
- [Method](#method)
- [Run the benchmarks](#run-the-benchmarks)

Median time per evaluation in µs, for rego-rust, [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) 1.22.2, and both execution modes of [regorus](https://github.com/microsoft/regorus) 0.15.0:

| Workload | rego-rust | regorus interpreter | regorus VM | OPA |
|---|---|---|---|---|
| `team`: team membership check | 0.56 | 7.27 | 1.67 | 12.1 |
| `list`: search in 10,000 groups | 0.51 (9.42 with [new input](#new-input-per-evaluation)) | 2,240 | 1,724 | 2,218 |
| `rbac`: 1,000 roles, 10,000 bindings | 1.58 | 2,276 | 3,068 | 10,776 |
| `rules`: 1,000 rules that compare with `==` | 0.47 | 1,204 | 231 | 8.34 |
| `prefixes`: 1,000 rules that use `startswith` | 0.59 | 1,881 | 286 | 8.64 |
| `scan`: 1,000 rules that use `contains` | 0.58 | 1,839 | 297 | 636 |

These causes account for the large differences:

- **`rules` and `prefixes`:** rego-rust and OPA find the matching rule in an index. regorus evaluates the rules one after another, so its time grows with the number of rules. With a few rules there is almost no difference.
- **`scan`:** rego-rust searches `input.action` for the strings of all 1,000 rules in one Aho-Corasick pass. OPA and regorus try each rule.
- **`list` and `rbac`:** rego-rust uses a [hash lookup](lookups.md) in place of the loop.

[Speed improvements](speed-improvements.md) describes each optimization.

## 99th percentile

In µs:

| Workload | rego-rust | regorus interpreter | regorus VM | OPA |
|---|---|---|---|---|
| `team` | 1.03 | 12.8 | 3.14 | 56.5 |
| `list` | 0.97 | 3,830 | 2,884 | 4,421 |
| `rbac` | 2.91 | 3,877 | 5,130 | 20,141 |
| `rules` | 0.96 | 2,064 | 454 | 30.2 |
| `prefixes` | 1.10 | 3,000 | 518 | 28.6 |
| `scan` | 1.15 | 3,190 | 555 | 3,326 |

## Peak memory

Of the whole process, in MB:

| Workload | rego-rust | regorus interpreter | regorus VM | OPA |
|---|---|---|---|---|
| `team` | 7.9 | 8.1 | 8.1 | 36 |
| `list` | 9.2 | 8.5 | 8.9 | 37 |
| `rbac` | 15.9 | 12.7 | 12.8 | 67 |
| `rules` | 16.6 | 12.5 | 14.0 | 49 |
| `prefixes` | 15.6 | 15.0 | 15.3 | 47 |
| `scan` | 15.5 | 15.0 | 15.2 | 48 |

The OPA process contains the whole OPA binary and the Go garbage collector, which accounts for part of its memory and of its 99th percentiles.

## New input per evaluation

The tables above reuse one parsed input. With a new input for each evaluation and the same data, the medians for rego-rust in µs are:

| Workload | Evaluation | JSON parsing and evaluation |
|---|---|---|
| `team` | 0.56 | 1.35 |
| `list` | 9.42 | 457 |
| `rbac` | 1.58 | 1.90 |
| `rules` | 0.46 | 1.05 |
| `prefixes` | 0.58 | 0.98 |
| `scan` | 0.57 | 0.97 |

`list` has its 10,000 groups in the input, so every evaluation parses them and searches them without a lookup table. If a long list doesn't change between requests, put it in `data`.

## First evaluations with new data

rego-rust scans a list in full until it has [built a lookup table](lookups.md#when-a-table-is-built) for it:

| Workload | First evaluation | Evaluation that builds the table | Memory of the table |
|---|---|---|---|
| `list` | 35 µs | 259 µs (the 8th) | 103 KB for 10,000 strings |
| `rbac` | 224 µs | 534 µs (the 16th) | 103 KB for 10,000 bindings |

`rbac` stops at the 5,000th of its 10,000 bindings, so its table takes 16 evaluations instead of 8.

## Policy loading

Time to load the policy, in ms, as the median of 15 loads in new processes. OPA wasn't measured.

| Workload | rego-rust | regorus interpreter | regorus VM |
|---|---|---|---|
| `rules` | 17.9 | 10.0 | 19.7 |
| `scan` | 15.3 | 10.5 | 18.7 |

The policies of `team`, `list`, and `rbac` load in less than 1 ms. Parsing the data of `rbac` took rego-rust 6.0 ms, and regorus 8.1 to 8.2 ms.

## JWT verification

Time in µs for a policy that only verifies one JWT of 200 to 510 bytes. The key is a string in the policy, and rego-rust parses it on each call. regorus 0.15.0 has no `io.jwt` functions.

| Call | rego-rust median | rego-rust p99 | OPA median | OPA p99 |
|---|---|---|---|---|
| `io.jwt.verify_hs256` | 1.26 | 2.10 | 8.97 | 60.2 |
| `io.jwt.verify_rs256`, 2,048-bit key | 25.2 | 39.8 | 53.2 | 156 |
| `io.jwt.verify_es256` | 60.2 | 88.5 | 110 | 232 |
| `io.jwt.decode_verify`, ES256 with a JWK | 62.3 | 92.3 | 145 | 353 |

## HTTP server

[`rego-rust-server`](server.md) 0.1.0 and `opa run --server` 1.22.2, each on one CPU of an Intel Xeon Platinum 8375C at 2.9 GHz with Linux 6.18. The figures are for the server and the engine together: HTTP, JSON, and evaluation.

Requests per second with 32 connections:

| Workload | Request body | rego-rust-server | OPA | Speedup |
|---|---|---|---|---|
| `team` | 147 bytes | 28,649 | 11,049 | 2.5x |
| `rules` | 102 bytes | 29,664 | 12,618 | 2.3x |
| `list` | 150 KB | 738 | 119 | 6.2x |
| `rbac` | 74 bytes | 28,049 | 79.5 | 352x |
| `team`, with a log of decisions | 147 bytes | 13,901 | 6,476 | 2.1x |
| `rbac`, with a log of decisions | 74 bytes | 15,204 | 78.2 | 194x |

A request for `team` takes 35 µs of CPU time, and OPA 91 µs. The evaluation alone takes rego-rust [less than 1 µs](#benchmarks), so HTTP and JSON account for most of the time with small policies. A minimal HTTP server on the same library, `hyper`, that reads the request and always returns the same bytes, reached 110,449 requests per second for `team` and 34,299 for `list`.

Latency in ms, from the client, at a fixed rate that both servers can keep up with, with 16 connections:

| Workload | Requests/s | rego-rust-server median | OPA median | rego-rust-server p99 | OPA p99 |
|---|---|---|---|---|---|
| `team` | 250 | 0.11 | 0.13 | 0.61 | 0.74 |
| `rules` | 250 | 0.10 | 0.13 | 0.56 | 0.73 |
| `list` | 50 | 1.53 | 6.02 | 3.48 | 46.6 |
| `rbac` | 50 | 0.16 | 13.5 | 4.21 | 54.1 |
| `team`, with a log of decisions | 250 | 0.12 | 0.19 | 0.39 | 1.06 |
| `rbac`, with a log of decisions | 50 | 0.18 | 13.6 | 0.56 | 73.2 |

A round at 50 requests per second has only 200 requests, so its p99 is close to its slowest request. It differed between rounds by up to 19 times for rego-rust-server and 2.4 times for OPA.

Memory of the container at the end of the run:

| Workloads | rego-rust-server | OPA |
|---|---|---|
| All four, without a log | 42 MiB | 89 MiB |
| `team` and `rbac`, with a log | 25 MiB | 217 MiB |

The servers with a log didn't get the 150 KB bodies of `list`.

- **Log of decisions:** each decision with its input and result, as OPA's decision log event, to a file. rego-rust-server has a destination of the type [`file`](audit-log.md#destinations), and OPA `decision_logs.console`. Neither lost a record: 352,247 records for 352,203 responses, and 81,825 for 81,632. The others are for requests that were still open when a round ended.
- **Settings:** the defaults of both servers. OPA also had `--log-level error`, because it logs every request by default, and `--disable-telemetry`. One server had the policies and data of all four workloads.
- **Load:** [oha](https://github.com/hatoo/oha) 1.17.0 on two other CPUs, over a Docker network, without TLS: `oha -z 4s -c 32 -m POST -T application/json -D <body> <URL>`. For the latencies, `-c 16 -q <requests/s> --latency-correction` in place of `-c 32`.
- **Warm-up:** each server got rounds of 3 seconds for each workload until two in a row differed by less than 5%.
- **Rounds:** three of 4 seconds for each figure, on December 25, 2026. The tables have the median of the three. The requests per second of the three rounds differed by at most 8%.
- Before the run, each server had to allow one request and deny another for each workload.

## Workloads

| Workload | Policy and input |
|---|---|
| `team` | Two `allow` definitions. The first applies: it checks that the user is in the `members` of the resource's team in `data.teams`. |
| `list` | Checks whether a group is among the 10,000 groups in the input. It isn't, so a loop reads all of them. |
| `rbac` | Checks 1,000 roles and 10,000 bindings. The 5,000th binding allows. |
| `rules` | 1,000 rules, each with `input.action == "..."` |
| `prefixes` | 1,000 rules, each with `startswith(input.action, "...")` |
| `scan` | 1,000 rules, each with `contains(input.action, "...")`, which OPA's rule index doesn't cover |

Write the policy, data, and input of every workload to a folder:

```sh
cargo run --release -p rego-rust-bench --bin speed -- --write <folder>
```

## Method

One measurement is one evaluation of a loaded policy on parsed data and input. It includes building the result and reading the answer from it, and excludes loading, compiling, and JSON parsing.

- **rego-rust:** `Engine::eval` with the default limits.
- **regorus interpreter:** `CompiledPolicy::eval_with_input`, which its documentation gives for a compiled policy. The time includes copying the reference to the input. The regorus README keeps one `Engine` and sets each input instead. The two differ by at most 7% on the first four workloads. Use `-e regorus-engine` to time the second.
- **regorus VM:** one VM, with `set_input` and `execute` for each evaluation, as in the benchmark in the regorus repository. The default limit of 25,000 instructions stops `list` and `rbac`, so it is raised to 100 million.
- **OPA:** `opa bench`, which prepares the query once. The tables use OPA's `rego_query_eval` timer. The mean time of the whole `opa bench` operation is 19 µs for `team`, 2,441 for `list`, 10,579 for `rbac`, 14 for `rules`, 15 for `prefixes`, and 815 for `scan`.

rego-rust and regorus are compiled into one binary with the same optimization level and allocator. regorus has its default features. The benchmark checks the answers of both before it times them.

### Machine

- Three cores of an Intel Xeon Platinum 8375C at 2.9 GHz, Linux 6.18, Rust 1.100.0.
- One run on December 25, 2026, with the engine shortly before the release of 0.1.0, and no other significant work on the machine. The load average was 2.9 at the start, from earlier work, and 1.9 at the end.
- Each engine ran alone for 10 seconds per workload, one after another. OPA ran five times for about a second each, and the tables have the middle of the five results.
- The [loading times](#policy-loading) are from a second run, within an hour of the first.

The figures in [Speed improvements](speed-improvements.md) come from the same two runs, except the [slow inputs](speed-improvements.md#slow-inputs), whose "before" times are from this machine on December 24.

### Not measured

- Policies other than these six, which were written for this benchmark. Benchmark your own.
- Cold CPU caches. Every evaluation uses the same data.
- Throughput on several cores. All figures of the engine are for one thread, and those of the HTTP server for one CPU.

## Run the benchmarks

All six workloads and all engines, in about seven minutes:

```sh
sh crates/rego-rust-bench/speed.sh -t 10
```

One workload and one engine (`ours` is rego-rust):

```sh
sh crates/rego-rust-bench/speed.sh -t 1 -w scan -e ours
```

JWT verification:

```sh
sh crates/rego-rust-bench/speed.sh -t 10 -e "ours opa" \
  -w "token-hs256 token-rs256 token-es256 token-decode-verify"
```

The script runs OPA from a Docker image, where it can't read the peak memory. Set `OPA=<path>` to use a local binary. To run on a machine without Rust, copy `target/speed/speed` to it and set `SPEED=<path>`.

Each output line includes the load average at that time. The lines for rego-rust also have the figures for new input and first evaluations. Figures from different machines aren't comparable.
