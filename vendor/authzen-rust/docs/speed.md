# Benchmarks

Requests over HTTP to servers with an AuthZEN API, and to an HTTP server that returns the same bytes for each request ("HTTP only"). Each server had one CPU. Each figure is for the HTTP server and the policy engine of a product together. **authzen-rust has no policy engine:** its policy here is a Rust function, so its figures are the cost of the AuthZEN API alone. Compare the other products with [rego-rust-server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md) and [xacml-rust-server](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md), which use the same `PdpService` with a policy engine, and evaluate the same policies as OPA and AuthzForce.

## Servers

"Requests/s" and "CPU per request" are at the highest rate. The latencies and the memory are at 250 requests, or 50 batches, per second. With several rounds, each cell has their median, with the lowest and highest round in parentheses.

<!-- servers: written by bench/table.py -->
### Evaluation

| Server | Requests/s | CPU per request, µs | Median, ms | p99, ms | Memory, MiB |
|---|---|---|---|---|---|
| HTTP only | 111,642 (111,059 to 116,545) | 8.83 (8.51 to 8.84) | 0.07 (0.07 to 0.07) | 0.60 (0.32 to 0.95) | 1.06 |
| authzen-rust | 65,718 (65,113 to 65,918) | 15.2 (15.1 to 15.3) | 0.09 (0.08 to 0.09) | 0.50 (0.22 to 0.68) | 1.54 |
| AuthzForce | 13,758 (13,449 to 13,808) | 72.7 (72.5 to 74.3) | 0.15 (0.14 to 0.15) | 0.87 (0.48 to 0.87) | 435 |
| Cerbos | 4,115 (4,097 to 4,139) | 244 (242 to 245) | 0.34 (0.34 to 0.34) | 1.91 (1.80 to 2.17) | 41.8 |
| Keycloak | 2,826 (2,806 to 2,953) | 356 (340 to 357) | 0.49 (0.48 to 0.50) | 1.57 (1.02 to 1.59) | 683 |
| OPA | 4,147 (4,112 to 4,167) | 242 (241 to 244) | 0.24 (0.24 to 0.24) | 1.05 (0.89 to 1.12) | 14.2 |
| OpenFGA | 5,950 (5,934 to 5,981) | 168 (167 to 169) | 0.26 (0.26 to 0.27) | 1.01 (0.72 to 1.10) | 22.6 |
| rego-rust-server | 18,775 (18,710 to 18,803) | 53.3 (53.2 to 53.4) | 0.12 (0.12 to 0.12) | 0.34 (0.32 to 0.84) | 3.23 |
| Topaz | 8,683 (8,621 to 8,859) | 115 (113 to 116) | 0.20 (0.20 to 0.21) | 0.62 (0.52 to 0.64) | 12.9 |
| xacml-rust-server | 25,826 (25,686 to 25,913) | 38.7 (38.6 to 38.9) | 0.10 (0.10 to 0.12) | 0.33 (0.27 to 0.59) | 2.57 |

### Batch of 50

| Server | Requests/s | CPU per request, µs | Median, ms | p99, ms | Memory, MiB |
|---|---|---|---|---|---|
| HTTP only | 83,552 (83,419 to 83,807) | 10.1 (9.82 to 10.2) | 0.11 (0.11 to 0.11) | 0.48 (0.41 to 0.68) | 1.14 |
| authzen-rust | 4,839 (4,754 to 4,892) | 207 (205 to 211) | 0.36 (0.36 to 0.38) | 1.16 (1.16 to 2.82) | 2.92 |
| Cerbos | 805 (801 to 814) | 1,262 (1,245 to 1,270) | 1.31 (1.28 to 1.33) | 3.31 (2.38 to 3.93) | 40.9 |
| Keycloak | 1,302 (1,250 to 1,325) | 775 (760 to 804) | 1.20 (1.18 to 1.24) | 2.76 (2.37 to 4.21) | 962 |
| OPA | 129 (127 to 129) | 8,481 (8,381 to 8,519) | 8.07 (7.98 to 8.39) | 14.0 (13.4 to 14.9) | 17.3 |
| OpenFGA | 944 (933 to 945) | 1,071 (1,069 to 1,079) | 1.15 (1.15 to 1.16) | 2.56 (2.52 to 2.92) | 24.7 |
| rego-rust-server | 1,936 (1,918 to 1,951) | 518 (514 to 523) | 0.69 (0.69 to 0.70) | 3.77 (2.33 to 9.95) | 7.20 |
| Topaz | 1,078 (1,034 to 1,083) | 935 (930 to 974) | 0.93 (0.89 to 0.96) | 2.54 (2.50 to 2.87) | 13.4 |
| xacml-rust-server | 1,438 (1,436 to 1,439) | 698 (698 to 699) | 0.85 (0.85 to 0.86) | 2.31 (1.62 to 2.78) | 3.24 |

### Resource search

| Server | Requests/s | CPU per request, µs | Median, ms | p99, ms | Memory, MiB |
|---|---|---|---|---|---|
| HTTP only | 112,679 (112,328 to 115,644) | 8.73 (8.57 to 8.74) | 0.07 (0.07 to 0.08) | 0.33 (0.17 to 1.12) | 1.15 |
| authzen-rust | 57,944 (57,647 to 59,320) | 17.2 (16.8 to 17.3) | 0.09 (0.08 to 0.09) | 0.41 (0.25 to 0.43) | 2.92 |
| OPA | 4,220 (4,125 to 4,225) | 238 (237 to 243) | 0.24 (0.24 to 0.24) | 1.20 (0.92 to 1.44) | 17.2 |
| OpenFGA | 4,670 (4,600 to 4,672) | 215 (214 to 218) | 0.30 (0.30 to 0.30) | 1.17 (1.14 to 1.29) | 24.3 |
| Topaz | 6,902 (6,857 to 6,915) | 145 (145 to 146) | 0.23 (0.22 to 0.23) | 0.81 (0.81 to 0.94) | 13.9 |
<!-- end of servers -->

## Library

Time of one call in one thread, without a network. The median of 5 rounds of 1 second, with the lowest and highest round in parentheses:

<!-- library: written by bench/table.py -->
| Call | Median, µs | 99th percentile, µs |
|---|---|---|
| `PdpService`, evaluation | 5.38 (5.23 to 5.40) | 9.28 (7.55 to 9.71) |
| `PdpService`, batch of 50 | 154.46 (153.13 to 158.80) | 274.08 (208.16 to 290.62) |
| `PdpService`, resource search | 6.28 (6.24 to 6.31) | 10.56 (10.10 to 11.42) |
| `EvaluationRequest::from_slice` | 1.26 (1.25 to 1.28) | 2.19 (1.89 to 2.38) |
| `EvaluationsRequest::from_slice`, batch of 50 | 84.61 (84.47 to 93.03) | 131.79 (114.78 to 163.53) |
| `EvaluationRequest` to JSON | 0.14 (0.14 to 0.14) | 0.27 (0.21 to 0.32) |
| `Decision::from_slice` | 0.17 (0.17 to 0.17) | 0.28 (0.24 to 0.31) |
| The policy alone | 0.07 (0.07 to 0.08) | 0.13 (0.13 to 0.17) |
| Nothing, which is the cost of the clock | 0.02 (0.02 to 0.02) | 0.03 (0.02 to 0.03) |
<!-- end of library -->

`PdpService` includes reading the body, the [strict JSON parser](reference.md#strict-parsing), a tokio task with a deadline for each evaluation, the policy, and the response. The policy is a Rust function that compares strings.

## Requests

| Name | Request |
|---|---|
| Evaluation | `alice` reads `record-1`: 110 bytes, without `properties` |
| Batch of 50 | The 8 combinations of 2 users, `read` and `write`, and 2 records, in turn, without default values: 5,543 bytes |
| Resource search | The records that `alice` can read, which are both records: 94 bytes |

The policy and data are those of the [certification scenario](https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html): 2 users and 2 records. `bench/check.py` checks 11 single decisions, the 50 decisions of the batch, and the results of the search with every PDP before the first measurement.

## Compared servers

Each figure is for a policy engine and its HTTP server together, with the settings in [`bench/`](../bench) at commit `be2427f`:

| Server | Version | What decides |
|---|---|---|
| authzen-rust | 0.1.0, commit `99017b4` | [`certification-pdp`](../crates/certification-pdp/src/main.rs): `PdpService` on hyper, with the policy as a Rust function. There's no policy engine. |
| [AuthzForce AuthZEN PDP](https://github.com/authzforce/authzen) | 0.2.0 | An XACML policy |
| [Cerbos](https://github.com/cerbos/cerbos) | 0.58.0 | A resource policy with CEL conditions |
| [Keycloak](https://github.com/keycloak/keycloak) | 26.8.4, feature `authzen` | Scope permissions in its database (H2, in memory) |
| [OPA](https://github.com/open-policy-agent/opa) with [opa-authzen-plugin](https://github.com/dyokto/opa-authzen-plugin) | Plugin 0.14.0, with OPA 1.23.3 | A Rego policy |
| [OpenFGA](https://github.com/openfga/openfga) | 1.23.1, experiment `authzen` | Relationship tuples, in memory |
| [rego-rust-server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md) | 0.1.0, commit `178bb84` | The Rego policy of OPA |
| [Topaz](https://github.com/aserto-dev/topaz) | 0.33.32 | Relations in its directory (a bbolt file) |
| [xacml-rust-server](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md) | 0.1.0, commit `b548d8c` | The XACML policy of AuthzForce |
| HTTP only | `examples/floor.rs` | Nothing. It reads the body, and returns the same 17 bytes each time, on the HTTP server of `certification-pdp`. |

These differences limit the comparison:

- An engine that evaluates a policy language, or reads relationships from a store, does more than a compiled Rust function. The figures of authzen-rust are the cost of the AuthZEN layer. Add the time of your own engine.
- Keycloak verifies an access token on each request. The others run without authentication.
- The AuthzForce AuthZEN PDP has only the Access Evaluation API. Cerbos, Keycloak, rego-rust-server, and xacml-rust-server have no Search APIs.
- Cerbos, OpenFGA, and Topaz pass each request from an HTTP gateway to a gRPC server in the same process.
- Every server logged warnings or errors only, and no decisions. Cerbos logs each request by default.
- rego-rust-server and xacml-rust-server implement AuthZEN with the `PdpService` of this repository, with a TCP listener, limits, and a policy engine of their own.

## Method

- **Machine:** Intel Xeon Platinum 8375C, 2 cores with 2 threads each, Linux 6.18.
- **Isolation:** Each server had one CPU (one thread of a core) and 2 GB of memory. [oha](https://github.com/hatoo/oha) 1.17.0 sent the requests over HTTP/1.1 without TLS from the other core. The other servers were paused.
<!-- conditions: written by bench/table.py -->
- **Rounds:** 3. Each round measures every server once, and starts with a different one.
- **Other work:** With all servers paused, the machine used at most 0.23 of its CPUs.
- **Warm-up:** Before each measurement, loads of 5 seconds with 32 connections until three in a row differed by less than 5%. For the servers on a JVM (AuthzForce and Keycloak), at least 60 seconds, and until the mean of those three was less than 2% above the mean of the three before. The longest warm-up was 200 seconds.
- **Load generator:** "HTTP only" used 82% to 99% of its CPU at the highest rate.
<!-- end of conditions -->
- **Highest rate:** 5 seconds with 32 connections, each of which sends its next request after the response.
- **CPU per request:** CPU time of the container in those 5 seconds, divided by the number of responses.
- **Latency:** 5 seconds with 16 connections at a fixed rate, which is 250 requests per second, or 50 batches. It includes the time that a request waits for a free connection.

Limits of these figures:

- They come from one machine. Figures from different machines aren't comparable.
- The data is small. Policies with many rules, and stores with many users, weren't measured. Benchmark your own.
- With one CPU, the garbage collectors of Go and Java, and the JIT compiler of Java, compete with the requests.
- TLS, authentication (except for Keycloak), and several CPUs weren't measured.

## Run the benchmark

It needs Linux with cgroup v2, Docker with Compose, Python 3, Cargo, and about 5 GB of memory. Set `SERVER_CPU` and `LOAD_CPUS` to CPUs that don't share a core (`lscpu --extended`):

```sh
SERVER_CPU=3 LOAD_CPUS=0,2 sh bench/run.sh -s 5
```

Build the images of rego-rust-server and xacml-rust-server from the Dockerfiles in their repositories first. `REGO_RUST_SERVER` and `XACML_RUST_SERVER` are the names of the images, if they aren't `rego-rust-server` and `xacml-rust-server`.

Three rounds take about an hour. It exits with 1 if a decision is wrong, or if a server returns a status other than 200. `target/bench/rounds.jsonl` has each measurement. To write the tables into this page and the README:

```sh
python3 bench/table.py target/bench docs/speed.md README.md
```

The containers run without internet access, from images that `bench/compose.yaml` pins by digest, except for those that you built.

The library alone:

```sh
cargo run --release -p certification-pdp --example cost -- 1 5
```
