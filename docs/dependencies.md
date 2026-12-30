# Dependencies

- [Required crates](#required-crates)
- [Optional crates](#optional-crates)
- [HTTP server](#http-server)
- [C compiler](#c-compiler)
- [Number of crates and their licenses](#number-of-crates-and-their-licenses)

## Required crates

| Crate | Purpose |
|---|---|
| `num-bigint`, `num-integer`, `num-traits` | Arbitrary-precision integers |
| `regex` | Linear-time regular expressions |
| `aho-corasick` | Multi-pattern string search. Also a dependency of `regex`. |
| `memchr` | Byte search in strings that aren't UTF-8. Also a dependency of `regex`. |
| `serde_json`, `serde_core` | JSON parsing with the original number literals. See [serde_json compatibility](../README.md#serde_json-compatibility). |
| `saphyr-parser` | YAML parsing. The YAML writer is part of rego-rust. |
| `jiff` | Dates and time zones, with a bundled time zone database |
| `base64` | Encoding functions |
| `stacker` | Stack growth for deeply nested policies and values |

## Optional crates

| Crate | Feature | Purpose | License |
|---|---|---|---|
| `aws-lc-rs` | `crypto`, `network`, `fips-aws-lc` | Signatures, digests, HMAC, public key derivation, random numbers, and TLS cryptography | ISC AND (Apache-2.0 OR ISC) |
| `hmac`, `md-5`, `sha1`, `sha2` | `digests` | HMAC and digest functions | MIT OR Apache-2.0 |
| `openssl` | `fips` | Digests, HMAC, signatures, public key derivation, and random numbers from an [OpenSSL FIPS module](fips.md) | Apache-2.0 |
| `der` | `crypto`, `fips`, `fips-aws-lc` | DER length parsing in certificates and keys | Apache-2.0 OR MIT |
| `zeroize` | `crypto`, `fips`, `fips-aws-lc` | Clearing private keys from memory | Apache-2.0 OR MIT |
| `apollo-compiler` | `graphql` | GraphQL schema and query validation | MIT OR Apache-2.0 |
| `ureq` | `network` | Blocking HTTP client, without an async runtime | MIT OR Apache-2.0 |
| `rustls` | `network` | TLS and server certificate verification | Apache-2.0 OR ISC OR MIT |
| `rustls-native-certs` | `network` | Loading the system's CA certificates | Apache-2.0 OR ISC OR MIT |

The `json-schema` feature adds no crates. To build without a feature, see [Cargo features](reference.md#cargo-features).

## HTTP server

[`rego-rust-server`](server.md) is a crate of its own, so the library doesn't depend on these:

| Crate | Purpose | License |
|---|---|---|
| `hyper`, `hyper-util`, `http-body-util` | HTTP/1.1 | MIT |
| `tokio` | Connections, timeouts, and signals | MIT |
| `rustls`, `tokio-rustls` | TLS and client certificates | Apache-2.0 OR ISC OR MIT, MIT OR Apache-2.0 |
| `rustls-native-certs` | The system's CA certificates, for the bundle service | Apache-2.0 OR ISC OR MIT |
| `aws-lc-rs` | TLS cryptography, signatures of bundles, hashes of files and tokens, and random IDs | ISC AND (Apache-2.0 OR ISC) |
| `x509-cert` | Subject, validity, and key usage of client certificates, and the kind of keys for bundles | Apache-2.0 OR MIT |
| `base64` | Signatures of bundles | MIT OR Apache-2.0 |
| `flate2` | Compressed bodies and bundles | MIT OR Apache-2.0 |
| `tar` | Bundles | MIT OR Apache-2.0 |
| `authzen-rust`, `tower-service` | AuthZEN requests and responses. `authzen-rust` is in [`vendor`](../vendor/README.md). | Apache-2.0, MIT |
| `audit-log` | [Audit log](audit-log.md), also in `vendor`. Its HTTP destinations use `ureq`. | Apache-2.0 |
| `serde`, `serde_json` | Settings and records of the audit log | MIT OR Apache-2.0 |
| `tracing`, `tracing-subscriber` | Logs | MIT |

Only the tests use `rcgen`, to create certificates, and `authzen-rust-conformance`, which is also in `vendor`.

## C compiler

Every build needs a C compiler, because `stacker` depends on `psm`. The `crypto` and `network` features also use it to build AWS-LC, which is written in C and assembly.

The `fips` feature needs the headers of OpenSSL 3.5 or later, and `pkg-config` to find them. It links to the system's `libcrypto` and `libssl`, and doesn't build OpenSSL.

The `fips-aws-lc` feature uses the FIPS build of AWS-LC, from the crate `aws-lc-fips-sys` or [built separately](fips.md#aws-lc). To compile it, the crate also needs CMake and Go.

## Number of crates and their licenses

rego-rust, its server, and the crates in `vendor` don't count, nor do crates that are used only at build time:

| Build | Crates, including transitive dependencies |
|---|---|
| No features | 28 |
| `fips` and `json-schema` | 36 |
| Default features | 94 |
| Default features and `network` | 108 |
| `rego-rust-server` | 145 |

All crates in a default build are available under the MIT license, except `aws-lc-rs` and `aws-lc-sys`:

| Crate | Added by | License |
|---|---|---|
| `aws-lc-rs` | `crypto`, `network` | `ISC AND (Apache-2.0 OR ISC)` |
| `aws-lc-sys` | `crypto`, `network` | `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` |
| `rustls-webpki`, `untrusted` | `network` | ISC |
| `subtle` | `network` | BSD-3-Clause |

With `fips`, `openssl` is only available under Apache-2.0.

The data in `unicode-ident` is also under the Unicode-3.0 license.

List the license of each crate in a default build:

```sh
cargo tree --locked -p rego-rust -e normal --prefix none -f "{l} | {p}"
```

`jsonpath-rust` has no license in this list, because its manifest names only a file: the MIT license.

Collect the license texts of the crates in one file, for rego-rust with all features and for the server:

```sh
sh scripts/licenses.sh .local/licenses.txt
sh scripts/licenses.sh .local/server-licenses.txt rego-rust-server
```

The server's container image has these texts in `/licenses`, with the texts of Rust's standard library. Pass them on with a program that you build and distribute.

The script fails if a crate has no license text. It leaves out crates that are used only at build time, and crates for other platforms.
