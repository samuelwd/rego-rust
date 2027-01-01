# FIPS mode

- [Compliance](#compliance)
- [Choose a module](#choose-a-module)
- [AWS-LC](#aws-lc)
- [rego-rust-server](#rego-rust-server)
- [OpenSSL](#openssl)
  - [Configure OpenSSL](#configure-openssl)
  - [Checks of the module](#checks-of-the-module)
- [What FIPS mode refuses](#what-fips-mode-refuses)
- [What the module doesn't report as approved](#what-the-module-doesnt-report-as-approved)
- [What runs outside the module](#what-runs-outside-the-module)
- [Speed](#speed)
- [Run the tests](#run-the-tests)

With one of two Cargo features, rego-rust uses a FIPS 140-3 validated module for all cryptographic operations of built-in functions. The build contains no other cryptography that they could use.

For the server, see [rego-rust-server](#rego-rust-server).

## Compliance

These modules can do the cryptography in FIPS mode:

| | AWS-LC | OpenSSL |
|---|---|---|
| Module | AWS-LC 4 Cryptographic Module (static) | OpenSSL FIPS Provider |
| Version | 4.0.0 | 3.5.9 |
| Certificate | [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), FIPS 140-3, Level 1 | [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), FIPS 140-3, Level 1 |
| Status on December 30, 2026 | Active until November 18, 2031 | Active until November 12, 2031 |
| Tested systems | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors | Ubuntu, Debian 11.5 and 12, FreeBSD, Windows, and macOS, on the processors in the security policy |
| Security policy | [140sp5596](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf) | [140sp5586](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf) |

The Rust libraries between rego-rust and the module aren't covered by its certificate:

| Library | Purpose |
|---|---|
| `aws-lc-rs` | Rust API of AWS-LC |
| `aws-lc-fips-sys` | Compiles AWS-LC's module, or links the one that you built |
| `rustls`, `rustls-webpki` | TLS, and the checks of its certificates, with the algorithms of `aws-lc-rs` |
| `openssl` | Rust API of OpenSSL |

If you must use validated cryptography:

1. **Version:** Use the version that the certificate names. By default, a build with AWS-LC compiles a later version, which this certificate doesn't cover. [Link the certified version](#aws-lc) instead. For OpenSSL, install 3.5.9. The FIPS module of another vendor, such as a Linux distribution, needs a certificate of its own.
2. **System:** Run your program on a system that the security policy lists. The [image](#image) of the server contains Amazon Linux 2023, but uses the kernel and processor of its host.
3. **Assessor:** Ask your assessor about [two steps of TLS](#what-the-module-doesnt-report-as-approved) with AWS-LC, and about [HMAC-SHA-1 and RSA keys with a small exponent](#what-fips-mode-refuses) if your policies use them.

## Choose a module

| | `fips-aws-lc` | `fips` |
|---|---|---|
| Module | AWS-LC FIPS | OpenSSL FIPS Provider |
| `http.send` and `net.lookup_ip_addr` | Yes, with the feature `network` | No |
| Where the module is | In your program | A file that your program loads and configures |
| Systems | Linux | Those with OpenSSL 3.5 or later. Tested on Linux x86-64. |

If your program already uses one of these modules, choose the same one. Otherwise, choose `fips-aws-lc` if your policies call `http.send`, and `fips` if your program must use the OpenSSL module of its system.

`fips` can't be used with `network`: with TLS 1.3, the TLS library creates the nonces of AES-GCM, and OpenSSL's module doesn't approve encryption with a nonce from outside the module. AWS-LC's module has approved functions for TLS that control the nonces inside the module.

Both features replace `crypto` and `digests`, which are default features, so set `default-features = false`. A build with a feature that can't be combined fails with an error that names it. Cargo combines the features of all crates in a build: if another dependency uses rego-rust with its default features, the build fails with the same error.

Other crates in your program can still bring their own cryptography. List them with `cargo tree -e normal,build`.

## AWS-LC

```toml
[dependencies]
rego-rust = { version = "0.4", default-features = false, features = ["fips-aws-lc", "graphql", "json-schema", "network"] }
```

By default, the build compiles AWS-LC FIPS from the crate `aws-lc-fips-sys`, with CMake, Go, and a C compiler. **The crate contains a later version than the one that the certificate names** (releases 0.14 of the crate contain 4.1.0 to 4.3.0, not 4.0.0).

For the certified version, build it first, on Amazon Linux 2023. [`build-aws-lc-fips.sh`](../scripts/build-aws-lc-fips.sh) downloads the source that the security policy names, checks its digest, builds it with the policy's commands, and prints two settings for `cargo build`. The script needs Rust, CMake, Go, Perl, a C and C++ compiler, curl, and unzip. Run it in a clone of this repository, and `cargo build` in your own project with the two settings:

```sh
sh scripts/build-aws-lc-fips.sh <new folder>
export AWS_LC_FIPS_SYS_SYSTEM_DIR=<absolute path of the new folder>/module
export AWS_LC_FIPS_SYS_SYSTEM_BINDINGS=<absolute path of the new folder>/bindings.rs
cargo build --release
```

Use absolute paths, as the script prints them.

Without the two settings, `aws-lc-fips-sys` looks for an installed AWS-LC with `OPENSSL_DIR` and `pkg-config` before it compiles its own source. To turn off this search, set `AWS_LC_FIPS_SYS_USE_SYSTEM=0`.

If `bindgen` doesn't compile because `ParseQuote` isn't implemented, it and `prettyplease` have different versions of `syn` in your `Cargo.lock`. Run `cargo update -p prettyplease` if `bindgen` has `syn` 3, or `cargo update -p prettyplease --precise 0.2.37` if it has `syn` 2.

There's nothing to configure at run time. The module tests itself when the program starts and before the first use of an algorithm. If a test fails, it ends the process.

- **Check when loading:** The load functions and `Engine::query` return `LoadError` with `LoadCode::Fips` if the linked AWS-LC isn't a FIPS build.
- **Operations that aren't approved:** rego-rust refuses them, because the module performs some of them without an error. See [What FIPS mode refuses](#what-fips-mode-refuses).
- **TLS of `http.send`:** TLS 1.3, and TLS 1.2 with the extended master secret. The cipher suites use AES-GCM, the groups are X25519MLKEM768, P-256, and P-384, and signatures use ECDSA, Ed25519, ML-DSA, or RSA. The call fails with a TLS error if the server offers only X25519 or ChaCha20-Poly1305, or if its certificate or the certificate of one of its CAs has an RSA key with an odd number of bits. `tls_insecure_skip_verify` turns off all checks of certificates, including this one.
- **`aws-lc-sys` in `cargo tree`:** With `network`, rustls also depends on `aws-lc-sys`, which is AWS-LC without FIPS. No code uses it, and the finished program doesn't contain it.

## rego-rust-server

In FIPS mode, [`rego-rust-server`](server.md) uses AWS-LC's module for everything: TLS, tokens, the signatures and digests of bundles, page tokens of AuthZEN, the audit log and its receivers, and policies.

### Image

[`Dockerfile.fips`](../crates/rego-rust-server/Dockerfile.fips) builds the certified version of the module and the server on Amazon Linux 2023, and the image has the same system. Requires Docker with BuildKit.

```sh
docker build -f crates/rego-rust-server/Dockerfile.fips -t rego-rust-server:fips .
```

Use the image like [the image without FIPS mode](deployment.md#image). It's larger, because it contains Amazon Linux. The licenses are in `/usr/share/rego-rust-server`.

### Program

With the two settings of [`build-aws-lc-fips.sh`](#aws-lc):

```sh
cargo build --release --locked -p rego-rust-server --no-default-features --features fips-aws-lc
```

### What differs

- The server doesn't start without the module, or if its TLS settings aren't those of FIPS mode.
- The log has the line `all cryptography uses AWS-LC's FIPS module` after the start, and `/health` on the [listener for monitoring](server.md#monitoring) has `"fips":true`.
- Clients need TLS 1.2 with the extended master secret, or TLS 1.3, with AES-GCM and one of the groups [above](#aws-lc). Other clients can't connect, and neither can a client whose certificate has an RSA key with an odd number of bits. The same applies to bundle services and receivers of the audit log.
- `--tls-key` and `--bundle-verify-key` refuse an RSA key with an odd number of bits.
- For policies, see [What FIPS mode refuses](#what-fips-mode-refuses).

## OpenSSL

- OpenSSL 3.5 or later, with its headers and `pkg-config` to build rego-rust
- An OpenSSL FIPS Provider

```toml
[dependencies]
rego-rust = { version = "0.4", default-features = false, features = ["fips", "graphql", "json-schema"] }
```

### Configure OpenSSL

Your program or its environment loads the module. rego-rust doesn't load a provider, and doesn't change the OpenSSL settings of the process. For example, set `OPENSSL_CONF` to a file like this, with the configuration that `openssl fipsinstall` wrote:

```ini
config_diagnostics = 1
openssl_conf = init
.include /usr/local/ssl/fipsmodule.cnf

[init]
providers = providers
alg_section = algorithms

[providers]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithms]
default_properties = fips=yes
```

- **`default_properties = fips=yes`:** Required, even if the module is the only provider. Without it, rego-rust doesn't load any policy.
- **`base`:** Reads and writes keys. It has no cryptography.
- **`default`:** Not needed. If your program loads it too, it can't answer while `default_properties` is `fips=yes`.
- **Other providers:** One whose algorithms claim `fips=yes` is refused if it has a digest or a kind of key that rego-rust uses, wherever it is in the list.

### Checks of the module

With `fips`, rego-rust checks the module when it loads policies, when it prepares a query, and before each cryptographic operation. If another provider offers a digest or a kind of key that the operation uses, the check fails.

Each check empties OpenSSL's error queue of the current thread. If your program calls OpenSSL itself, read its errors before it calls rego-rust.

| Failed check | Result |
|---|---|
| In `Engine::load` and the other load functions, before they read a policy | `LoadError` with `LoadCode::Fips` |
| In `Engine::query` and `Engine::query_with` | `LoadError` with `LoadCode::Fips` |
| During an evaluation | `EvalError` with `EvalCode::Fips`, also behind `not` and without strict mode |

Both codes are `fips_module_unavailable` as text. The message says which check failed, and has OpenSSL's error codes if there are any. There is no fallback to another implementation.

Random numbers always come from the module, even if your program or the OpenSSL configuration sets another generator.

The checks don't detect:

- **OpenSSL engines:** An engine that your program makes the default for digests, signatures, or keys is used instead of the module, even for a digest requested with `provider=fips`. Don't load one. OpenSSL has deprecated engines since 3.0.
- **Signatures, MACs, and ECDH of another provider:** The `openssl` crate can't request these by property. OpenSSL uses them only from a provider that also has the kind of key, which the checks refuse.
- **Changes during an operation:** A change of the default properties or providers between a check and its operation. Set the properties and load the providers at startup, and don't load another provider afterward.
- **The module itself:** The checks rely on the properties `provider=fips` and `fips=yes`. A provider that states both for its algorithms can't be told apart from the module. The checks also can't tell whether the file is the validated module, or whether it's configured as its security policy requires.

## What FIPS mode refuses

| Refused | Functions | Result |
|---|---|---|
| MD5 | `crypto.md5`, `crypto.hmac.md5` | The policy fails to load with `unsupported`. |
| HMAC key of less than 14 bytes | `crypto.hmac.*`, `io.jwt.verify_hs*`, `io.jwt.decode_verify`, `io.jwt.encode_sign`, `io.jwt.encode_sign_raw`, `providers.aws.sign_req` | `eval_internal_error` |
| RSA key of less than 2,048 bits | Verifying with `io.jwt.*` and in certificate chains. Signing with such a key is refused in every build. | `eval_internal_error` |
| RSA key with an odd number of bits | Every function that signs or verifies with the key | `eval_internal_error` |
| X25519 private key | `crypto.parse_private_keys`, `crypto.x509.parse_keypair` | `eval_internal_error` |
| Any other key that the module refuses | All | `eval_internal_error` |

`eval_internal_error` ends the evaluation with and without strict mode, so `not io.jwt.verify_rs256(...)` can't become true because of a refusal. A policy that needs one of these gets no decision. A refused `tls_client_key` of `http.send` has the same result.

**If FIPS mode refuses the TLS connection to a server, `http.send` fails as it does for a server that is down:** the call is undefined, or an error in strict mode. A rule such as `allow if not http.send(...)` can then become true. Don't write policies that allow a request because `http.send` failed.

RSA keys with a public exponent of 65,536 or less, such as 3, are accepted. The module reports them as approved, but FIPS 186-5 requires a larger exponent.

These behave the same in every build:

| Input | Result |
|---|---|
| Certificate signed with SHA-1 or MD5 | The signature is invalid, so the chain is too. |
| Token with ES256K, or any other algorithm that OPA doesn't have | Rejected |
| secp256k1 key | The call fails: undefined, or an error in strict mode. |
| P-224 key, and Ed25519 public key in a non-canonical encoding | `eval_internal_error` |

`crypto.sha1` and `crypto.hmac.sha1` work. The module has both, and a policy can use them for something other than a signature. The security policy of AWS-LC's module lists HMAC-SHA-1 both as approved and as not approved. If your policies use `crypto.hmac.sha1`, ask your assessor.

Except for these refusals, results are the same as with the default features.

## What the module doesn't report as approved

AWS-LC's module has an indicator that shows whether an operation was approved. In the certified version, it reports approval for the hashes, HMACs, signatures, key exchanges, and record encryption that this mode uses, and for the derivation of the extended master secret in TLS 1.2. It doesn't report approval for two steps of a TLS connection:

- **TLS 1.2:** The derivation of the record keys and of the Finished messages.
- **TLS 1.3:** HKDF-Extract.

The module does both steps. Its security policy lists HKDF and the TLS 1.2 key derivation with the extended master secret as approved algorithms, but also says that the indicator shows which services are approved. If you must show that every step is approved, ask your assessor about these two.

## What runs outside the module

With both features:

- **Key parsing:** rego-rust and the module's library decode ASN.1, PEM, and JSON Web Keys, and pass the numbers to the module.
- **RSA private keys, when parsed or without `dp`, `dq`, or `qi`:** The `num-bigint` crate checks the key and computes these three numbers from it, not in constant time. To sign, use a JSON Web Key that has all three.
- **`rand.intn` and the seeds of hash tables:** They have no security function. They come from the Rust standard library and, with `graphql`, from the `getrandom` crate. `uuid.rfc4122` uses random numbers from the module.

With `fips-aws-lc` only:

- **Certificates of TLS connections:** rustls and its `webpki` crate read and check them. The module verifies the signatures.

With `fips` only:

- **EC keys:** `libcrypto` checks that a point is on P-256, P-384, or P-521 when it decodes a public key, or the public part of a private one. rego-rust checks that a private key is in the range of the curve. rego-rust checks P-224, whose keys can only be parsed.
- **RSA private keys, before signing:** `libcrypto` checks with big-number arithmetic that the parts of the key belong together.
- **EC private keys:** The `x` of the public key comes from the module, by ECDH with the curve's base point. rego-rust computes the two possible values of `y`, and the module verifies a signature to select one.

## Speed

With `fips-aws-lc`, the functions are as fast as with the default features, within 0.5 µs. `rego-rust-server` needs about 9% more CPU time for a new TLS connection with one decision, and about 1% more for a decision on an open connection.

With `fips`, most calls take 3 to 80 µs longer. `crypto.hmac.equal` and `uuid.rfc4122` take about 0.1 ms, because they generate a key pair for each random number. Parsing a private key takes 0.2 ms for P-256 and 3.4 ms for P-521. Slow operations also count more [steps](reference.md#evaluation-limits), about 10 for each microsecond.

## Run the tests

[`check-fips.sh`](../scripts/check-fips.sh) checks that the builds have no other cryptography. With the two settings of `build-aws-lc-fips.sh`, it also runs all tests with `fips-aws-lc`, which need the program `openssl`, version 3.5 or later. With the folder of an OpenSSL module, it runs them with `fips`:

```sh
sh scripts/check-fips.sh <module folder>
```

The folder contains `fips.so`, `libcrypto.so.3`, `libssl.so.3`, and `openssl`. [`fips-env.sh`](../scripts/fips-env.sh) writes an OpenSSL configuration to `target/fips` and runs a command with it:

```sh
sh scripts/fips-env.sh <module folder> cargo test -p rego-rust --no-default-features --features fips,graphql,json-schema
```
