# FIPS mode

- [Requirements](#requirements)
- [Build](#build)
- [Configure OpenSSL](#configure-openssl)
- [Checks of the module](#checks-of-the-module)
- [What FIPS mode refuses](#what-fips-mode-refuses)
- [What runs outside the module](#what-runs-outside-the-module)
- [Speed](#speed)
- [Run the tests](#run-the-tests)

With the Cargo feature `fips`, rego-rust uses a FIPS 140-3 validated module, the OpenSSL FIPS Provider, for all cryptographic operations of built-in functions. The build has no other cryptography or random number generator.

Only the module is validated. rego-rust isn't, and using it doesn't make your program compliant. Which module version, platform, and configuration the certificate covers is in the module's security policy.

[`rego-rust-server`](server.md) has no FIPS mode.

## Requirements

- OpenSSL 3.5 or later, with its headers and `pkg-config` to build rego-rust
- An OpenSSL FIPS Provider. Tested with 3.5.9 (certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586)) on Linux x86-64.

## Build

```toml
[dependencies]
rego-rust = { version = "0.3", default-features = false, features = ["fips", "json-schema"] }
```

`fips` replaces `crypto` and `digests`. A build with `fips` and one of these features fails with an error that names it:

| Feature | Reason |
|---|---|
| `crypto`, `digests` | They add AWS-LC and RustCrypto. Both are default features, so set `default-features = false`. |
| `graphql` | Its crates have a random number generator of their own. |
| `network` | Its TLS uses AWS-LC. |

Cargo combines the features of all crates in a build. If another dependency uses rego-rust with its default features, the build fails with the same error.

Other crates in your program can still bring their own cryptography. List them with `cargo tree -e normal,build`.

## Configure OpenSSL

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

## Checks of the module

rego-rust checks the module when it loads policies, when it prepares a query, and before each cryptographic operation:

1. SHA-256 requested with `provider=fips,fips=yes` is available.
2. SHA-256 requested by name only is the same object.
3. MD5 requested by name only is refused, and X25519 too, unless the module offers it as approved.
4. SHA-1, SHA-256, SHA-384, and SHA-512 requested with `provider!=fips` are refused as unsupported.
5. Keys of each kind requested with `provider!=fips` are too: HMAC, RSA, RSA-PSS, EC, Ed25519, and the three sizes of ML-DSA.

Before an operation, checks 4 and 5 include only the digest and the kinds of key that it uses. The properties of a request are combined with `default_properties`, so these checks fail if another provider offers one of them with `fips=yes`. OpenSSL's `default` provider doesn't.

Each check empties OpenSSL's error queue of the current thread. If your program calls OpenSSL itself, read its errors before it calls rego-rust.

| Failed check | Result |
|---|---|
| In `Engine::load` and the other load functions, before they read a policy | `LoadError` with `LoadCode::Fips` |
| In `Engine::query` and `Engine::query_with` | `LoadError` with `LoadCode::Fips` |
| During an evaluation | `EvalError` with `EvalCode::Fips`, also behind `not` and without strict mode |

Both codes are `fips_module_unavailable` as text. The message says which check failed, and has OpenSSL's error codes if there are any. There is no fallback to another implementation.

Digests, Ed25519 and ML-DSA keys, and the generation of keys are requested with `provider=fips,fips=yes`. The `openssl` crate has no way to do that for HMAC, RSA, and EC keys, or for any signature, MAC, or ECDH. OpenSSL selects their provider by the default properties of the process, and can select another provider even for a key that the module holds. That's why the checks look for other providers before each operation.

Random numbers come from the module, as the private key of a new Ed25519 key pair. `RAND_priv_bytes` isn't used, because `default_properties` doesn't select its generator: your program can replace it with `RAND_set_rand_method`, and a `[random]` section can select another provider's.

The checks don't detect:

- **OpenSSL engines:** An engine that your program makes the default for digests, signatures, or keys is used instead of the module, even for a digest requested with `provider=fips`. Don't load one. OpenSSL has deprecated engines since 3.0.
- **Signatures, MACs, and ECDH of another provider:** The `openssl` crate can't request these by property. OpenSSL uses them only from a provider that also has the kind of key, which check 5 refuses.
- **Changes during an operation:** A change of the default properties or providers between a check and its operation. Set the properties and load the providers at startup, and don't load another provider afterward.
- **The module itself:** The checks rely on the properties `provider=fips` and `fips=yes`. A provider that states both for its algorithms can't be told apart from the module. The checks also can't tell whether the file is the validated module, or whether it's configured as its security policy requires.

## What FIPS mode refuses

| Refused | Functions | Result |
|---|---|---|
| MD5 | `crypto.md5`, `crypto.hmac.md5` | The policy fails to load with `unsupported`. |
| HMAC key of less than 14 bytes | `crypto.hmac.*`, `io.jwt.verify_hs*`, `io.jwt.decode_verify`, `io.jwt.encode_sign`, `io.jwt.encode_sign_raw`, `providers.aws.sign_req` | `eval_internal_error` |
| RSA key of less than 2,048 bits | Verifying with `io.jwt.*` and in certificate chains. Signing with such a key is refused in every build. | `eval_internal_error` |
| X25519 private key | `crypto.parse_private_keys`, `crypto.x509.parse_keypair` | `eval_internal_error` |
| Any other key that the module refuses | All | `eval_internal_error` |

`eval_internal_error` ends the evaluation with and without strict mode, so `not io.jwt.verify_rs256(...)` can't become true because of a refusal. A policy that needs one of these gets no decision.

These behave the same in every build:

| Input | Result |
|---|---|
| Certificate signed with SHA-1 or MD5 | The signature is invalid, so the chain is too. |
| Token with ES256K, or any other algorithm that OPA doesn't have | Rejected |
| secp256k1 key | The call fails: undefined, or an error in strict mode. |
| P-224 key, and Ed25519 public key in a non-canonical encoding | `eval_internal_error` |

`crypto.sha1` and `crypto.hmac.sha1` work. The module has both, and a policy can use them for something other than a signature.

Except for these refusals, results are the same as with the default features.

## What runs outside the module

- **Key parsing:** rego-rust and OpenSSL's `libcrypto` decode ASN.1, PEM, and JSON Web Keys, and pass the numbers to the module.
- **EC keys:** `libcrypto` checks that a point is on P-256, P-384, or P-521 when it decodes a public key, or the public part of a private one. rego-rust checks that a private key is in the range of the curve. rego-rust checks P-224, whose keys can only be parsed.
- **RSA private keys, before signing:** `libcrypto` checks with big-number arithmetic that the parts of the key belong together.
- **RSA private keys, when parsed or without `dp`, `dq`, or `qi`:** The `num-bigint` crate checks the key and computes these three numbers from it, not in constant time. To sign, use a JSON Web Key that has all three.
- **EC private keys:** The `x` of the public key comes from the module, by ECDH with the curve's base point. rego-rust computes the two possible values of `y`, and the module verifies a signature to select one.
- **`rand.intn` and the seeds of hash tables:** They have no security function, and come from the Rust standard library. `uuid.rfc4122` and the comparison in `crypto.hmac.equal` use random numbers from the module.

## Speed

Each operation costs more than with the default features: 3 to 4 µs for the checks, and more for OpenSSL's setup of the operation. The slow ones also count more [steps](reference.md#evaluation-limits), about 10 for each microsecond. Time per call of a policy's function in µs:

| Call | Default features | `fips` |
|---|---|---|
| `crypto.sha256`, 64 bytes | 0.63 | 4.06 |
| `crypto.sha256`, 64 KB | 30.2 | 33.7 |
| `crypto.hmac.sha256`, 64 bytes | 0.79 | 7.44 |
| `crypto.hmac.equal`, 64 bytes | 0.61 | 103 |
| `uuid.rfc4122` | 0.39 | 94.9 |
| `io.jwt.verify_hs256` | 0.61 | 7.12 |
| `io.jwt.verify_rs256`, 2,048 bits | 15.7 | 30.6 |
| `io.jwt.verify_es256` | 35.0 | 79.9 |
| `io.jwt.verify_eddsa` | 23.9 | 60.1 |
| Sign RS256, 2,048 bits | 483 | 405 |
| Sign ES256 | 25.4 | 105 |
| Sign EdDSA | 16.3 | 62.8 |
| Parse a P-256 private key | 13.5 | 222 |
| Parse a P-384 private key | 67.8 | 1,470 |
| Parse a P-521 private key | 107 | 3,380 |

`crypto.hmac.equal` and `uuid.rfc4122` generate a key pair for each random number, which takes most of their time.

Each value is the lowest of several runs on an Intel Xeon Platinum 8375C that other programs used at the same time, so small differences don't count.

## Run the tests

[`check-fips.sh`](../scripts/check-fips.sh) checks that the build has no other cryptography. With the folder of a module, it also runs the tests with `fips`:

```sh
sh scripts/check-fips.sh <module folder>
```

The folder contains `fips.so`, `libcrypto.so.3`, `libssl.so.3`, and `openssl`. [`fips-env.sh`](../scripts/fips-env.sh) writes an OpenSSL configuration to `target/fips` and runs a command with it:

```sh
sh scripts/fips-env.sh <module folder> cargo test -p rego-rust --no-default-features --features fips,json-schema
```

The tests include:

- 289 signatures, MACs, and certificate chains with OPA's results, in every build
- Results compared with AWS-LC's, and examples published in FIPS 180-4, RFC 2202, and RFC 4231
- Processes without a module, with only OpenSSL's `default` provider, and without `default_properties`. Nothing loads in them.
- Processes with a random number generator of their own, and with one of OpenSSL's `default` provider. Neither is used.
- Processes with a second provider that claims `fips=yes`, before the module, after it, and loaded later. One that has a digest or a kind of key is refused, and one that has only signatures and ECDH isn't used.
- Errors that the program left in OpenSSL's error queue, which change nothing.
- A process whose default properties change after a policy has loaded. Every cryptographic function then ends the evaluation.
