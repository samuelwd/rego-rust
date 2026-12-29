# Vendored crates

| Folder | Source | Commit | Files |
|---|---|---|---|
| `authzen-rust` | [authzen-rust](https://github.com/samuelwd/authzen-rust) | `4ecbc3cbf9a22ea0262c04e18095cc5288325a07` | `Cargo.toml`, `LICENSE`, `NOTICE`, `README.md`, `SECURITY.md`, `docs`, `bench`, and `crates`, unchanged |
| `audit-log` | [authzen-rust](https://github.com/samuelwd/authzen-rust), folder `crates/audit-log` | `eaf4f06500eb0e5e18f9c47d3a8f4c2355b64538` | `Cargo.toml`, `CHANGELOG.md`, `LICENSE`, `NOTICE`, `README.md`, `SECURITY.md`, `docs`, `src`, `examples`, `benches`, and `tests`, unchanged |

`rego-rust-server` uses the crate `authzen-rust`, and its tests use `authzen-rust-conformance`. It also uses `audit-log`. Both folders are outside this Cargo workspace, so the checks of this repository don't test them.
