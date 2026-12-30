# Vendored crates

| Folder | Source | Tag | Files |
|---|---|---|---|
| `authzen-rust` | [authzen-rust](https://github.com/samuelwd/authzen-rust) | `v0.2.0` | `Cargo.toml`, `LICENSE`, `NOTICE`, `README.md`, `SECURITY.md`, `docs`, `bench`, and `crates`, unchanged |
| `audit-log` | [audit-log-rust](https://github.com/samuelwd/audit-log-rust) | `v0.3.0` | `Cargo.toml`, `CHANGELOG.md`, `LICENSE`, `NOTICE`, `README.md`, `SECURITY.md`, `docs`, `src`, `examples`, `benches`, and `tests`, unchanged |

`rego-rust-server` uses the crate `authzen-rust`, and its tests use `authzen-rust-conformance`. It also uses `audit-log`. Both folders are outside this Cargo workspace, so the checks of this repository don't test them.
