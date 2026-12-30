#!/bin/sh
# Runs every check: scripts/check.sh [folder of an OpenSSL FIPS module]
set -eu
cd "$(dirname "$0")/.."
sh scripts/third-party.sh
# Checks that every crate of a program has a license text to pass on.
sh scripts/licenses.sh .local/licenses.txt rego-rust-server
# With `--no-fail-fast`, the other tests still run after one fails.
cargo fmt --all --check
# The server is checked separately, because it turns on `network` in rego-rust
# for every crate of the same build.
cargo clippy --workspace --exclude rego-rust-server --all-targets --locked -- -D warnings
cargo test --workspace --exclude rego-rust-server --locked --no-fail-fast
cargo clippy -p rego-rust-server --all-targets --locked -- -D warnings
cargo test -p rego-rust-server --locked --no-fail-fast
# In a release build, a call can take more of the stack at once than in a debug
# build. Deeply nested values and policies must be handled there too.
cargo test --release --locked -p rego-rust --features network --test it --no-fail-fast
# A policy that needs a feature the build doesn't have must be refused with an
# error that names the feature.
sh scripts/check-features.sh
# Without the module's folder and the two settings of `build-aws-lc-fips.sh`, this
# only checks the dependencies of the FIPS builds.
sh scripts/check-fips.sh "${1:-}"
# The fuzz targets are in a workspace of their own, which the checks above don't
# include.
cargo check --manifest-path fuzz/Cargo.toml --features server --locked
# The library must build without any features, and with each of these alone.
# `scripts/check-fips.sh` covers the FIPS builds.
for feature in "" crypto digests graphql json-schema network; do
  cargo check -p rego-rust --lib --no-default-features --features "$feature" --locked
done
if [ -z "${1:-}" ]; then
  echo "Everything passed. SKIPPED, because no OpenSSL FIPS module was given:"
  echo "  the FIPS build itself, its lints, and its tests (scripts/check-fips.sh <module folder>)"
fi
