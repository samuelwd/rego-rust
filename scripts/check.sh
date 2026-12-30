#!/bin/sh
# Every check: scripts/check.sh [folder of an OpenSSL FIPS module]
set -eu
cd "$(dirname "$0")/.."
sh scripts/third-party.sh
# Every crate of a program has a license text to pass on.
sh scripts/licenses.sh .local/licenses.txt rego-rust-server
# Every test runs to its end: one that fails hides no other.
cargo fmt --all --check
# Without the server, which turns on `network` in every crate of a build.
cargo clippy --workspace --exclude rego-rust-server --all-targets --locked -- -D warnings
cargo test --workspace --exclude rego-rust-server --locked --no-fail-fast
cargo clippy -p rego-rust-server --all-targets --locked -- -D warnings
cargo test -p rego-rust-server --locked --no-fail-fast
# Built for speed, a call takes more of the stack at once than in a debug build:
# deep values and policies have to end well in that one too.
cargo test --release --locked -p rego-rust --features network --test it --no-fail-fast
# A policy that needs a feature the build doesn't have is refused by name.
sh scripts/check-features.sh
# Without the folder, only what the FIPS build depends on is checked.
sh scripts/check-fips.sh "${1:-}"
# The fuzz targets are a workspace of their own, which the check above misses.
cargo check --manifest-path fuzz/Cargo.toml --features server --locked
# The library has to build with each feature alone, and with none.
for feature in "" crypto digests graphql json-schema network; do
  cargo check -p rego-rust --lib --no-default-features --features "$feature" --locked
done
if [ -z "${1:-}" ]; then
  echo "Everything passed. SKIPPED, because no OpenSSL FIPS module was given:"
  echo "  the FIPS build itself, its lints, and its tests (scripts/check-fips.sh <module folder>)"
fi
