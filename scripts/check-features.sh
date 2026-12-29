#!/bin/sh
# Tests the library with none of its features, where a policy that needs one is
# refused by name. The tests of the whole workspace run with all of them.
# It has a build folder of its own, so that the two builds don't undo each other.
set -eu
cd "$(dirname "$0")/.."
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}/no-features" \
  cargo test -p rego-rust --no-default-features --locked
