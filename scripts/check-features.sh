#!/bin/sh
# Tests the library without its default features. Only `unstable` is on, because
# the tests need it. A policy that needs a missing feature must be refused with
# an error that names the feature. This build has a folder of its own, so that
# it and the tests of the workspace don't invalidate each other's files.
set -eu
cd "$(dirname "$0")/.."
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}/no-features" \
  cargo test -p rego-rust --no-default-features --locked
