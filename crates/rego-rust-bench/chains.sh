#!/bin/sh
# Compares this engine's checks of certificate chains with those of Go and of
# `rustls-webpki`, on chains made at random.
#
#   sh crates/rego-rust-bench/chains.sh [seed] [chains]
#
# It needs Go 1.27, whose `crypto/x509` is the version in OPA 1.22.2 (`GO` names
# the program when it is not on the path), and Python 3 with the `cryptography`
# package. Each run makes new keys, so the same seed gives chains of the same
# shape, but not the same bytes. The script fails if Go and this engine disagree
# about any chain. Chains with a key that only Go can use are counted
# separately.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
seed=${1:-1} count=${2:-20000} GO=${GO:-go} dir="$PWD/.local/chains"
case "$("$GO" version)" in
*" go1.27"*) ;;
*) echo "chains.sh needs Go 1.27" >&2 && exit 1 ;;
esac
cargo build --quiet --locked --release -p rego-rust-bench --bin chains
python3 crates/rego-rust-bench/chains.py "$dir" "$seed" "$count"
"$GO" run crates/rego-rust-bench/chains.go "$dir/chains.jsonl" > "$dir/go.tsv"
"${CARGO_TARGET_DIR:-target}/release/chains" "$dir"
