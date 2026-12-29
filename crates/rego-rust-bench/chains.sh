#!/bin/sh
# Holds the rules of a certificate chain against Go's own, and against those of
# `rustls-webpki`, on chains made at random.
#
#   sh crates/rego-rust-bench/chains.sh [seed] [chains]
#
# It needs Go 1.27, whose `crypto/x509` is the one in OPA 1.22.2 (`GO` names the
# program when it is not on the path), and Python 3 with the `cryptography`
# package. The keys are new each time, so the seed fixes the shape of the chains
# and not their bytes. It fails on any chain that Go and this engine do not
# answer alike.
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
