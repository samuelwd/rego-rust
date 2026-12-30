#!/bin/sh
# Compares the token, certificate, key, and AWS functions with OPA 1.22.2 on
# made-up calls, valid and broken ones.
#
#   sh crates/rego-rust-bench/crypto.sh [seed] [calls of each group] [groups...]
#
# It needs Python 3 with the `cryptography` package, which makes the keys and
# certificates. Each run makes new keys, so the same seed gives calls of the
# same shape, but not the same bytes. OPA is found as in differential.sh.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
seed=${1:-1} count=${2:-100}
[ $# -lt 2 ] && shift $# || shift 2
cargo build --quiet --locked --release -p rego-rust-bench --bin differential
OPA=${OPA:-$PWD/.local/differential/opa}
if [ ! -x "$OPA" ]; then
  mkdir -p "$(dirname "$OPA")"
  container=$(docker create --network none openpolicyagent/opa:1.22.2-static)
  docker cp "$container:/opa" "$OPA" > /dev/null
  docker rm "$container" > /dev/null
fi
dir="$PWD/.local/crypto"
# The engine refuses policies that are too large, so one policy holds at most
# 500 calls of each group, times the group's share in `GROUPS`. Each part has a
# seed of its own.
failed=0
while [ "$count" -gt 0 ]; do
  part=$((count > 500 ? 500 : count))
  python3 crates/rego-rust-bench/crypto_calls.py "$dir" "$seed" "$part" "$@"
  "$OPA" eval --format json -d "$dir/calls.rego" data.calls > "$dir/opa.json" || { head -c 600 "$dir/opa.json"; exit 1; }
  "${CARGO_TARGET_DIR:-target}/release/differential" compare "$dir" || failed=1
  count=$((count - part)) seed=$((seed + 1))
done
exit $failed
