#!/bin/sh
# Compares which made-up policies and queries OPA 1.22.2 and our engine refuse
# for their types.
#
#   sh crates/rego-rust-bench/types.sh [seed] [policies]
#   sh crates/rego-rust-bench/types.sh <file with policies, a line --- between them>
#
# OPA is the program OPA names, or the one `differential.sh` left in `.local`.
# `SHOW=another` prints too where the two refuse a policy for other errors, and
# `SHOW=else` where both refuse it for something else than its types.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
OPA=${OPA:-$PWD/.local/differential/opa}
[ -x "$OPA" ] || { echo "no OPA at $OPA: name one, or run differential.sh first" >&2; exit 2; }
cargo build --quiet --locked --release -p rego-rust-bench --bin types
# A socket's path has to be short.
dir=$(mktemp -d)
GOMEMLIMIT=700MiB "$OPA" run --server --skip-version-check --log-level error \
  --addr "unix://$dir/opa.sock" > "$dir/server.txt" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; rm -rf "$dir"' EXIT
tries=0
until [ -S "$dir/opa.sock" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 100 ] || { cat "$dir/server.txt" >&2; exit 1; }
  sleep 0.1
done
if [ -f "${1:-}" ]; then
  set -- "$1"
else
  set -- "${2:-10000}" "${1:-1}"
fi
"${CARGO_TARGET_DIR:-target}/release/types" "$dir" "$@" && exit
# What OPA said, and why it ended, if it did.
head -c 2000 "$dir/server.txt" >&2
grep -A 30 'fatal error' "$dir/server.txt" >&2 || true
exit 1
