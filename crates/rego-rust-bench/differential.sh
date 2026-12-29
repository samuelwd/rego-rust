#!/bin/sh
# Compares our engine with OPA 1.22.2 on made-up policies.
#
#   sh crates/rego-rust-bench/differential.sh [seed] [calls of each built-in] [rules] [policies]
#
# First calls of every built-in function, with strings that are UTF-8 and with
# others, then rules of the language, then
# policies with many rules of one name, for the rule index. The same seed (1 by
# default) makes the same policies. OPA is the program OPA names, or else is
# copied out of openpolicyagent/opa:1.22.2-static, which never runs here. It
# reads the files given and calls nothing. For the last part it is a server on
# a socket in .local, which nothing off this machine reaches.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
seed=${1:-1} calls=${2:-40} rules=${3:-300} policies=${4:-100}
cargo build --quiet --locked --release -p rego-rust-bench --bin differential
dir="$PWD/.local/differential"
mkdir -p "$dir"
if [ -z "${OPA:-}" ]; then
  OPA="$dir/opa"
  if [ ! -x "$OPA" ]; then
    container=$(docker create --network none openpolicyagent/opa:1.22.2-static)
    docker cp "$container:/opa" "$OPA" > /dev/null
    docker rm "$container" > /dev/null
  fi
fi
case "$OPA" in /*) ;; *) OPA="$PWD/$OPA" ;; esac
# Our engine has no zone of its own machine: "Local" is UTC.
export TZ=UTC
# No run needs more memory or time than this, and one that does fails.
ulimit -v 16000000 2>/dev/null || true # A lower one stands.
opa_for() {
  timeout 600 "$OPA" "$@" || { echo "OPA stopped, or was stopped" >&2; exit 1; }
}
status=0
# `Local` is UTC here, and is the machine's own zone to OPA.
export TZ=UTC

"$OPA" capabilities --current > "$dir/capabilities.json"
"${CARGO_TARGET_DIR:-target}/release/differential" write "$dir" "$calls" "$seed"
opa_for eval --format json -d "$dir/calls.rego" data.calls > "$dir/opa.json"
"${CARGO_TARGET_DIR:-target}/release/differential" compare "$dir" || status=1

# The same with strings that are not UTF-8.
mkdir -p "$dir/raw"
cp "$dir/capabilities.json" "$dir/raw/"
"${CARGO_TARGET_DIR:-target}/release/differential" write "$dir/raw" "$calls" "$seed" raw
opa_for eval --format json -d "$dir/raw/calls.rego" data.calls > "$dir/raw/opa.json"
"${CARGO_TARGET_DIR:-target}/release/differential" compare "$dir/raw" || status=1

"${CARGO_TARGET_DIR:-target}/release/differential" rules "$dir" "$rules" "$seed"
# One OPA for each rule, four at a time. A refusal or an error is an answer.
# Without its index, so that each rule is evaluated in full.
export OPA dir
ls "$dir/rules" | sed -n 's/^\(r[0-9]*\)\.rego$/\1/p' | xargs -P 4 -I{} sh -c '
  strict=
  grep -q "^# strict" "$dir/rules/{}.rego" && strict=--strict-builtin-errors
  answer=$(timeout 60 "$OPA" eval $strict --disable-indexing --format json -i "$dir/input.json" \
    -d "$dir/data.json" -d "$dir/rules/base.rego" -d "$dir/rules/{}.rego" "x = data.calls.{}" 2>/dev/null | tr -d "\n") || true
  printf "%s %s\n" "{}" "$answer"' > "$dir/opa.txt"
"${CARGO_TARGET_DIR:-target}/release/differential" compare-rules "$dir" || status=1

rm -f "$dir/opa.sock"
"$OPA" run --server --skip-version-check --log-level error \
  --addr "unix://$dir/opa.sock" > "$dir/server.txt" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  [ -S "$dir/opa.sock" ] && break
  sleep 0.1
done
"${CARGO_TARGET_DIR:-target}/release/differential" groups "$dir" "$policies" "$seed" || status=1
exit $status
