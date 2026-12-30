#!/bin/sh
# Compares our engine with OPA 1.22.2 on made-up policies.
#
#   sh crates/rego-rust-bench/differential.sh [seed] [calls of each built-in] [rules] [policies]
#
# The script compares calls of built-in functions (first with strings that are
# UTF-8, then with some that aren't), then rules of the language, then policies
# with many rules of one name, which test the rule index. The same seed (1 by
# default) makes the same policies.
#
# The variable OPA names the OPA program. If it is unset, the program is copied
# out of openpolicyagent/opa:1.22.2-static, and that container never runs. OPA
# reads only the files given and calls nothing. For the last part, OPA runs as a
# server on a socket in .local, which can't be reached from other machines.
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
# Our engine doesn't read the machine's time zone: `Local` is UTC. OPA uses the
# machine's zone, so set that to UTC too.
export TZ=UTC
# No run should need more than 16 GB of virtual memory, or more than 10 minutes
# for a whole file of calls in OPA. A run that does fails.
ulimit -v 16000000 2>/dev/null || true # A lower limit stays.
opa_for() {
  timeout 600 "$OPA" "$@" || { echo "OPA stopped, or was stopped" >&2; exit 1; }
}
status=0
export TZ=UTC

"$OPA" capabilities --current > "$dir/capabilities.json"
"${CARGO_TARGET_DIR:-target}/release/differential" write "$dir" "$calls" "$seed"
opa_for eval --format json -d "$dir/calls.rego" data.calls > "$dir/opa.json"
"${CARGO_TARGET_DIR:-target}/release/differential" compare "$dir" || status=1

# The same comparison with strings that aren't UTF-8.
mkdir -p "$dir/raw"
cp "$dir/capabilities.json" "$dir/raw/"
"${CARGO_TARGET_DIR:-target}/release/differential" write "$dir/raw" "$calls" "$seed" raw
opa_for eval --format json -d "$dir/raw/calls.rego" data.calls > "$dir/raw/opa.json"
"${CARGO_TARGET_DIR:-target}/release/differential" compare "$dir/raw" || status=1

"${CARGO_TARGET_DIR:-target}/release/differential" rules "$dir" "$rules" "$seed"
# Runs one OPA process for each rule, four at a time. A refusal or an error
# counts as an answer. OPA's index is off, so that OPA evaluates each rule in
# full.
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
