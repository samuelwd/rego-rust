#!/bin/sh
# Compares our engine with OPA 1.22.2 on made-up loops over long lists.
#
#   sh crates/rego-rust-bench/joins.sh [seed] [rules]
#
# OPA is the program OPA names, or the one that `differential.sh` left in
# `.local`.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
seed=${1:-1} rules=${2:-300}
OPA=${OPA:-$PWD/.local/differential/opa}
[ -x "$OPA" ] || { echo "no OPA at $OPA: name one, or run differential.sh first" >&2; exit 2; }
case "$OPA" in /*) ;; *) OPA="$PWD/$OPA" ;; esac
cargo build --quiet --locked --release -p rego-rust-bench --bin joins
dir="$PWD/.local/joins/$seed"
mkdir -p "$dir"
"${CARGO_TARGET_DIR:-target}/release/joins" write "$dir" "$rules" "$seed"
export OPA dir
ls "$dir/rules" | sed -n 's/^\(r[0-9]*\)\.rego$/\1/p' | xargs -P 4 -I{} sh -c '
  answer=$("$OPA" eval --disable-indexing --format json -i "$dir/input.json" -d "$dir/data.json" \
    -d "$dir/base.rego" -d "$dir/rules/{}.rego" "x = data.calls.{}" 2>/dev/null | tr -d "\n") || true
  printf "%s %s\n" "{}" "$answer" > "$dir/rules/{}.txt"'
cat "$dir"/rules/*.txt > "$dir/opa.txt"
echo "seed $seed"
"${CARGO_TARGET_DIR:-target}/release/joins" compare "$dir"
"${CARGO_TARGET_DIR:-target}/release/joins" raw "$rules" "$seed"
