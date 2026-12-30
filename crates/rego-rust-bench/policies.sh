#!/bin/sh
# Compares our engine with OPA 1.22.2 on made-up policies: which policies load,
# which rules have a value, and the values.
#
#   sh crates/rego-rust-bench/policies.sh [seed] [policies of each kind] [all]
#
# OPA is the program OPA names, or the one that `differential.sh` left in
# `.local`.
set -eu
cd "$(dirname "$0")/../.."
PATH="$HOME/.cargo/bin:$PATH"
seed=${1:-1} count=${2:-1000}
OPA=${OPA:-$PWD/.local/differential/opa}
[ -x "$OPA" ] || { echo "no OPA at $OPA: name one, or run differential.sh first" >&2; exit 2; }
case "$OPA" in /*) ;; *) OPA="$PWD/$OPA" ;; esac
cargo build --quiet --locked --release -p rego-rust-bench --bin policies
dir="$PWD/.local/policies/$seed"
mkdir -p "$dir"
"${CARGO_TARGET_DIR:-target}/release/policies" write "$dir" "$count" "$seed"
export OPA GOMEMLIMIT=700MiB
# Asks for all rules in one evaluation. If that ends with an evaluation error,
# asks for each rule in an evaluation of its own.
find "$dir/cases" -mindepth 1 -maxdepth 1 | xargs -P 4 -n 20 sh -c '
  ask() {
    timeout 20 "$OPA" eval --disable-indexing --format json -i "$case/input.json" \
      -d "$case/load" "$1" 2>/dev/null | tr -d "\n"
    echo
  }
  for case; do
    answer=$(ask "$(cat "$case/whole")")
    printf "%s\n" "$answer" > "$case/opa.txt"
    case "$answer" in
      *\"code\":\ \"eval_*)
        while read -r path; do ask "x := $path"; done < "$case/asked" >> "$case/opa.txt" ;;
    esac
  done' sh
echo "seed $seed"
"${CARGO_TARGET_DIR:-target}/release/policies" compare "$dir" ${3:+"$3"}
