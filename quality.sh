#!/bin/sh
# Optional jobs, kept separate from the branch checks.
set -eu
cd "$(dirname "$0")"
mode=${1:-help}
if [ "$#" -gt 0 ]; then shift; fi
case "$mode" in
  coverage) exec cargo llvm-cov --locked --workspace "$@" ;;
  fuzz) exec sh fuzz/run.sh "$@" ;;
  deps) exec cargo tree --locked --duplicates "$@" ;;
  *) echo "usage: sh quality.sh coverage [options] | deps [options] | fuzz <seconds> [targets]" >&2; exit 2 ;;
esac
