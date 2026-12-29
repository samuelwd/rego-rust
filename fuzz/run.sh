#!/bin/sh
# Builds the targets for tokens, certificates and keys with the address
# sanitizer, and runs them side by side, each on one core.
#
#   sh fuzz/run.sh <seconds> [targets...]
#
# The targets that begin with `server_` are those of `rego-rust-server`.
# It needs no nightly compiler and no `cargo fuzz`. With 0 seconds it only builds
# them and makes their seeds. A run stops at its first fault: its log ends with
# what went wrong, and the input lies beside it, in fuzz/artifacts/<target>/.
set -eu
cd "$(dirname "$0")"
PATH="$HOME/.cargo/bin:$PATH"
seconds=$1
shift
[ $# -gt 0 ] || set -- x509_read x509_chain jose aws_sign
host=$(rustc -vV | sed -n 's/^host: //p')
# The coverage flags of `cargo fuzz`.
flags="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4"
flags="$flags -Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
flags="$flags -Cllvm-args=-sanitizer-coverage-pc-table -Zsanitizer=address"
flags="$flags -Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1"
for target; do
  case $target in server_*) features=server ;; *) features= ;; esac
  RUSTC_BOOTSTRAP=1 RUSTFLAGS="$flags" cargo build --locked --release --target "$host" --features "$features" --bin "$target"
done
for target; do
  # Those of the server have theirs in the repository.
  case $target in server_*) ;; *) [ -d corpus/x509_chain ] || python3 seeds.py ;; esac
done
[ "$seconds" -gt 0 ] || exit 0
build="${CARGO_TARGET_DIR:-target}/$host/release"
running=""
for target; do
  mkdir -p "artifacts/$target" "corpus/$target"
  # The step limit ends each input in far less than ten seconds.
  case $target in
    parse|evaluate|changes) words=rego.dict ;;
    server_*) words=server.dict ;;
    *) words=crypto.dict ;;
  esac
  seeds=
  [ ! -d "seeds/$target" ] || seeds="seeds/$target"
  # A document alone takes some thirty bytes, and each change of it a few more.
  case $target in changes) longer=-len_control=0 ;; *) longer= ;; esac
  "$build/$target" "corpus/$target" $seeds -artifact_prefix="artifacts/$target/" \
    -dict="$words" $longer -max_total_time="$seconds" -max_len=16384 -timeout=10 \
    -rss_limit_mb=2500 > "artifacts/$target/log" 2>&1 &
  running="$running $!"
done
failed=0
for process in $running; do wait "$process" || failed=1; done
for target; do echo "$target: $(tail -n 1 "artifacts/$target/log")"; done
exit $failed
