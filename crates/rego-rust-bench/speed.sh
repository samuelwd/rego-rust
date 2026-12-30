#!/bin/sh
# Times our engine, regorus, and OPA on the same files, one after another, never
# two at once.
#
#   sh crates/rego-rust-bench/speed.sh [-t seconds] [-w workload] [-e engine]
#
# -t  how long to time each pair of a workload and our engine or regorus (1 by
#     default; use 10 for figures to keep). `opa bench` chooses its own time,
#     about a second, and runs once for every two seconds asked for here.
# -w  team, list, rbac, rules, prefixes, or scan; all of them by default. The
#     token checks run only when they are named, with -e "ours opa": token-hs256,
#     token-rs256, token-es256, and token-decode-verify.
# -e  ours, regorus, regorus-engine, regorus-rvm, or opa; all but
#     regorus-engine by default.
#
# OPA runs from the program OPA names (OPA=/usr/bin/opa), or else in Docker from
# openpolicyagent/opa:1.22.2-static, with no network. OPA's peak memory is not
# measured in Docker. SPEED names the built program, for a machine without
# cargo.
set -eu
cd "$(dirname "$0")/../.."
seconds=1 workloads= engines="ours regorus regorus-rvm opa"
while getopts t:w:e: option; do
  case "$option" in
    t) seconds=$OPTARG ;;
    w) workloads=$OPTARG ;;
    e) engines=$OPTARG ;;
    *) exit 2 ;;
  esac
done
if [ -z "${SPEED:-}" ]; then
  PATH="$HOME/.cargo/bin:$PATH" cargo build --quiet --locked --profile speed -p rego-rust-bench --bin speed
  SPEED="${CARGO_TARGET_DIR:-target}/speed/speed"
fi
files="$PWD/.local/speed"
"$SPEED" --write "$files"
image=openpolicyagent/opa:1.22.2-static

echo "# $(date -u +%Y-%m-%dT%H:%MZ) $(uname -srm), $(nproc) CPUs"
sed -n 's/^model name[^:]*: /# /p' /proc/cpuinfo | head -1

opa_bench() {
  count=$(( ${seconds%.*} / 2 )); [ "$count" -gt 0 ] || count=1
  set -- bench --format json --count "$count" -d policy.rego -d data.json -i input.json data.bench.allow
  peak=0
  if [ -n "${OPA:-}" ]; then
    program=$(command -v "$OPA")
    case "$program" in /*) ;; *) program="$PWD/$program" ;; esac
    (cd "$files/$workload" && exec "$program" "$@") > "$files/opa.json" &
    process=$!
    # Reads the process's peak memory until the process ends.
    while now=$(sed -n 's/^VmHWM:[^0-9]*\([0-9]*\).*/\1/p' "/proc/$process/status" 2>/dev/null); do
      [ -n "$now" ] || break
      peak=$now
      sleep 0.05
    done
    wait "$process"
  else
    docker run --rm --network none --memory 4g -v "$files/$workload:/w:ro" -w /w "$image" "$@" > "$files/opa.json"
  fi
  load=$(cut -d' ' -f1 /proc/loadavg)
  # `opa bench` prints one JSON object for each count. The figures are
  # nanoseconds.
  awk -v w="$workload" -v load="$load" -v peak="$peak" '
    function value(line) { sub(/^[^:]*:[ ]*/, "", line); sub(/,?[ ]*$/, "", line); return line + 0 }
    /"histogram_timer_rego_query_eval_ns_median"/ { median = value($0) }
    /"histogram_timer_rego_query_eval_ns_99%"/ { p99 = value($0) }
    /"histogram_timer_rego_query_eval_ns_min"/ { min = value($0) }
    /"N":/ { n = value($0) }
    /"T":/ { t = value($0) }
    /^}/ && n {
      printf "%s opa median_us=%.2f p99_us=%.2f min_us=%.2f mean_of_whole_us=%.2f evaluations=%d peak_mb=%s load=%s\n", \
        w, median / 1000, p99 / 1000, min / 1000, t / n / 1000, n, peak ? sprintf("%.1f", peak / 1024) : "unknown", load
      n = 0
    }' "$files/opa.json"
}

for workload in ${workloads:-$("$SPEED" --names)}; do
  for engine in $engines; do
    if [ "$engine" = opa ]; then opa_bench; else "$SPEED" "$workload" "$engine" "$seconds"; fi
  done
done
