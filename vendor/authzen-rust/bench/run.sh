#!/bin/sh
# Measures certification-pdp, other PDPs, and an HTTP server without a PDP, with
# the same requests. Needs Linux with cgroup v2, Docker with Compose, Python 3,
# and Cargo (or BIN=<folder with built certification-pdp, floor, and cost>).
#
#   sh bench/run.sh [-s seconds] [-o folder for the results] [round]...
#
# -s  the length of each measurement: 5 by default.
# A round measures each PDP once, one at a time, while the others are paused.
# Its number says which PDP is first. By default: rounds 0 to 2. Rounds of
# several runs with the same folder count together. `table.py <folder> <page>`
# writes the tables into docs/speed.md.
#
# SERVER_CPU is the CPU of the PDPs, and LOAD_CPUS those of the load generator.
# They must not share a core: see `lscpu --extended`.
set -eu
cd "$(dirname "$0")"
seconds=5 WORK=$PWD/../target/bench
while getopts s:o: option; do
  case "$option" in
    s) seconds=$OPTARG ;;
    o) WORK=$OPTARG ;;
    *) exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || set -- 0 1 2
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
if [ -z "${BIN:-}" ]; then
  cargo build --manifest-path ../Cargo.toml --locked --release -p certification-pdp --bins --examples
  release=${CARGO_TARGET_DIR:-$PWD/../target}/release
  BIN=$WORK/bin
  mkdir -p "$BIN"
  cp "$release/certification-pdp" "$release/examples/floor" "$release/examples/cost" "$BIN"
fi
SERVER_CPU=${SERVER_CPU:-3} LOAD_CPUS=${LOAD_CPUS:-0,2}
export WORK BIN SERVER_CPU LOAD_CPUS

sed -n 's/^model name[^:]*: //p' /proc/cpuinfo | head -1
debian=$(sed -n 's/^ *image: \(debian:.*\)/\1/p' compose.yaml | head -1)
[ ! -x "$BIN/cost" ] || docker run --rm --network none --cpuset-cpus "$SERVER_CPU" \
  -v "$BIN/cost:/cost:ro" "$debian" /cost 1 5 | tee "$WORK/cost.md"

# `docker compose down` can't stop a paused container.
end() {
  for id in $(docker compose ps --quiet --status paused); do docker unpause "$id" > /dev/null; done
  docker compose logs --no-color > "$WORK/logs.txt" 2>&1
  docker compose --profile run down --volumes --timeout 2 2> /dev/null
}
trap end EXIT
docker compose up --detach --quiet-pull 2> "$WORK/up.txt" || { cat "$WORK/up.txt"; exit 1; }
docker compose run --rm -T tool python3 -I /setup.py
topaz="docker compose exec -T topaz /app/topaz directory"
$topaz set manifest /config/manifest.yaml -H 127.0.0.1:9292 -P
docker compose exec -T topaz sh -c 'mkdir -p /tmp/data; cp /config/*.json /tmp/data'
$topaz data import -d /tmp/data -H 127.0.0.1:9292 -P
docker compose run --rm -T tool python3 -I /check.py
for round; do
  python3 -I round.py "$WORK" "$round" "$seconds"
done
python3 -I table.py "$WORK"
