#!/bin/sh
# Starts the Compose example as its first lines say, asks for decisions, and removes it.
set -eu
cd "$(dirname "$0")/../.."
compose() { docker compose --env-file deploy/sizes/1g.env --project-name "rego-example-test-$$" --file deploy/compose/compose.yaml "$@"; }
policy=deploy/compose/policies/app.rego
work=$(mktemp -d)
cp "$policy" "$work/"
finish() {
  code=$?
  if [ "$code" != 0 ]; then compose logs --tail 20 || true; fi
  cp "$work/app.rego" "$policy"
  compose down --volumes > /dev/null 2>&1 || true
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
status() { curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:8000/report?user=$1"; }
is() { [ "$2" = "$3" ] || { echo "FAILED: $1: $2, not $3" >&2; exit 1; }; echo "ok: $1"; }

# Uses the memory and the settings of the smallest size.
compose up --build --detach --wait
is "the memory" "$(docker inspect --format '{{.HostConfig.Memory}}' "$(compose ps --quiet pdp)")" 1073741824
is "the threads" "$(docker inspect --format '{{.Config.Env}}' "$(compose ps --quiet pdp)" | grep -o 'REGO_SERVER_THREADS=[0-9]*')" REGO_SERVER_THREADS=1
is "alice gets the report" "$(status alice)" 200
is "bob doesn't" "$(status bob)" 403
sed 's/"payments"/"sales"/' "$work/app.rego" > "$policy"
tries=0
until [ "$(status bob)" = 200 ] || [ "$tries" = 20 ]; do tries=$((tries + 1)); sleep 1; done
is "bob gets it after a change of the policy" "$(status bob)" 200
is "alice doesn't" "$(status alice)" 403
compose stop pdp > /dev/null 2>&1
is "nobody gets it without the server" "$(status bob)" 403
