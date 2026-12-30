#!/bin/sh
# Tests an image: its files, its user, and decisions with the options of docs/deployment.md.
#   sh deploy/test/image.sh <image> [fips]
# Add `fips` to test an image that was built from Dockerfile.fips. The list of files isn't
# checked then.
# Needs Docker, curl, and openssl.
set -eu
cd "$(dirname "$0")/../.."
image=$1
fips=${2:-}
work=$(mktemp -d)
name=rego-image-test-$$
finish() {
  code=$?
  if [ "$code" != 0 ]; then docker logs "$name" 2>&1 | tail -20 || true; fi
  docker rm --force "$name" > /dev/null 2>&1 || true
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; echo "ok: $1"; }

mkdir "$work/policies" "$work/server" "$work/client"
cp deploy/compose/policies/app.rego "$work/policies/"
chmod -R a+rX "$work"
sh deploy/compose/keys.sh "$work/server" "$work/client" localhost

if [ -z "$fips" ]; then
# Docker adds the empty files and folders for its mounts.
docker create --name "$name" "$image" > /dev/null
docker export "$name" | tar -tf - | grep -v '/$' \
  | grep -vxE '\.dockerenv|dev/console|etc/(hostname|hosts|mtab|resolv\.conf)' | LC_ALL=C sort > "$work/files"
docker rm "$name" > /dev/null
{
  (cd licenses && ls) | sed 's|^|licenses/|'
  cat <<FILES
LICENSE
NOTICE
THIRD-PARTY.md
etc/os-release
etc/rego-rust-server.conf
etc/ssl/certs/ca-certificates.crt
licenses/ca-certificates
licenses/crates.txt
licenses/glibc
licenses/rust-library.html
rego-rust-server
var/lib/dpkg/status.d/ca-certificates
var/lib/dpkg/status.d/libc6
FILES
} | LC_ALL=C sort > "$work/expected"
diff "$work/expected" "$work/files" || fail "the image has other files"
echo "ok: files"
fi
is "user" "$(docker inspect --format '{{.Config.User}}' "$image")" 65532:65532
echo "size: $(docker inspect --format '{{.Size}} bytes, {{.Architecture}}' "$image")"

start() {
  docker run --detach --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 4g \
    -p 127.0.0.1::8181 -v "$work/policies:/policies:ro" "$@" "$image" > /dev/null
  tries=0
  until [ "$(docker inspect --format '{{.State.Health.Status}}' "$name")" = healthy ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "not healthy after 60 seconds"
    sleep 1
  done
  port=$(docker port "$name" 8181/tcp | sed 's/.*://')
}
stop() {
  docker stop --time 10 "$name" > /dev/null
  is "exit code after SIGTERM" "$(docker inspect --format '{{.State.ExitCode}}' "$name")" 0
  docker rm "$name" > /dev/null
}
# ask <URL> <team> [option of curl...]: the status and the decision
ask() {
  url=$1 team=$2
  shift 2
  curl --silent --output "$work/answer" --write-out '%{http_code} ' "$url/v1/data/app/allow" "$@" \
    -H 'Content-Type: application/json' --data "{\"input\": {\"team\": \"$team\", \"action\": \"read\"}}"
  sed -n 's/^{"result":\(.*\)}$/\1/p' "$work/answer"
}

start -e REGO_SERVER_INSECURE_LISTEN=true
is "decision without TLS" "$(ask "http://127.0.0.1:$port" payments)" "200 true"
is "decision for another team" "$(ask "http://127.0.0.1:$port" sales)" "200 false"
docker exec "$name" /rego-rust-server --health-check ready || fail "the health check for ready"
echo "ok: ready"
docker logs "$name" 2>&1 | grep -q "uses AWS-LC's FIPS module" && says=fips || says=
is "FIPS mode in the log" "$says" "$fips"
sed -i 's/"payments"/"sales"/' "$work/policies/app.rego"
docker kill --signal HUP "$name" > /dev/null
tries=0
until [ "$(ask "http://127.0.0.1:$port" sales)" = "200 true" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 50 ] || fail "SIGHUP doesn't reload the policies"
  sleep 0.2
done
echo "ok: SIGHUP reloads the policies"
cp deploy/compose/policies/app.rego "$work/policies/"
stop

start -v "$work/server:/keys:ro" -e REGO_SERVER_TLS_CERT=/keys/tls.crt -e REGO_SERVER_TLS_KEY=/keys/tls.key \
  -e REGO_SERVER_TOKENS=/keys/tokens
token=$(cat "$work/client/token")
is "decision with a token" "$(ask "https://localhost:$port" payments --cacert "$work/client/ca.crt" \
  -H "Authorization: Bearer $token")" "200 true"
is "no decision without a token" "$(ask "https://localhost:$port" payments --cacert "$work/client/ca.crt")" "401 "
stop

if docker run --rm --read-only --cap-drop ALL -v "$work/policies:/policies:ro" "$image" > "$work/log" 2>&1; then
  fail "it starts without TLS and without --insecure-listen"
fi
grep -q insecure-listen "$work/log" || fail "another error: $(cat "$work/log")"
echo "ok: refuses to start without TLS"
