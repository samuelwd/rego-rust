#!/bin/sh
# Writes deploy/kubernetes/rego-rust-server.yaml from the Helm chart.
#   sh deploy/render.sh [--check]    with --check, only compares
set -eu
cd "$(dirname "$0")/kubernetes"
new=$(mktemp)
trap 'rm "$new"' EXIT
{
  echo "# Rendered from deploy/helm/rego-rust-server by deploy/render.sh. Set your image before you apply it."
  helm template rego-rust-server ../helm/rego-rust-server --values values.yaml
} > "$new"
if [ "${1:-}" = --check ]; then
  diff rego-rust-server.yaml "$new" || { echo "Run deploy/render.sh" >&2; exit 1; }
else
  cat "$new" > rego-rust-server.yaml
fi
