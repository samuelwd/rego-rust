#!/bin/sh
# Compares THIRD-PARTY.md with the sources. If the first comment of a file in
# src or examples contains one of the names below, the page must list the file.
# Each Rust or JSON file that the page lists must exist.
set -eu
cd "$(dirname "$0")/.."
page=THIRD-PARTY.md
crate=crates/rego-rust
listed=$(grep -o '`[a-z0-9_/]*\.\(rs\|json\)`' "$page" | tr -d '`' | sort -u)
status=0
for path in $listed; do
  if [ ! -f "$crate/src/$path" ] && [ ! -f "$crate/$path" ]; then
    echo "$page names $path, which is not in $crate" >&2
    status=1
  fi
done
names='(^|[^A-Za-z])(Go|OPA)([^A-Za-z]|$)|gqlparser|gojsonschema|gobwas|glob-intersection|yaml/v3|jwx'
for file in $(find "$crate/src" "$crate/examples" -name '*.rs' | sort); do
  path=${file#"$crate"/}
  path=${path#src/}
  if awk '/^\/\/!/ { print; next } { exit }' "$file" | grep -Eq "$names" \
    && ! printf '%s\n' "$listed" | grep -Fxq "$path"; then
    echo "$file names a project it follows, and $page does not list it" >&2
    status=1
  fi
done
exit $status
