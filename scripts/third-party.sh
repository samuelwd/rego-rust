#!/bin/sh
# Holds THIRD-PARTY.md against the sources: each file whose first comment names
# a project whose code or behaviour it follows is on the page, and each file on
# the page is there.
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
