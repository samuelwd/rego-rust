#!/bin/sh
# Collects the license texts of the crates that a program contains, from the
# files in the crates themselves.
#
#   sh scripts/licenses.sh <output file> [package] [features]
#
# The default package is rego-rust, with the features crypto, graphql,
# json-schema, and network. The default feature of rego-rust-server is crypto.
# Other packages have no features by default. Needs `cargo` on the path, and
# nothing else that a build doesn't need. If a crate has no license text of its own, the script
# names the crate and ends with an error. Crates that are only used to build,
# such as `cc`, are left out, because no program contains them. Crates for other
# systems than the current one are left out too.
#
# This doesn't cover the projects in THIRD-PARTY.md, which aren't crates, or
# Rust's standard library.
set -eu
[ $# -ge 1 ] || { echo "usage: sh scripts/licenses.sh <output file> [package] [features]" >&2; exit 2; }
out=$1
package=${2:-rego-rust}
case $package in
  rego-rust) features=${3:-crypto,graphql,json-schema,network} ;;
  rego-rust-server) features=${3:-crypto} ;;
  *) features=${3:-} ;;
esac
mkdir -p "$(dirname "$out")"
out=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
cd "$(dirname "$0")/.."
cargo fetch --locked --quiet
sources=${CARGO_HOME:-$HOME/.cargo}/registry/src
line() { printf "%78s\n" "" | tr ' ' "$1"; }

list=$(cargo tree --locked -p "$package" -e normal --no-default-features \
  --features "$features" --prefix none -f '{p}|{l}|{r}')
# The crates of this repository are the ones with a path.
list=$(printf '%s\n' "$list" | sed 's/ (\*)$//; s/ (proc-macro)|/|/' | grep -v '^[^|]* (/' | sort -u)
count=0
bare=0
: > "$out"
while IFS='|' read -r crate license repository; do
  name=${crate% v*}
  version=${crate##* v}
  folder=
  for one in "$sources"/*/"$name-$version"; do
    [ ! -d "$one" ] || folder=$one
  done
  [ -n "$folder" ] || { echo "the source of $name $version isn't in $sources" >&2; exit 1; }
  count=$((count + 1))
  {
    line =
    printf '%s %s\nLicense: %s\nSource: %s\n\n' "$name" "$version" \
      "${license:-see the text}" "${repository:-https://crates.io/crates/$name}"
  } >> "$out"
  files=$(find "$folder" -type f | grep -iE '/(licen[cs]es?|copying|notice|copyright|unlicense)([-._][^/]*)?$' |
    grep -viE '\.(rs|c|h|go|py|pl|sh|toml)$' | LC_ALL=C sort) || true
  if [ -z "$files" ]; then
    echo "no text in the crate: $name $version (${license:-no license named})" >&2
    bare=$((bare + 1))
    continue
  fi
  while IFS= read -r file; do
    {
      line -
      printf '%s\n\n' "${file#"$folder"/}"
      cat "$file"
      printf '\n\n'
    } >> "$out"
  done <<FILES
$files
FILES
done <<LIST
$list
LIST
echo "$count crates, the texts of $((count - bare)) are in $out"
[ "$count" -gt 0 ] && [ "$bare" -eq 0 ]
