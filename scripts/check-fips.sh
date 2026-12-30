#!/bin/sh
# Checks the build with the feature `fips`:
#   scripts/check-fips.sh [module folder]
#
# The check that the build has no known crate with cryptography or a random
# number generator, except OpenSSL's, always runs. The rest needs an OpenSSL
# FIPS module and the headers of OpenSSL 3.5 or later, so it only runs with the
# module's folder. `scripts/fips-env.sh` describes this folder.
set -eu
cd "$(dirname "$0")/.."

# Excludes matching crates by exact name or by family prefix.
others='aws-lc.*|bssl.*|boring.*|openssl-src|ring|rustls.*|native-tls|untrusted|webpki.*|graviola|libsodium.*|sodium.*|mbedtls.*|wolfssl.*|libcrux.*|orion|blake.*|sha[0-9-].*|sha1.*|sha2.*|keccak|tiny-keccak|md-?[0-9].*|md5|ripemd|digest|crypto.*|hmac.*|hkdf|pbkdf2|argon2|scrypt|bcrypt|ctutils|cmov|subtle.*|constant_time_eq|signature|rsa|dsa|ecdsa.*|ed25519.*|ed448.*|curve25519.*|x25519.*|elliptic-curve|primeorder|p[0-9]{3}|k256|secp256k1.*|ml-dsa|ml-kem|slh-dsa|pqcrypto.*|aes.*|chacha20.*|poly1305|ghash|jsonwebtoken|jose.*|rand|rand[_-].*|getrandom|fastrand|oorandom|nanorand|ahash|uuid'
# Prints the crates of a build, for any platform, whose names match `others`.
cryptography() {
  crates=$(cargo tree --locked -p rego-rust --no-default-features --features "$1" \
    -e normal,build --target all --prefix none -f '{p}')
  printf '%s\n' "$crates" | sed 's/ .*//' | sort -u | grep -Ex "$others" || true
}
for features in fips fips,json-schema fips,unstable fips,json-schema,unstable; do
  found=$(cryptography "$features")
  [ -z "$found" ] ||
    { echo "the build with $features has other cryptography:" "$found" >&2; exit 1; }
done
# Add a new feature to the builds above, or make `fips` refuse it.
known="crypto default digests fips graphql json-schema network unstable "
features=$(sed -n '/^\[features\]/,/^\[dep/s/^\([A-Za-z0-9_-][A-Za-z0-9_-]*\) *=.*/\1/p' \
  crates/rego-rust/Cargo.toml | LC_ALL=C sort | tr '\n' ' ')
[ "$features" = "$known" ] ||
  { echo "check-fips.sh doesn't know all of these features: $features" >&2; exit 1; }
# The search has to find each of these crates in a build that contains them.
found=$(cryptography crypto,graphql,json-schema,network)
for crate in ahash aws-lc-rs aws-lc-sys digest getrandom hmac md-5 rustls sha1 sha2 subtle; do
  printf '%s\n' "$found" | grep -qx "$crate" ||
    { echo "the search for other cryptography misses $crate" >&2; exit 1; }
done
echo "The FIPS build has no cryptography but OpenSSL's."

if [ -z "${1:-}" ]; then
  echo "SKIPPED: the tests of the FIPS build. To run them: scripts/check-fips.sh <module folder>"
  exit 0
fi
module=$(cd "$1" && pwd)
# A separate build folder, so that the FIPS build and the normal build don't
# invalidate each other's files.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/fips-build"
build="-p rego-rust --no-default-features --locked"

# A build that would add other cryptography fails with an error that names the
# feature.
for feature in crypto digests graphql network; do
  if said=$(cargo check $build --features "fips,$feature" --lib 2>&1); then
    echo "\`fips\` builds together with \`$feature\`" >&2
    exit 1
  fi
  printf '%s\n' "$said" | grep -q "^error: the feature \`fips\` " ||
    { printf '%s\n' "$said" >&2; exit 1; }
done
cargo check $build --features fips --lib
cargo clippy $build --features fips,json-schema --all-targets -- -D warnings
sh scripts/fips-env.sh "$module" \
  cargo test $build --features fips,json-schema --no-fail-fast
sh scripts/fips-env.sh "$module" \
  cargo test $build --features fips,json-schema --release --test it --no-fail-fast
