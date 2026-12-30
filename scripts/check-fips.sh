#!/bin/sh
# Checks the builds with the features `fips` and `fips-aws-lc`:
#   scripts/check-fips.sh [module folder]
#
# The check that the builds have only the expected crates with cryptography or
# random numbers always runs. The tests of `fips` need an OpenSSL FIPS module and
# the headers of OpenSSL 3.5 or later, so they only run with the module's folder.
# `scripts/fips-env.sh` describes this folder.
#
# The tests of `fips-aws-lc` run if AWS_LC_FIPS_SYS_SYSTEM_DIR and
# AWS_LC_FIPS_SYS_SYSTEM_BINDINGS are set, as `scripts/build-aws-lc-fips.sh`
# prints them. They also need the program `openssl`.
set -eu
cd "$(dirname "$0")/.."

# Matches crates with cryptography or random numbers by exact name or by family
# prefix.
others='aws-lc.*|bssl.*|boring.*|openssl-src|ring|rustls.*|native-tls|untrusted|webpki.*|graviola|libsodium.*|sodium.*|mbedtls.*|wolfssl.*|libcrux.*|orion|blake.*|sha[0-9-].*|sha1.*|sha2.*|keccak|tiny-keccak|md-?[0-9].*|md5|ripemd|digest|crypto.*|hmac.*|hkdf|pbkdf2|argon2|scrypt|bcrypt|ctutils|cmov|subtle.*|constant_time_eq|signature|rsa|dsa|ecdsa.*|ed25519.*|ed448.*|curve25519.*|x25519.*|elliptic-curve|primeorder|p[0-9]{3}|k256|secp256k1.*|ml-dsa|ml-kem|slh-dsa|pqcrypto.*|aes.*|chacha20.*|poly1305|ghash|jsonwebtoken|jose.*|rand|rand[_-].*|getrandom|fastrand|oorandom|nanorand|ahash|uuid'
# Prints the crates of a build, for any platform, whose names match `others`.
# The package is rego-rust, or the second argument.
cryptography() {
  crates=$(cargo tree --locked -p "${2:-rego-rust}" --no-default-features --features "$1" \
    -e normal,build --target all --prefix none -f '{p}')
  printf '%s\n' "$crates" | sed 's/ .*//' | sort -u | grep -Ex "$others" || true
}
for features in fips fips,json-schema fips,unstable fips,json-schema,unstable; do
  found=$(cryptography "$features")
  [ -z "$found" ] ||
    { echo "the build with $features has other cryptography:" "$found" >&2; exit 1; }
done
# The parser of `graphql.*` has hash tables with random seeds, which `ahash`
# gets from `getrandom`. The seeds have no security function. The features may
# add no other crate for cryptography or random numbers.
for features in fips,graphql fips,graphql,json-schema,unstable; do
  found=$(cryptography "$features" | tr '\n' ' ')
  [ "$found" = "ahash getrandom " ] ||
    { echo "the build with $features should add only ahash and getrandom: $found" >&2; exit 1; }
done
# With `network`, rustls also depends on `aws-lc-sys`, which is AWS-LC without
# FIPS. No code uses `aws-lc-sys`, as the check of the finished program below
# shows. `getrandom` is only for a build tool on Windows, and with `graphql` also
# for `ahash`, as above. `rustls` implements TLS with the module's cryptography.
# The rest check or store certificates, or compare bytes.
exactly() {
  found=$(cryptography "$1" "${3:-}" | tr '\n' ' ')
  [ "$found" = "$2 " ] || { echo "the build with $1 should have $2, not $found" >&2; exit 1; }
}
exactly fips-aws-lc "aws-lc-fips-sys aws-lc-rs"
exactly fips-aws-lc,graphql,json-schema,unstable "ahash aws-lc-fips-sys aws-lc-rs getrandom"
exactly fips-aws-lc,network "aws-lc-fips-sys aws-lc-rs aws-lc-sys getrandom rustls \
rustls-native-certs rustls-pki-types rustls-webpki subtle untrusted"
exactly fips-aws-lc "ahash aws-lc-fips-sys aws-lc-rs aws-lc-sys getrandom rustls rustls-native-certs \
rustls-pki-types rustls-platform-verifier rustls-platform-verifier-android rustls-webpki subtle \
untrusted webpki-root-certs" rego-rust-server
# Add a new feature to the builds above, or make the FIPS features refuse it.
known="crypto default digests fips fips-aws-lc graphql json-schema network unstable "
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
echo "The FIPS builds have no cryptography but the module's, and only the seeds of \`graphql\` as other random numbers."

# Builds that can't be combined fail with an error that names the feature.
build="-p rego-rust --no-default-features --locked"
refused() {
  if said=$(cargo check $build --features "$1,$2" --lib 2>&1); then
    echo "\`$1\` builds together with \`$2\`" >&2
    exit 1
  fi
  printf '%s\n' "$said" | grep -Eq "^error: the features? \`$1\` " ||
    { printf '%s\n' "$said" >&2; exit 1; }
}

# Checks that a finished program contains the FIPS module, and no function of
# AWS-LC without FIPS.
only_module() {
  names=$(nm "$1")
  printf '%s\n' "$names" | grep -q ' BORINGSSL_integrity_test$' ||
    { echo "$1 has no AWS-LC FIPS module" >&2; exit 1; }
  if printf '%s\n' "$names" | grep -q ' aws_lc_[0-9]'; then
    echo "$1 contains AWS-LC without FIPS" >&2
    exit 1
  fi
}

if [ -n "${AWS_LC_FIPS_SYS_SYSTEM_DIR:-}" ]; then
  (
    # A separate build folder, so that the builds don't invalidate each other's
    # files.
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/fips-aws-lc"
    refused fips-aws-lc crypto
    refused fips-aws-lc digests
    refused fips fips-aws-lc
    all="$build --features fips-aws-lc,graphql,json-schema,network"
    cargo check $build --features fips-aws-lc --lib
    cargo clippy $all --all-targets -- -D warnings
    test=$(cargo test $all --test it --no-run --message-format short 2>&1 |
      sed -n 's/.*Executable.*(\(.*\))$/\1/p')
    only_module "$test"
    cargo test $all --no-fail-fast
    cargo test $all --release --test it --no-fail-fast
    # The server has a build folder of its own, because it adds features to the
    # library.
    CARGO_TARGET_DIR=$CARGO_TARGET_DIR/server
    server="-p rego-rust-server --no-default-features --features fips-aws-lc --locked"
    cargo clippy $server --all-targets -- -D warnings
    cargo test $server --no-fail-fast
    only_module "$CARGO_TARGET_DIR/debug/rego-rust-server"
    # Tests the search itself: it must find AWS-LC without FIPS in a normal
    # build.
    (
      export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/normal"
      cargo build -p rego-rust-server --locked
      nm "$CARGO_TARGET_DIR/debug/rego-rust-server" | grep -q ' aws_lc_[0-9]' ||
        { echo "the search with nm finds nothing in a normal build" >&2; exit 1; }
    )
  )
else
  echo "SKIPPED: the tests of \`fips-aws-lc\`. Set the two variables that scripts/build-aws-lc-fips.sh prints."
fi

if [ -z "${1:-}" ]; then
  echo "SKIPPED: the tests of \`fips\`. To run them: scripts/check-fips.sh <module folder>"
  exit 0
fi
module=$(cd "$1" && pwd)
# A separate build folder, so that the FIPS build and the normal build don't
# invalidate each other's files.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/fips-build"

# A build that would add other cryptography fails.
for feature in crypto digests network; do
  refused fips "$feature"
done
cargo check $build --features fips --lib
cargo clippy $build --features fips,graphql,json-schema --all-targets -- -D warnings
sh scripts/fips-env.sh "$module" \
  cargo test $build --features fips,graphql,json-schema --no-fail-fast
sh scripts/fips-env.sh "$module" \
  cargo test $build --features fips,graphql,json-schema --release --test it --no-fail-fast
