#!/bin/sh
# Runs a command with an OpenSSL FIPS module as the process's default provider:
#   scripts/fips-env.sh <module folder> <command> [arguments]
#
# The folder holds the module (fips.so), and libcrypto.so.3, libssl.so.3, and
# openssl to run it with. The configuration is written to target/fips, which git
# ignores. Nothing outside it changes. The module runs its self-tests while
# fipsinstall writes its configuration, and again whenever a process loads it.
set -eu
module=$(cd "$1" && pwd)
shift
for file in fips.so libcrypto.so.3 libssl.so.3 openssl; do
  [ -f "$module/$file" ] || { echo "$module has no $file" >&2; exit 1; }
done
root=$(cd "$(dirname "$0")/.." && pwd)
out=${CARGO_TARGET_DIR:-$root/target}/fips
mkdir -p "$out"
# One folder for each run, so that two at a time don't write the same file.
conf=$(mktemp -d "$out/conf.XXXXXX")
trap 'rm -rf "$conf"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

unset LD_PRELOAD OPENSSL_CONF_INCLUDE
export LD_LIBRARY_PATH="$module" OPENSSL_MODULES="$module"
OPENSSL_CONF=/dev/null "$module/openssl" fipsinstall -pedantic \
  -module "$module/fips.so" -out "$conf/module.cnf" >"$conf/install.log" 2>&1 ||
  { cat "$conf/install.log" >&2; exit 1; }

# The module and `base`, which reads keys and does no cryptography.
cat > "$conf/openssl.cnf" <<END
config_diagnostics = 1
openssl_conf = init
.include $conf/module.cnf
[init]
providers = providers
alg_section = algorithms
[providers]
fips = fips_sect
base = base_sect
[base_sect]
activate = 1
[algorithms]
default_properties = fips=yes
END
# What the tests of a process without the module use: OpenSSL's own provider.
cat > "$conf/default.cnf" <<END
openssl_conf = init
[init]
providers = providers
[providers]
default = default_sect
[default_sect]
activate = 1
END
# The module without the default property: its own unapproved algorithms answer.
grep -v '^default_properties' "$conf/openssl.cnf" > "$conf/loose.cnf"
# OpenSSL's own provider beside the module, with the property and without.
sed 's/^base = base_sect/&\ndefault = base_sect/' "$conf/openssl.cnf" > "$conf/beside.cnf"
sed 's/^base = base_sect/&\ndefault = base_sect/' "$conf/loose.cnf" > "$conf/both.cnf"
# And with a random generator of that provider's, made before the property is set.
for way in default none; do
  {
    sed 's/^\[init\]/&\nrandom = random_sect/' "$conf/beside.cnf"
    printf '[random_sect]\nrandom_provider = %s\nproperties = provider=default,-fips\n' "$way"
  } > "$conf/random-$way.cnf"
done
# A second provider that says `fips=yes` too, which the tests build. OpenSSL takes
# them by name and by their order here. It is before the
# module, after it, and only known, for a process that loads it later.
second() {
  sed "$1" "$conf/openssl.cnf"
  printf '[second_sect]\nmodule = %s/second.so\n%s\n' "$conf" "$2"
}
second 's/^fips = fips_sect/acme = second_sect\n&/' 'activate = 1' > "$conf/second-first.cnf"
second 's/^base = base_sect/&\nsecond = second_sect/' 'activate = 1' > "$conf/second-last.cnf"
second 's/^base = base_sect/&\nsecond = second_sect/' '' > "$conf/second-later.cnf"
export OPENSSL_CONF="$conf/openssl.cnf" REGO_RUST_FIPS="$conf"
"$module/openssl" list -providers >"$conf/providers.txt"
grep -q 'OpenSSL FIPS Provider' "$conf/providers.txt" ||
  { echo "the module isn't loaded" >&2; exit 1; }
"$@"
