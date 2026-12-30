#!/bin/sh
# Runs a command with an OpenSSL FIPS module as the process's default provider:
#   scripts/fips-env.sh <module folder> <command> [arguments]
#
# The folder contains the module (fips.so), and libcrypto.so.3, libssl.so.3, and
# openssl to run it with. This script writes the configuration to the folder
# fips in $CARGO_TARGET_DIR, or to target/fips, which git ignores, and removes
# it at the end. The module runs its self-tests when `fipsinstall` writes its
# configuration, and each time that a process loads it.
set -eu
module=$(cd "$1" && pwd)
shift
for file in fips.so libcrypto.so.3 libssl.so.3 openssl; do
  [ -f "$module/$file" ] || { echo "$module has no $file" >&2; exit 1; }
done
root=$(cd "$(dirname "$0")/.." && pwd)
out=${CARGO_TARGET_DIR:-$root/target}/fips
mkdir -p "$out"
# Each run has a folder of its own, so that two runs at the same time don't
# write the same files.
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

# The module, and `base`, which reads keys and has no cryptography.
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
# Only OpenSSL's `default` provider, for the tests without the module.
cat > "$conf/default.cnf" <<END
openssl_conf = init
[init]
providers = providers
[providers]
default = default_sect
[default_sect]
activate = 1
END
# The module without the default property, so its unapproved algorithms are
# available too.
grep -v '^default_properties' "$conf/openssl.cnf" > "$conf/loose.cnf"
# OpenSSL's `default` provider and the module, with the default property and
# without it.
sed 's/^base = base_sect/&\ndefault = base_sect/' "$conf/openssl.cnf" > "$conf/beside.cnf"
sed 's/^base = base_sect/&\ndefault = base_sect/' "$conf/loose.cnf" > "$conf/both.cnf"
# The same with a random number generator of the `default` provider, which
# OpenSSL creates before it sets the default property.
for way in default none; do
  {
    sed 's/^\[init\]/&\nrandom = random_sect/' "$conf/beside.cnf"
    printf '[random_sect]\nrandom_provider = %s\nproperties = provider=default,-fips\n' "$way"
  } > "$conf/random-$way.cnf"
done
# A second provider that also claims `fips=yes`. The tests compile it. OpenSSL
# selects among providers by their names and their order in the configuration.
# The provider is before the module, after it, or only configured, so that a
# process can load it later.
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
