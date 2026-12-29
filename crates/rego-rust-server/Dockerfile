# Build from the root of the repository, for x86_64 or arm64:
#   docker build -f crates/rego-rust-server/Dockerfile -t rego-rust-server .
# With --platform for the other of the two, the program is cross-compiled, without emulation.
ARG RUST=rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

# Of the image's platform. Only its glibc is used, and nothing runs in it.
FROM $RUST AS target

FROM --platform=$BUILDPLATFORM $RUST AS build
# Writes the names and versions of the crates into the program, for SBOMs and vulnerability scanners.
RUN cargo install --locked cargo-auditable@0.7.8
ARG BUILDARCH TARGETARCH
RUN --mount=type=bind,from=target,target=/target <<RUN
set -eu
case "$TARGETARCH" in
  amd64) cpu=x86_64 package=gcc-x86-64-linux-gnu ;;
  arm64) cpu=aarch64 package=gcc-aarch64-linux-gnu ;;
  *) echo "No build for $TARGETARCH, only for amd64 and arm64" >&2; exit 1 ;;
esac
library=/usr/lib/$cpu-linux-gnu
if [ "$TARGETARCH" != "$BUILDARCH" ]; then
  apt-get update
  apt-get install -y --no-install-recommends "$package"
  rustup target add "$cpu-unknown-linux-gnu"
  mkdir -p "$library"
  ln -s "/target$library"/*.[ao] "$library/"
fi
# Without the glibc packages for cross-compilers, which get no security updates.
cat > "$CARGO_HOME/config.toml" <<CONFIG
[build]
target = "$cpu-unknown-linux-gnu"
target-dir = "/build"
[target.$cpu-unknown-linux-gnu]
linker = "$cpu-linux-gnu-gcc"
rustflags = ["-C", "target-feature=+crt-static", "-C", "link-arg=-B$library"]
[env]
CFLAGS_${cpu}_unknown_linux_gnu = "-isystem /target/usr/include/$cpu-linux-gnu"
[profile.release]
strip = "symbols"
CONFIG
RUN
WORKDIR /src
COPY . .
# The linker warns that a static getaddrinfo needs glibc's files. Those for other sources than /etc/hosts
# and DNS, which are in the program. The image has no nsswitch.conf, so no others are asked.
RUN --mount=type=bind,from=target,target=/target <<RUN
set -eu
cargo auditable build --release --locked -p rego-rust-server
mkdir -p /image/etc/ssl/certs /image/var/lib/dpkg/status.d
cp /build/*-unknown-linux-gnu/release/rego-rust-server LICENSE NOTICE THIRD-PARTY.md /image/
cp -r licenses /image/
# The license texts of what is in the program: its crates, and Rust's standard library.
sh scripts/licenses.sh /image/licenses/crates.txt rego-rust-server
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" /image/licenses/rust-library.html
# glibc is part of the program. Its license, and its version where scanners look for packages.
cp /target/usr/share/doc/libc6/copyright /image/licenses/glibc
cp /target/etc/os-release /image/etc/
# The public CAs, for bundle services and http.send
cp /target/etc/ssl/certs/ca-certificates.crt /image/etc/ssl/certs/
cp /target/usr/share/doc/ca-certificates/copyright /image/licenses/ca-certificates
for package in libc6 ca-certificates; do
  dpkg-query --admindir /target/var/lib/dpkg --status "$package" > "/image/var/lib/dpkg/status.d/$package"
done
RUN

# The program is static, so it needs no base. There's nothing else to run in the image.
FROM scratch
COPY --from=build /image /
# The settings are in this file, so that another one can be mounted in its place. Variables
# would come before it.
COPY --from=build /src/crates/rego-rust-server/image.conf /etc/rego-rust-server.conf
ENV REGO_SERVER_CONFIG=/etc/rego-rust-server.conf
USER 65532:65532
EXPOSE 8181
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s CMD ["/rego-rust-server", "--health-check", "live"]
ENTRYPOINT ["/rego-rust-server"]
