#!/bin/bash
# Build a .deb with dpkg-deb. Usage: scripts/build-deb.sh VERSION ARCH [OUTDIR]
#   ARCH is a Go architecture: amd64 or arm64.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: build-deb.sh VERSION ARCH [OUTDIR]}
arch=${2:?usage: build-deb.sh VERSION ARCH [OUTDIR]}
out=${3:-dist}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
	-ldflags "-s -w -X main.version=$version" -o "$root/usr/bin/ariadne" ./cmd/ariadne

install -D -m 0644 packaging/ariadne.service "$root/lib/systemd/system/ariadne.service"
install -D -m 0640 packaging/ariadne.env "$root/etc/ariadne/ariadne.env"
install -D -m 0644 README.md "$root/usr/share/doc/ariadne/README.md"
install -D -m 0644 NOTICE "$root/usr/share/doc/ariadne/NOTICE"
install -D -m 0644 LICENSE "$root/usr/share/doc/ariadne/copyright"

chmod 0755 "$root"
mkdir -p "$root/DEBIAN"
install -m 0755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$root/DEBIAN/"
echo /etc/ariadne/ariadne.env >"$root/DEBIAN/conffiles"
cat >"$root/DEBIAN/control" <<CONTROL
Package: ariadne
Version: $version
Architecture: $arch
Maintainer: Ariadne maintainers <noreply@example.invalid>
Section: admin
Priority: optional
Homepage: https://github.com/mikecb/ariadne
Installed-Size: $(du -sk "$root" | cut -f1)
Description: Inventory of the cryptography actually used on a host
 Ariadne observes TLS and SSH handshakes, kernel cryptography and, for
 workloads you choose, OpenSSL public-key operations, using eBPF. It reports
 what is in use, checks it against policy profiles, and exports a CycloneDX
 cryptographic bill of materials.
CONTROL

mkdir -p "$out"
# xz, not Ubuntu's default zstd, which dpkg on Debian 11 and earlier cannot read.
dpkg-deb -Zxz --root-owner-group --build "$root" "$out/ariadne_${version}_${arch}.deb" >/dev/null
echo "$out/ariadne_${version}_${arch}.deb"
