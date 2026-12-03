#!/bin/bash
# Build an .rpm with rpmbuild. Usage: scripts/build-rpm.sh VERSION ARCH [OUTDIR]
#   ARCH is a Go architecture: amd64 or arm64.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: build-rpm.sh VERSION ARCH [OUTDIR]}
arch=${2:?usage: build-rpm.sh VERSION ARCH [OUTDIR]}
out=${3:-dist}
case $arch in
amd64) rpmarch=x86_64 ;;
arm64) rpmarch=aarch64 ;;
*) echo "unsupported architecture $arch" >&2; exit 1 ;;
esac
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
stage=$top/stage

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
	-ldflags "-s -w -X main.version=$version" -o "$stage/usr/bin/ariadne" ./cmd/ariadne

install -D -m 0644 packaging/ariadne.service "$stage/usr/lib/systemd/system/ariadne.service"
install -D -m 0640 packaging/ariadne.env "$stage/etc/ariadne/ariadne.env"
install -D -m 0644 README.md "$stage/usr/share/doc/ariadne/README.md"
install -D -m 0644 NOTICE "$stage/usr/share/doc/ariadne/NOTICE"
install -D -m 0644 LICENSE "$stage/usr/share/licenses/ariadne/LICENSE"

# gzip payload: every rpm in use can read it, including Enterprise Linux 8's.
rpmbuild -bb --quiet --target "$rpmarch" \
	--define "_topdir $top/rpmbuild" \
	--define "_binary_payload w9.gzdio" \
	--define "ariadne_version $version" \
	--define "ariadne_stage $stage" \
	packaging/rpm/ariadne.spec

mkdir -p "$out"
cp "$top/rpmbuild/RPMS/$rpmarch/ariadne-$version-1.$rpmarch.rpm" "$out/"
echo "$out/ariadne-$version-1.$rpmarch.rpm"
