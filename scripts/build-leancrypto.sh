#!/bin/sh
# Builds leancrypto's shared library, for the leancrypto probe test:
#
#	scripts/build-leancrypto.sh DIR
#	ARIADNE_LEANCRYPTO=DIR/install go test ./internal/ossl -run Leancrypto
#
# GnuTLS does ML-KEM and ML-DSA with leancrypto where built with it, which
# Ubuntu's GnuTLS is not; this is the release the probes were checked
# against. Only what the test uses is built. An existing build in DIR is
# reused. It is installed under DIR/install. Needs meson and ninja.
set -eu
tag=v1.9.1
dir=${1:?usage: $0 DIR}

if [ ! -d "$dir/.git" ]; then
	git init -q "$dir"
	git -C "$dir" remote add origin https://github.com/smuellerDD/leancrypto
fi
if [ "$(git -C "$dir" describe --tags --exact-match 2>/dev/null || true)" != "$tag" ]; then
	git -C "$dir" fetch -q --depth 1 origin tag "$tag"
	git -C "$dir" checkout -q "$tag"
fi
if [ ! -d "$dir/build" ]; then
	meson setup "$dir/build" "$dir" --buildtype=release -Ddefault_library=shared \
		--prefix="$(cd "$dir" && pwd)/install" --libdir=lib \
		-Dapps=disabled -Dbike_5=disabled -Dbike_3=disabled -Dbike_1=disabled \
		-Dhqc_256=disabled -Dhqc_192=disabled -Dhqc_128=disabled \
		-Dsntrup_1277=disabled -Dsntrup_1013=disabled -Dsntrup_953=disabled \
		-Dsntrup_857=disabled -Dsntrup_761=disabled >/dev/null
fi
ninja -C "$dir/build" install >/dev/null
