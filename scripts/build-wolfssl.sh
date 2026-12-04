#!/bin/sh
# Builds wolfSSL 5.8 with ML-KEM and ML-DSA, for the wolfSSL probe test:
#
#	scripts/build-wolfssl.sh DIR
#	ARIADNE_WOLFSSL=DIR/install go test ./internal/ossl -run WolfSSL
#
# Ubuntu's wolfSSL is built without either. The release tag is cloned and
# checked against this commit. The test program also needs X25519, Ed25519
# and RSA key generation, which Ubuntu enables and a default build does
# not. An existing build in DIR with the same options is reused. It is
# installed under DIR/install.
set -eu
dir=${1:?usage: $0 DIR}
tag=v5.8.2-stable
commit=decea12e223869c8f8f3ab5a53dc90b69f436eb2
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
prefix=$dir/install
opts="--enable-mlkem --enable-dilithium --enable-curve25519 --enable-ed25519 --enable-keygen"
[ -f "$prefix/lib/libwolfssl.so" ] && [ "$(cat "$dir/options" 2>/dev/null)" = "$opts" ] && exit 0

if [ ! -d "$dir/src" ]; then
	git clone -q --depth 1 --branch "$tag" https://github.com/wolfSSL/wolfssl "$dir/src"
fi
got=$(git -C "$dir/src" rev-parse HEAD)
if [ "$got" != "$commit" ]; then
	echo "wolfSSL $tag is $got, not $commit" >&2
	exit 1
fi
# $opts is split into its options.
# shellcheck disable=SC2086
(cd "$dir/src" && ./autogen.sh && ./configure -q --prefix="$prefix" $opts --disable-examples --disable-crypttests &&
	make -s -j"$(nproc)" install) >/dev/null
echo "$opts" >"$dir/options"
