#!/bin/sh
# Builds wolfSSL 5.8 with ML-KEM and ML-DSA, for the wolfSSL probe test:
#
#	scripts/build-wolfssl.sh DIR
#	ARIADNE_WOLFSSL=DIR/install go test ./internal/ossl -run WolfSSL
#
# Ubuntu's wolfSSL is built without either. The release tag is cloned and
# checked against this commit. An existing build in DIR is reused. It is
# installed under DIR/install.
set -eu
dir=${1:?usage: $0 DIR}
tag=v5.8.2-stable
commit=decea12e223869c8f8f3ab5a53dc90b69f436eb2
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
prefix=$dir/install
[ -f "$prefix/lib/libwolfssl.so" ] && exit 0

if [ ! -d "$dir/src" ]; then
	git clone -q --depth 1 --branch "$tag" https://github.com/wolfSSL/wolfssl "$dir/src"
fi
got=$(git -C "$dir/src" rev-parse HEAD)
if [ "$got" != "$commit" ]; then
	echo "wolfSSL $tag is $got, not $commit" >&2
	exit 1
fi
(cd "$dir/src" && ./autogen.sh && ./configure -q --prefix="$prefix" --enable-mlkem --enable-dilithium \
	--disable-examples --disable-crypttests &&
	make -s -j"$(nproc)" install) >/dev/null
