#!/bin/sh
# Builds libgcrypt 1.11, the first with its KEM interface (ML-KEM), for the
# libgcrypt probe test:
#
#	scripts/build-libgcrypt.sh DIR
#	ARIADNE_LIBGCRYPT=DIR/install go test ./internal/ossl -run Gcrypt
#
# Ubuntu 24.04's libgcrypt is 1.10. libgcrypt 1.11 needs a newer
# libgpg-error than Ubuntu 24.04's too, so both are built, from release
# tarballs checked against these hashes. An existing build in DIR is
# reused. They are installed under DIR/install.
set -eu
dir=${1:?usage: $0 DIR}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
prefix=$dir/install

# fetch NAME SHA256 URL downloads a tarball and checks it.
fetch() {
	[ -f "$dir/$1" ] || curl -fsSL -o "$dir/$1" "$3"
	echo "$2  $dir/$1" | sha256sum -c --quiet -
}
fetch libgpg-error-1.51.tar.bz2 be0f1b2db6b93eed55369cdf79f19f72750c8c7c39fc20b577e724545427e6b2 \
	https://gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-1.51.tar.bz2
fetch libgcrypt-1.11.0.tar.bz2 09120c9867ce7f2081d6aaa1775386b98c2f2f246135761aae47d81f58685b9c \
	https://gnupg.org/ftp/gcrypt/libgcrypt/libgcrypt-1.11.0.tar.bz2

export PATH="$prefix/bin:$PATH"
if [ ! -f "$prefix/lib/libgpg-error.so" ]; then
	tar -xjf "$dir/libgpg-error-1.51.tar.bz2" -C "$dir"
	(cd "$dir/libgpg-error-1.51" && ./configure -q --prefix="$prefix" --disable-doc --disable-tests --disable-nls &&
		make -s -j"$(nproc)" install) >/dev/null
fi
if [ ! -f "$prefix/lib/libgcrypt.so" ]; then
	tar -xjf "$dir/libgcrypt-1.11.0.tar.bz2" -C "$dir"
	(cd "$dir/libgcrypt-1.11.0" && ./configure -q --prefix="$prefix" --with-libgpg-error-prefix="$prefix" --disable-doc &&
		make -s -j"$(nproc)" install) >/dev/null
fi
