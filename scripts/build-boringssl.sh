#!/bin/sh
# Builds BoringSSL's libcrypto.a and libssl.a, for the BoringSSL probe test:
#
#	scripts/build-boringssl.sh DIR
#	ARIADNE_BORINGSSL=DIR go test ./internal/ossl -run BoringSSL
#
# BoringSSL has no releases; this is the commit the probes were checked
# against. An existing checkout of it in DIR is reused.
set -eu
commit=1008a51a02ec2201d94231580b76781de5dd4eed
dir=${1:?usage: $0 DIR}

if [ ! -d "$dir/.git" ]; then
	git init -q "$dir"
	git -C "$dir" remote add origin https://github.com/google/boringssl
fi
if [ "$(git -C "$dir" rev-parse -q --verify HEAD || true)" != "$commit" ]; then
	git -C "$dir" fetch -q --depth 1 origin "$commit"
	git -C "$dir" checkout -q FETCH_HEAD
fi
generator=
if command -v ninja >/dev/null; then generator=-GNinja; fi
cmake $generator -S "$dir" -B "$dir/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$dir/build" --target crypto ssl --parallel
