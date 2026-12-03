#!/bin/bash
# Run the OpenSSL probe tests against the OpenSSL each distribution ships, by
# running the test binary inside that distribution's container image. This is
# the check on the private struct offsets the probes read (design.md §5.1).
#
# Usage: sudo scripts/test-distro-openssl.sh [IMAGE...]
#
# Needs root and docker. The containers are privileged and share the host's
# process namespace, because the probes identify processes by host pid. The
# kernel is the host's: this varies the OpenSSL build, not the kernel.
set -uo pipefail
cd "$(dirname "$0")/.."

images=("$@")
if [ ${#images[@]} -eq 0 ]; then
	# Debian 11's package archive no longer serves the openssl its index
	# lists, so it cannot be installed there; this image of Debian 11 has it.
	images=(buildpack-deps:bullseye-curl debian:12 debian:13 almalinux:8 almalinux:9 almalinux:10
		fedora:latest amazonlinux:2023 opensuse/leap:15.6 alpine:latest)
	# Arch Linux publishes no ARM64 image.
	[ "$(uname -m)" = x86_64 ] && images+=(archlinux:latest)
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go test -c -o "$work/ossl.test" ./internal/ossl || exit 1
chmod 0755 "$work" "$work/ossl.test"

# Most base images carry libcrypto but not the openssl command the test drives.
cat >"$work/run.sh" <<'RUN'
if ! command -v openssl >/dev/null 2>&1; then
	{
		if command -v dnf >/dev/null; then dnf -y -q install openssl
		elif command -v microdnf >/dev/null; then microdnf -y install openssl
		elif command -v yum >/dev/null; then yum -y -q install openssl
		elif command -v apt-get >/dev/null; then apt-get -qq update && apt-get -qq -y install openssl
		elif command -v apk >/dev/null; then apk add -q openssl
		elif command -v zypper >/dev/null; then zypper -q -n install openssl
		elif command -v pacman >/dev/null; then pacman -Sy --noconfirm openssl
		fi
	} >/tmp/install.log 2>&1 || { cat /tmp/install.log; echo "could not install openssl"; exit 2; }
fi
openssl version
ARIADNE_REQUIRE_PROBES=1 exec /t/ossl.test -test.v -test.run 'TestProbes|TestExcludeAndLimit|TestBudget'
RUN

failed=0
summary=()
for image in "${images[@]}"; do
	echo "=== $image"
	docker run --rm --privileged --pid=host -v "$work:/t:ro" --entrypoint sh "$image" /t/run.sh 2>&1 | tee "$work/out"
	status=${PIPESTATUS[0]}
	version=$(grep -m1 -o '^OpenSSL [^ ]*' "$work/out" || echo "OpenSSL ?")
	layout=$(grep -m1 -o 'expecting layout "[^"]*"' "$work/out" | cut -d'"' -f2)
	if [ "$status" -eq 0 ]; then
		summary+=("PASS  $image  $version  layout ${layout:-?}")
	else
		summary+=("FAIL  $image  $version")
		failed=1
	fi
done

echo
echo "=== Summary ($(uname -m), kernel $(uname -r))"
printf '%s\n' "${summary[@]}"
exit $failed
