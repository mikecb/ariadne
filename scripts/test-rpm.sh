#!/bin/bash
# Install, verify and remove the RPM in RPM-based distributions' container
# images, then run the service under systemd in one of them.
#
# Usage: scripts/test-rpm.sh RPM [IMAGE...]
# Needs root and docker. The first image must contain systemd and the openssl
# command (AlmaLinux 9's base image does).
set -euo pipefail
cd "$(dirname "$0")/.."
rpm=$(realpath "${1:?usage: test-rpm.sh RPM [IMAGE...]}")
shift
images=("$@")
if [ ${#images[@]} -eq 0 ]; then
	images=(almalinux:9 almalinux:8 almalinux:10 fedora:latest amazonlinux:2023 opensuse/leap:15.6)
fi

for image in "${images[@]}"; do
	echo "=== $image: install, verify, remove"
	# --nosignature: the package is unsigned, and rpm 6 (Fedora) refuses
	# unsigned packages unless told otherwise.
	docker run --rm -v "$rpm:/ariadne.rpm:ro" "$image" sh -ec '
		rpm --version
		rpm -i --nosignature /ariadne.rpm
		ariadne version
		rpm -V --nosignature ariadne
		[ "$(stat -c %a /etc/ariadne/ariadne.env)" = 640 ]
		rpm -e ariadne
		[ ! -e /usr/bin/ariadne ] && [ ! -e /usr/lib/systemd/system/ariadne.service ]'
done

image=${images[0]}
echo "=== $image: service under systemd"
name=ariadne-rpm-test-$$
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
docker run -d --name "$name" --privileged --cgroupns=host --tmpfs /run --tmpfs /tmp \
	-v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "$rpm:/ariadne.rpm:ro" \
	-v "$PWD/scripts/test-service.sh:/test-service.sh:ro" "$image" /usr/lib/systemd/systemd >/dev/null
for _ in $(seq 30); do
	state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
	[ "$state" = running ] || [ "$state" = degraded ] && break
	sleep 1
done
docker exec "$name" sh -ec '
	rpm -i --nosignature /ariadne.rpm
	/test-service.sh
	systemctl enable --now ariadne
	rpm -e ariadne
	[ "$(systemctl is-active ariadne)" != active ]
	[ -d /var/lib/ariadne/captures ]'
echo "PASS: rpm"
