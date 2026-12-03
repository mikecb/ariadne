#!/bin/bash
# Run the tests that load eBPF programs on another kernel: boot one of
# Ubuntu's kernel builds in QEMU with the test binaries in its initramfs.
#
# Usage: scripts/test-kernel.sh RELEASE VERSION [TESTS]
#   e.g. scripts/test-kernel.sh jammy 5.15         Ubuntu 22.04's 5.15, everything
#        scripts/test-kernel.sh focal 5.8 "wire kcrypto"
# VERSION is a prefix; the newest matching build in RELEASE-updates is used.
# TESTS are the packages whose tests must pass, default "wire kcrypto ossl".
# The OpenSSL probes need 5.15, and capture needs 5.8, so older kernels are
# run with a shorter list; "ariadne doctor" output shows what they refuse.
#
# Needs qemu-system-x86_64, busybox-static, cpio, curl and the openssl command.
# x86_64 only. Uses KVM when /dev/kvm is usable and emulation otherwise, which
# is several times slower. The OpenSSL in the VM is this host's, so this
# varies the kernel and nothing else.
set -euo pipefail
cd "$(dirname "$0")/.."
release=${1:?usage: test-kernel.sh RELEASE VERSION [TESTS]}
want=${2:?usage: test-kernel.sh RELEASE VERSION [TESTS]}
tests=${3:-wire kcrypto ossl}
archive=http://archive.ubuntu.com/ubuntu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

deb=$(curl -fsS "$archive/dists/$release-updates/main/binary-amd64/Packages.xz" | xz -d |
	sed -n 's/^Filename: //p' | grep -E "/linux-image-unsigned-${want//./\\.}\.[0-9]+-[0-9]+-generic_" | sort -V | tail -1)
[ -n "$deb" ] || { echo "no $want kernel in $release-updates" >&2; exit 1; }
echo "kernel package: $deb"
curl -fsS -o "$work/kernel.deb" "$archive/$deb"
dpkg-deb -x "$work/kernel.deb" "$work/kernel"
vmlinuz=$(echo "$work"/kernel/boot/vmlinuz-*)

root=$work/root
mkdir -p "$root"/{bin,tests,proc,sys,dev,tmp,etc}
cp "$(command -v busybox)" "$root/bin/busybox"
CGO_ENABLED=0 go build -o "$root/bin/ariadne" ./cmd/ariadne
for pkg in wire kcrypto ossl; do
	# Each test runs in a directory of its own with its fixtures, as go test would.
	mkdir -p "$root/tests/$pkg"
	CGO_ENABLED=0 go test -c -o "$root/tests/$pkg/$pkg.test" "./internal/$pkg"
	[ ! -d "internal/$pkg/testdata" ] || cp -r "internal/$pkg/testdata" "$root/tests/$pkg/"
done
# The wire tests also replay the IKE decoder's recorded messages.
mkdir -p "$root/tests/decode/ikewire"
cp -r internal/decode/ikewire/testdata "$root/tests/decode/ikewire/"
# The openssl command and the libraries it needs, at their usual paths.
openssl=$(command -v openssl)
for f in "$openssl" $(ldd "$openssl" | grep -o '/[^ ]*'); do
	mkdir -p "$root$(dirname "$f")"
	cp -L "$f" "$root$f"
done
echo "127.0.0.1 localhost" >"$root/etc/hosts"
echo "$tests" >"$root/tests/list"
cat >"$root/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin HOME=/tmp TMPDIR=/tmp
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t cgroup2 none /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
mount -t debugfs debugfs /sys/kernel/debug
ip link set lo up
echo "=== kernel $(uname -r)"
ariadne doctor
rc=0
for t in $(cat /tests/list); do
	echo "=== $t"
	(cd /tests/$t && ./$t.test -test.v -test.short >/tmp/out 2>&1) || rc=1
	grep -Ev '^=== (RUN|PAUSE|CONT)' /tmp/out
done
echo "ARIADNE-VM-RESULT: $rc"
poweroff -f
INIT
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) >"$work/initramfs.gz"

accel=(-cpu max)
if [ -w /dev/kvm ]; then
	accel=(-enable-kvm -cpu host)
fi
echo "booting with: ${accel[*]}"
timeout 1500 qemu-system-x86_64 "${accel[@]}" -m 2048 -smp 2 -nographic -no-reboot \
	-kernel "$vmlinuz" -initrd "$work/initramfs.gz" \
	-append "console=ttyS0 quiet panic=-1 random.trust_cpu=on" | tee "$work/log" || true
grep -q "^ARIADNE-VM-RESULT: 0" "$work/log"
