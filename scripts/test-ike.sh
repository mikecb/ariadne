#!/bin/bash
# Capture IKE exchanges between real strongSwan daemons and compare what
# Ariadne records with what strongSwan says it negotiated.
#
# Usage: sudo scripts/test-ike.sh
#
# Needs root, docker and python3. Five containers on a private docker
# network: strongSwan 6 (IKEv2 with ML-KEM, RFC 9370 additional exchanges and
# RFC 8784 pre-shared keys) and Ubuntu's strongSwan 5.9 (IKEv1). Set
# STRONGSWAN6_IMAGE or STRONGSWAN5_IMAGE to use other images; by default the
# second is built from interop/ike/Dockerfile.strongswan5.
set -uo pipefail
cd "$(dirname "$0")/.."
conf=$PWD/interop/ike
sw6=${STRONGSWAN6_IMAGE:-strongx509/strongswan:latest}
sw5=${STRONGSWAN5_IMAGE:-}
net=ariadne-ike-test

work=$(mktemp -d)
cleanup() {
	docker kill moon carol moon5 sun5 carol5 >/dev/null 2>&1
	docker network rm "$net" >/dev/null 2>&1
	rm -rf "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go build -o "$work/ariadne" ./cmd/ariadne || exit 1
if [ -z "$sw5" ]; then
	sw5=ariadne-strongswan5
	docker build -q -t "$sw5" -f "$conf/Dockerfile.strongswan5" "$conf" >/dev/null || exit 1
fi

docker network create --subnet 10.99.0.0/24 "$net" >/dev/null || exit 1
start() { # name address image charon-path
	docker run -d --rm --name "$1" --privileged --network "$net" --ip "$2" \
		-v "$conf/$1.conf:/etc/swanctl/swanctl.conf:ro" \
		-v "$conf/aggressive.conf:/etc/strongswan.d/zz-aggressive.conf:ro" "$3" "$4" >/dev/null || exit 1
}
start moon 10.99.0.2 "$sw6" /usr/libexec/ipsec/charon
start carol 10.99.0.3 "$sw6" /usr/libexec/ipsec/charon
start moon5 10.99.0.4 "$sw5" /usr/lib/ipsec/charon
start sun5 10.99.0.6 "$sw5" /usr/lib/ipsec/charon
start carol5 10.99.0.5 "$sw5" /usr/lib/ipsec/charon
for c in moon carol moon5 sun5 carol5; do
	for _ in $(seq 20); do
		docker exec "$c" swanctl --load-all >/dev/null 2>&1 && break
		sleep 0.5
	done
done
docker exec moon swanctl --version | head -1
docker exec moon5 swanctl --version | head -1

failed=0
run() { # case initiator
	echo "=== $1"
	cat >"$work/case.sh" <<CASE
docker exec $2 swanctl --initiate --ike $1 --timeout 10 >"$work/$1.log" 2>&1
docker exec $2 swanctl --list-sas --ike $1 >"$work/$1.sas" 2>&1
docker exec $2 swanctl --terminate --ike $1 >/dev/null 2>&1
sleep 2
CASE
	"$work/ariadne" run --quiet --kernel=false --libraries=false --openssl-probe none --peers full \
		--idle 1s --state-dir "$work" --jsonl "$work/$1.jsonl" -- bash "$work/case.sh" 2>/dev/null
	if ! grep -q "established" "$work/$1.log"; then
		echo "  FAIL: strongSwan did not establish the IKE SA"
		grep -v "plugin '" "$work/$1.log" | tail -5
		failed=1
	fi
	# strongSwan's own description of the IKE SA: the line of algorithms.
	echo "  strongSwan: $(grep -m1 -E '^ +[A-Z0-9_]+(-[0-9]+)?/' "$work/$1.sas" | sed 's/^ *//')"
	python3 "$conf/check.py" "$1" "$work/$1.jsonl" "$conf/expect.json" || failed=1
}
for c in classic hybrid mlkem ppk retry; do run "$c" carol; done
for c in v1main v1aggr v2ecp; do run "$c" carol5; done

[ $failed -eq 0 ] && echo "PASS: ike" || echo "FAIL: ike"
exit $failed
