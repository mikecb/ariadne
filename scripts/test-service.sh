#!/bin/bash
# Smoke test of the installed package as a systemd service: start it, make one
# TLS handshake on loopback, stop it, and check that the handshake is in the
# capture store. Run as root on a host (or a systemd container) where the
# ariadne package is installed and the openssl command is available.
set -euo pipefail
port=${1:-14433}
fail() { echo "FAIL: $*" >&2; journalctl -u ariadne --no-pager 2>/dev/null | tail -20 >&2; exit 1; }

work=$(mktemp -d)
trap 'kill $server 2>/dev/null || true; rm -rf "$work"' EXIT
server=

[ "$(systemctl is-enabled ariadne 2>/dev/null)" = disabled ] || fail "the package enabled the service on install"
ariadne doctor

systemctl start ariadne
for _ in $(seq 20); do
	journalctl -u ariadne --no-pager | grep -q capturing && break
	sleep 0.5
done
[ "$(systemctl is-active ariadne)" = active ] || fail "service is not active"
pid=$(systemctl show -p MainPID --value ariadne)
echo "running as pid $pid: $(grep CapEff "/proc/$pid/status")"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/k.pem" -out "$work/c.pem" -subj /CN=localhost -days 1 2>/dev/null
openssl s_server -accept "$port" -cert "$work/c.pem" -key "$work/k.pem" -www >/dev/null 2>&1 &
server=$!
sleep 1
echo | openssl s_client -connect "127.0.0.1:$port" >/dev/null 2>&1 || fail "the test handshake itself failed"
sleep 2

[ "$(systemctl is-active ariadne)" = active ] || fail "service died while capturing"
systemctl stop ariadne
systemctl show ariadne -p Result -p ExecMainStatus
[ "$(systemctl show -p Result --value ariadne)" = success ] || fail "service did not stop cleanly"
[ "$(stat -c %a /var/lib/ariadne)" = 700 ] || fail "/var/lib/ariadne is not private"

journalctl -u ariadne --no-pager | tail -20
ariadne report /var/lib/ariadne/captures | tee "$work/report"
for role in client server; do
	grep -Eq "$role +[^ ]*:$port +TLSv1\.[23]" "$work/report" || fail "no $role handshake on port $port in the capture"
done
echo "PASS: service captured the handshake and stopped cleanly"
