#!/bin/bash
# Interoperability with the OpenTelemetry Collector, both ways: the agent
# sends its records to a Collector, which writes them to a file and forwards
# them, as OTLP/HTTP JSON, to an aggregator. Checks that the Collector takes
# what the agent sends, and that the aggregator takes what the Collector
# sends and files it as the agent's host. Needs root, docker, openssl and
# curl; run after "make build". CI runs it.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${OTELCOL_IMAGE:-otel/opentelemetry-collector-contrib:0.165.0}
work=$(mktemp -d)
chmod 777 "$work"
echo test-token >"$work/token"
host=$(hostname)

bin/ariadne aggregate --listen 127.0.0.1:4319 --store "$work/fleet" --token-file "$work/token" 2>"$work/aggregator.log" &
agg=$!
cleanup() {
	kill "$agg" "${server:-}" 2>/dev/null || true
	docker rm -f ariadne-otelcol >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() {
	echo "FAIL: $*" >&2
	echo "--- collector" >&2
	docker logs ariadne-otelcol 2>&1 | tail -40 >&2 || true
	echo "--- aggregator" >&2
	cat "$work/aggregator.log" >&2
	curl -s http://127.0.0.1:4319/metrics | grep aggregator >&2 || true
	exit 1
}

cat >"$work/config.yaml" <<'YAML'
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
exporters:
  file:
    path: /work/logs.json
  otlp_http/ariadne:
    logs_endpoint: http://127.0.0.1:4319/v1/logs
    encoding: json
    headers:
      Authorization: Bearer test-token
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [file, otlp_http/ariadne]
YAML
docker run -d --name ariadne-otelcol --network host -v "$work:/work" "$image" --config /work/config.yaml >/dev/null
ready=
for _ in $(seq 60); do
	if curl -sf -o /dev/null -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:4318/v1/logs; then
		ready=1
		break
	fi
	sleep 1
done
[ -n "$ready" ] || fail "the collector did not start"

# A TLS server on this host, and handshakes with it while the agent runs.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost \
	-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
openssl s_server -accept 127.0.0.1:8443 -key "$work/key.pem" -cert "$work/cert.pem" -www >/dev/null 2>&1 &
server=$!
sleep 1
sudo bin/ariadne run --quiet --kernel=false --openssl-probe=none --otlp http://127.0.0.1:4318 --duration 30s -- \
	sh -c 'sleep 3; for i in 1 2 3 4 5; do curl -sk -o /dev/null https://127.0.0.1:8443/; sleep 1; done'

stored=
for _ in $(seq 30); do
	if grep -qF '"ariadne.handshake"' "$work/logs.json" 2>/dev/null &&
		grep -qsF '"type":"handshake"' "$work/fleet/$host"/ariadne-*.jsonl; then
		stored=1
		break
	fi
	sleep 1
done
grep -qF '"ariadne.handshake"' "$work/logs.json" 2>/dev/null || fail "the collector did not receive the agent's handshakes"
if [ -z "$stored" ]; then
	ls -R "$work/fleet" >&2 || true
	head -c 2000 "$work/logs.json" >&2 || true
	fail "the aggregator has no handshakes for $host through the collector"
fi
bin/ariadne report "$work/fleet"
grep -q 'ariadne_aggregator_records_total{result="rejected"}' <(curl -s http://127.0.0.1:4319/metrics) &&
	fail "the aggregator rejected records from the collector"
echo PASS
