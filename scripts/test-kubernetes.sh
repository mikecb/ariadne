#!/bin/bash
# End-to-end test of the DaemonSet: deploy Ariadne to a cluster, run a
# Deployment that makes TLS handshakes, and check that the agent names them
# by namespace, controller and container, and that they reach the aggregator,
# filed under the node. Needs docker, kubectl and a k3s cluster on this host.
# CI runs it.
#
# Not kind: its nodes are containers with their own PID namespace, and the
# kernel reports processes as the host numbers them, so the agent cannot
# find them there (see "ariadne doctor").
set -euo pipefail
cd "$(dirname "$0")/.."
# The agent's log so far. Read whole before searching it: with pipefail, grep
# -q or head ending a pipe early would fail it.
logs() { kubectl -n ariadne logs ds/ariadne 2>/dev/null || true; }
fail() {
	echo "FAIL: $*" >&2
	kubectl -n ariadne get pods -o wide >&2 || true
	kubectl -n ariadne describe pods >&2 || true
	kubectl -n ariadne logs ds/ariadne --tail=50 >&2 || true
	echo "--- aggregator" >&2
	kubectl -n ariadne logs deploy/ariadne-aggregator --tail=50 >&2 || true
	kubectl -n demo get pods -o wide >&2 || true
	# Without the API server: from the node itself.
	echo "--- k3s" >&2
	sudo journalctl -u k3s --no-pager 2>/dev/null | grep -iE 'panic|fatal|signal|exit|unexpected|SIG' | tail -40 >&2 || true
	sudo journalctl -u k3s --no-pager 2>/dev/null | tail -20 >&2 || true
	echo "--- agent (not observations)" >&2
	sudo sh -c 'cat /var/log/pods/ariadne_*/ariadne/*.log' 2>/dev/null | grep -v '"type":"handshake"' | tail -60 >&2 || true
	exit 1
}

docker build -t ariadne:dev .
docker build -t ariadne-tls-test:dev - <<'DOCKERFILE'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl curl && rm -rf /var/lib/apt/lists/*
DOCKERFILE
docker save ariadne:dev ariadne-tls-test:dev | sudo k3s ctr -n k8s.io images import -

# The agent probes every process, the cluster's own included: it must not
# disturb them. k3s runs the API server, kubelet and containerd in one Go
# program; it is checked to be the same process at the end.
k3s_pid=$(systemctl show -p MainPID --value k3s)
k3s_restarts=$(systemctl show -p NRestarts --value k3s)

kubectl apply -f deploy/kubernetes/ariadne.yaml
kubectl -n ariadne rollout status ds/ariadne --timeout=180s || fail "the DaemonSet did not start"
for _ in $(seq 30); do
	grep -q capturing <<<"$(logs)" && break
	sleep 1
done
grep -v '^{' <<<"$(logs)" || true
grep -q 'naming workloads by Kubernetes pod' <<<"$(logs)" || fail "the agent did not find the API server"
grep -q '^ariadne: warning' <<<"$(logs)" && fail "the agent warned at start"

kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: demo
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: tls
  namespace: demo
spec:
  replicas: 1
  selector:
    matchLabels: {app: tls}
  template:
    metadata:
      labels: {app: tls}
    spec:
      containers:
        - name: server
          image: ariadne-tls-test:dev
          imagePullPolicy: Never
          command: [sh, -c]
          args:
            - |
              openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=tls -keyout /tmp/k -out /tmp/c 2>/dev/null
              openssl s_server -accept 8443 -key /tmp/k -cert /tmp/c -www >/dev/null 2>&1 &
              while sleep 2; do curl -sk https://127.0.0.1:8443/ >/dev/null || true; done
YAML
kubectl -n demo rollout status deploy/tls --timeout=180s || fail "the test workload did not start"

for _ in $(seq 60); do
	line=$(logs | grep '"type":"handshake"' 2>/dev/null | grep -m1 '"namespace":"demo"') || true
	[ -n "$line" ] && break
	sleep 2
done
[ -n "$line" ] || fail "no handshake named by pod"
echo "$line"
for want in '"controller":"deployment/tls"' '"container_name":"server"' '"protocol":"tls"'; do
	grep -qF "$want" <<<"$line" || fail "handshake lacks $want"
done

# The aggregator has the node's records, under the node's name.
kubectl -n ariadne rollout status deploy/ariadne-aggregator --timeout=180s || fail "the aggregator did not start"
node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
report=
for _ in $(seq 30); do
	report=$(kubectl -n ariadne exec deploy/ariadne-aggregator -- ariadne report "/var/lib/ariadne/$node" 2>&1) || true
	grep -qF 'deployment/tls' <<<"$report" && break
	sleep 2
done
head -40 <<<"$report"
grep -qF 'deployment/tls' <<<"$report" || fail "the aggregator has no handshakes from the test workload for node $node"
# Sends that time out while the aggregator starts are retried, and are
# fine; records it refused are not.
grep -E '^ariadne: OTLP: .*(refused|rejected)' <<<"$(logs)" && fail "the aggregator refused the agent's records"
# A token for the API server, as every pod has, is refused.
code=$(kubectl -n demo exec deploy/tls -- sh -c 'curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" -H "Content-Type: application/json" -d "{}" http://ariadne-aggregator.ariadne.svc:4318/v1/logs')
[ "$code" = 401 ] || fail "the aggregator answered $code to a token not issued for it"

echo "--- what the agent probed and counted"
grep -v '"type":"handshake"' <<<"$(logs)" | grep -E '^ariadne:|"type":"library-op"' | cut -c1-400 | head -40 || true
[ "$(systemctl show -p MainPID --value k3s)" = "$k3s_pid" ] &&
	[ "$(systemctl show -p NRestarts --value k3s)" = "$k3s_restarts" ] ||
	fail "k3s restarted while the agent ran (was pid $k3s_pid)"
echo "PASS"
