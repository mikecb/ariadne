"""Compare one captured IKE exchange with what the test case should negotiate.

Usage: check.py CASE CAPTURE.jsonl expect.json
The capture must hold exactly two IKE handshakes, the initiator's and the
responder's, both complete, both attributed to charon, both as expected.
"""
import json
import sys

case, capture, expect = sys.argv[1], sys.argv[2], json.load(open(sys.argv[3]))[sys.argv[1]]
quantum = expect.pop("quantum")
seen = []
for line in open(capture):
    rec = json.loads(line)
    h = rec.get("handshake") or rec
    if h.get("protocol") == "ike":
        seen.append(h)
errors = []
if sorted(h["role"] for h in seen) != ["client", "server"]:
    errors.append("want one client and one server record, got %s" % [h["role"] for h in seen])
for h in seen:
    ike = h["ike"]
    got = {k: ike.get(k) for k in expect}
    if got != expect:
        errors.append("%s: got %s, want %s" % (h["role"], got, expect))
    if h["kex_quantum"] != quantum:
        errors.append("%s: kex_quantum %s, want %s" % (h["role"], h["kex_quantum"], quantum))
    if h.get("partial"):
        errors.append("%s: partially observed: %s" % (h["role"], h["partial"]))
    if h["workload"].get("comm") != "charon":
        errors.append("%s: attributed to %s, want charon" % (h["role"], h["workload"]))
for h in seen[:1]:
    print("  ariadne:    %s %s" % (h["kex_quantum"], json.dumps(h["ike"], sort_keys=True)))
for e in errors:
    print("  FAIL: " + e)
sys.exit(1 if errors or not seen else 0)
