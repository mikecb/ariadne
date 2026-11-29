package export

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func TestJSONLRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	j := NewJSONL(&buf)
	now := time.Now().UTC().Truncate(time.Second)
	h := inventory.Handshake{Time: now, Protocol: "tls", Role: "client", Local: "10.0.0.1:1", Remote: "h-abc:443",
		Workload: inventory.Workload{Exe: "/usr/bin/curl"}, KexQuantum: inventory.QuantumHybrid,
		TLS: &inventory.TLS{Version: "TLSv1.3", Group: "X25519MLKEM768"}}
	k := inventory.KernelUse{Time: now, Subsystem: "dm-crypt", Object: "root", Source: "snapshot",
		Algorithms: []inventory.KernelAlg{{Use: "cipher", Name: "aes-xts-plain64", KeyBits: 512}}}
	l := inventory.Library{Time: now, Workload: inventory.Workload{Comm: "java"}, Processes: 2, Libraries: []string{"jvm"}}
	if err := j.Handshake(h); err != nil {
		t.Fatal(err)
	}
	j.Kernel(k)
	j.Library(l)
	// A line from the first release (no type), garbage, and an unknown type.
	buf.WriteString(`{"time":"2026-01-01T00:00:00Z","protocol":"ssh","role":"server","local":"a:22","remote":"b:1","workload":{},"kex_quantum":"vulnerable","client_offers_pq":false}` + "\n")
	buf.WriteString("not json\n")
	buf.WriteString(`{"type":"future-thing"}` + "\n")

	var hs []inventory.Handshake
	var ks []inventory.KernelUse
	var ls []inventory.Library
	skipped, err := ReadJSONL(&buf, Handlers{
		Handshake: func(v inventory.Handshake) { hs = append(hs, v) },
		Kernel:    func(v inventory.KernelUse) { ks = append(ks, v) },
		Library:   func(v inventory.Library) { ls = append(ls, v) },
	})
	if err != nil || skipped != 2 {
		t.Fatalf("skipped %d err %v", skipped, err)
	}
	if len(hs) != 2 || hs[0].TLS.Group != "X25519MLKEM768" || !hs[0].Time.Equal(now) || hs[1].Protocol != "ssh" {
		t.Errorf("handshakes %+v", hs)
	}
	if len(ks) != 1 || ks[0].Algorithms[0].KeyBits != 512 || ks[0].Object != "root" {
		t.Errorf("kernel %+v", ks)
	}
	if len(ls) != 1 || ls[0].Processes != 2 || ls[0].Workload.Comm != "java" {
		t.Errorf("libraries %+v", ls)
	}
}

func TestTable(t *testing.T) {
	var agg inventory.Aggregator
	agg.Add(inventory.Handshake{Protocol: "tls", Role: "client", Remote: "h-1:443", KexQuantum: inventory.QuantumHybrid,
		Workload: inventory.Workload{Exe: "/usr/bin/curl"}, TLS: &inventory.TLS{Version: "TLSv1.3", Group: "X25519MLKEM768", SNI: "example.org"}})
	agg.Add(inventory.Handshake{Protocol: "ssh", Role: "server", Local: "10.0.0.1:22", Remote: "h-2:5", KexQuantum: inventory.QuantumVulnerable,
		Workload: inventory.Workload{Unit: "ssh.service"}, SSH: &inventory.SSH{Kex: "curve25519-sha256", HostKey: "ssh-ed25519"}, Partial: []string{"x"}})
	var b strings.Builder
	err := Table(&b, Report{
		Usages: agg.Usages(),
		Kernel: []inventory.KernelUse{
			{Subsystem: "wireguard", Object: "wg0", Algorithms: []inventory.KernelAlg{{Use: "key-agreement", Name: "curve25519", Quantum: "vulnerable"}}},
			{Subsystem: "fips-mode", Object: "enabled"},
		},
		Libraries: []inventory.Library{{Workload: inventory.Workload{Comm: "java"}, Processes: 3, Libraries: []string{"jvm", "nss"}}},
		Window:    "1m", Gaps: []string{"something"},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"example.org:443", "X25519MLKEM768", "pq-hybrid", "ssh.service", ":22", "SSH-2.0",
		"2 handshakes: 1 post-quantum hybrid, 1 quantum-vulnerable, 0 unknown key exchange; 1 partially observed",
		"wg0", "key-agreement curve25519 [vulnerable]", "Kernel FIPS mode: enabled",
		"java", "jvm, nss", "Observation window: 1m.", "Not covered: something",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "fips-mode") {
		t.Error("fips-mode should be a summary line, not a table row")
	}

	b.Reset()
	Table(&b, Report{})
	for _, want := range []string{"None observed.", "Nothing in use was found.", "None found."} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("empty report missing %q", want)
		}
	}
}
