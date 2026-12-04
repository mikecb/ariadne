package export

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/policy"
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
	j.LibraryOp(inventory.LibraryOp{Time: now, Library: "openssl", Op: "sign", Algorithm: "ML-DSA-65", Quantum: "pq", Count: 9, Log2NS: []uint64{0, 9}})
	// A line from the first release (no type), garbage, and an unknown type.
	buf.WriteString(`{"time":"2026-01-01T00:00:00Z","protocol":"ssh","role":"server","local":"a:22","remote":"b:1","workload":{},"kex_quantum":"vulnerable","client_offers_pq":false}` + "\n")
	buf.WriteString("not json\n")
	buf.WriteString(`{"type":"future-thing"}` + "\n")

	var hs []inventory.Handshake
	var ks []inventory.KernelUse
	var ls []inventory.Library
	var os []inventory.LibraryOp
	skipped, err := ReadJSONL(&buf, Handlers{
		Handshake: func(v inventory.Handshake) { hs = append(hs, v) },
		Kernel:    func(v inventory.KernelUse) { ks = append(ks, v) },
		Library:   func(v inventory.Library) { ls = append(ls, v) },
		LibraryOp: func(v inventory.LibraryOp) { os = append(os, v) },
	})
	if len(os) != 1 || os[0].Algorithm != "ML-DSA-65" || os[0].Count != 9 || len(os[0].Log2NS) != 2 {
		t.Errorf("library ops %+v", os)
	}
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

func TestFindingsAndMeta(t *testing.T) {
	var buf bytes.Buffer
	NewJSONL(&buf).Meta(inventory.Meta{Host: "web-1", Sources: []string{"wire"}})
	var got inventory.Meta
	if _, err := ReadJSONL(&buf, Handlers{Meta: func(m inventory.Meta) { got = m }}); err != nil || got.Host != "web-1" {
		t.Errorf("meta round trip: %+v %v", got, err)
	}

	var b strings.Builder
	Findings(&b, nil)
	if b.String() != "No findings.\n" {
		t.Errorf("empty findings: %q", b.String())
	}
	b.Reset()
	subjects := []policy.Subject{{Name: "/a/very/long/path/that/goes/on/and/on/bin/server server :443", Count: 9}}
	for i := 0; i < 6; i++ {
		subjects = append(subjects, policy.Subject{Name: "x", Count: 1})
	}
	Findings(&b, []policy.Finding{{Profile: "p", Count: 15, Subjects: subjects,
		Rule: policy.Rule{ID: "r1", Title: "Something weak", Severity: "high", Deadline: "2035-12-31", Advice: "Fix it."}}})
	for _, want := range []string{"[HIGH] Something weak (p/r1): 15 observed, due 2035-12-31", ".../bin/server server :443", "... and 2 more", "Fix it."} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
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
		LibraryOps: []inventory.LibraryOp{
			{Workload: inventory.Workload{Unit: "nginx.service"}, Library: "openssl", Layout: "3", Op: "encapsulate", Algorithm: "X25519MLKEM768",
				Quantum: "pq-hybrid", Count: 12, MeanMicros: 210, P50Micros: 262.1, P99Micros: 1048.6, ProbeOverheadMicros: 30, LatencyReliable: true},
			{Workload: inventory.Workload{Unit: "nginx.service"}, Library: "openssl", Layout: "3", Op: "key-agreement", Algorithm: "X25519",
				Quantum: "vulnerable", Count: 3, MeanMicros: 60, P50Micros: 65.5, P99Micros: 131.1, ProbeOverheadMicros: 30},
			{Workload: inventory.Workload{Unit: "api.service"}, Library: "go", Layout: "go1.26.0", Op: "sign", Algorithm: "ED25519",
				Quantum: "vulnerable", Count: 41, Untimed: true},
			{Workload: inventory.Workload{Unit: "tomcat.service"}, Library: "java", Layout: "21.0.13", Provider: "SunEC", Op: "signature",
				Algorithm: "SHA256withECDSA", Quantum: "vulnerable", Count: 7, Untimed: true, Requests: true},
			{Workload: inventory.Workload{Unit: "nginx.service"}, Library: "openssl", Layout: "3", Op: "digest",
				Algorithm: "SHA384", Quantum: "symmetric-ok", Count: 512, Untimed: true, Sampled: true},
		},
		Window: "1m", Gaps: []string{"something"},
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
		"LIBRARY OPERATIONS", "openssl 3", "X25519MLKEM768", "210µs", "<1.0ms", "60µs*", "~30µs", "include the probe cost shown", "mostly measures the probe",
		"go go1.26.0", "41  ", "java 21.0.13 (SunEC)", "SHA256withECDSA", "7+", "how often the JVM asked for the algorithm",
		"digest", "SHA384", "symmetric-ok", "512~", "seen in short sampling windows",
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
	if strings.Contains(b.String(), "LIBRARY OPERATIONS") {
		t.Error("library operations section shown although probes were off")
	}
	for _, want := range []string{"None observed.", "Nothing in use was found.", "None found.", "HANDSHAKES (TLS, QUIC, SSH, IKE)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("empty report missing %q", want)
		}
	}
}
