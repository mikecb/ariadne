package cbom

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func TestSuiteAlgs(t *testing.T) {
	for suite, want := range map[string][]string{
		"TLS_AES_256_GCM_SHA384":        {"AES-256-GCM/ae", "SHA-384/hash"},
		"TLS_AES_128_GCM_SHA256":        {"AES-128-GCM/ae", "SHA-256/hash"},
		"TLS_CHACHA20_POLY1305_SHA256":  {"ChaCha20-Poly1305/ae", "SHA-256/hash"},
		"ECDHE-RSA-AES256-GCM-SHA384":   {"AES-256-GCM/ae", "SHA-384/hash"},
		"ECDHE-ECDSA-CHACHA20-POLY1305": {"ChaCha20-Poly1305/ae"},
		"AES256-SHA":                    {"AES-256-CBC/block-cipher", "HMAC-SHA-1/mac"},
		"ECDHE-RSA-AES128-SHA":          {"AES-128-CBC/block-cipher", "HMAC-SHA-1/mac"},
		"0xC0FF":                        nil,
		"DES-CBC3-SHA":                  nil,
	} {
		var got []string
		for _, a := range suiteAlgs(suite) {
			got = append(got, a.name+"/"+a.primitive)
			if a.pqLevel != -1 {
				t.Errorf("%s: a quantum level is asserted for a symmetric algorithm", suite)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", suite, got, want)
		}
	}
}

func TestPublicKey(t *testing.T) {
	for _, c := range []struct {
		name, fallback, prim string
		level                int
	}{
		{"x25519", "key-agree", "key-agree", 0},
		{"secp384r1", "key-agree", "key-agree", 0},
		{"X25519MLKEM768", "key-agree", "kem", 3},
		{"SecP384r1MLKEM1024", "key-agree", "kem", 5},
		{"ML-KEM-512", "kem", "kem", 1},
		{"mlkem768x25519-sha256", "key-agree", "kem", 3},
		{"sntrup761x25519-sha512", "key-agree", "kem", -1},
		{"curve25519-sha256", "key-agree", "key-agree", 0},
		{"diffie-hellman-group14-sha256", "key-agree", "key-agree", 0},
		{"ML-DSA-65", "signature", "signature", 3},
		{"ML-DSA-87", "unknown", "signature", 5},
		{"RSA", "signature", "signature", 0},
		{"RSA", "pke", "pke", 0},
		{"ECDSA", "signature", "signature", 0},
		{"ssh-ed25519", "signature", "signature", 0},
		{"EC", "key-agree", "key-agree", 0},
		{"EC", "signature", "signature", 0},
		{"X25519", "unknown", "key-agree", 0},
		{"HKDF", "kdf", "kdf", -1},
		{"something-new", "unknown", "unknown", -1},
	} {
		a := publicKey(c.name, c.fallback)
		if a.primitive != c.prim || a.pqLevel != c.level {
			t.Errorf("publicKey(%q, %q) = %s level %d; want %s level %d", c.name, c.fallback, a.primitive, a.pqLevel, c.prim, c.level)
		}
	}
}

func build(t *testing.T, in Input) (map[string]any, map[string]map[string]any, map[string][]string) {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, in); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	comps := map[string]map[string]any{}
	for _, c := range doc["components"].([]any) {
		m := c.(map[string]any)
		ref := m["bom-ref"].(string)
		if comps[ref] != nil {
			t.Errorf("duplicate bom-ref %s", ref)
		}
		comps[ref] = m
	}
	deps := map[string][]string{}
	for _, d := range doc["dependencies"].([]any) {
		m := d.(map[string]any)
		xs, _ := m["dependsOn"].([]any) // omitted when empty
		for _, x := range xs {
			deps[m["ref"].(string)] = append(deps[m["ref"].(string)], x.(string))
		}
	}
	return doc, comps, deps
}

func TestWrite(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	in := Input{
		Meta: inventory.Meta{Host: "web-1", Kernel: "6.8.0", Sources: []string{"kernel", "wire"}},
		Usages: []inventory.Usage{
			{Workload: "nginx.service", Protocol: "tls", Role: "server", Version: "TLSv1.3", Kex: "X25519MLKEM768", KexQuantum: "pq-hybrid",
				Cipher: "TLS_AES_256_GCM_SHA384", Endpoint: ":443", Count: 98, ClientOffersPQ: 98, FirstSeen: t0, LastSeen: t0.Add(time.Hour)},
			{Workload: "nginx.service", Protocol: "tls", Role: "server", Version: "TLSv1.2", Kex: "x25519", KexQuantum: "vulnerable",
				Cipher: "ECDHE-RSA-AES256-GCM-SHA384", Auth: "RSA", Endpoint: ":443", Count: 2, FirstSeen: t0, LastSeen: t0},
			{Workload: "ssh.service", Protocol: "ssh", Role: "server", Version: "2.0", Kex: "mlkem768x25519-sha256", KexQuantum: "pq-hybrid",
				Cipher: "chacha20-poly1305@openssh.com", Auth: "ssh-ed25519", Endpoint: ":22", Count: 1, FirstSeen: t0, LastSeen: t0},
		},
		Kernel: []inventory.KernelUse{
			{Subsystem: "dm-crypt", Object: "root", Source: "snapshot", Note: "LUKS2", Algorithms: []inventory.KernelAlg{
				{Use: "cipher", Name: "aes-xts-plain64", KeyBits: 512}, {Use: "kdf", Name: "argon2id"}}},
			{Subsystem: "wireguard", Object: "wg0", Source: "snapshot", Algorithms: []inventory.KernelAlg{
				{Use: "key-agreement", Name: "curve25519", Quantum: "vulnerable"}}},
			{Subsystem: "crypto-api", Source: "snapshot", Count: 3, Algorithms: []inventory.KernelAlg{{Use: "compression", Name: "lzo"}}},
			{Subsystem: "fips-mode", Object: "enabled"},
		},
		Libraries: []inventory.Library{{Workload: inventory.Workload{Unit: "nginx.service"}, Processes: 4, Libraries: []string{"openssl"}}},
		LibraryOps: []inventory.LibraryOp{{Workload: inventory.Workload{Unit: "nginx.service"}, Library: "openssl", Layout: "3",
			Op: "sign", Algorithm: "ML-DSA-65", Quantum: "pq", Count: 100, MeanMicros: 1800, LatencyReliable: true}},
		Window: "1h", Gaps: []string{"gap one"}, Now: t0, Serial: "urn:uuid:00000000-0000-4000-8000-000000000000",
	}
	doc, comps, deps := build(t, in)

	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" || doc["serialNumber"] != in.Serial {
		t.Errorf("header: %v %v %v", doc["bomFormat"], doc["specVersion"], doc["serialNumber"])
	}
	meta := doc["metadata"].(map[string]any)
	if meta["component"].(map[string]any)["name"] != "web-1" || meta["timestamp"] != "2026-01-02T03:04:05Z" {
		t.Errorf("metadata: %v", meta)
	}
	props := map[string]string{}
	for _, p := range meta["properties"].([]any) {
		m := p.(map[string]any)
		props[m["name"].(string)] = m["value"].(string)
	}
	if props["ariadne:observation-window"] != "1h" || props["ariadne:not-covered"] != "gap one" ||
		props["ariadne:kernel-fips-mode"] != "enabled" || props["ariadne:sources"] != "kernel,wire" || props["ariadne:evidence"] == "" {
		t.Errorf("metadata properties: %v", props)
	}

	algProp := func(ref string) map[string]any {
		t.Helper()
		c := comps[ref]
		if c == nil {
			t.Fatalf("no component %s; have %v", ref, sortedKeys(comps))
		}
		cp := c["cryptoProperties"].(map[string]any)
		if c["type"] != "cryptographic-asset" || cp["assetType"] != "algorithm" {
			t.Errorf("%s: %v", ref, c)
		}
		return cp["algorithmProperties"].(map[string]any)
	}
	if p := algProp("crypto:algorithm:x25519mlkem768"); p["primitive"] != "kem" || p["nistQuantumSecurityLevel"] != float64(3) {
		t.Errorf("hybrid KEM: %v", p)
	}
	if p := algProp("crypto:algorithm:x25519"); p["primitive"] != "key-agree" || p["nistQuantumSecurityLevel"] != float64(0) {
		t.Errorf("x25519: %v", p)
	}
	if p := algProp("crypto:algorithm:ml-dsa-65"); p["primitive"] != "signature" || p["nistQuantumSecurityLevel"] != float64(3) {
		t.Errorf("ML-DSA: %v", p)
	}
	if p := algProp("crypto:algorithm:aes-256-gcm"); p["primitive"] != "ae" || p["nistQuantumSecurityLevel"] != nil {
		t.Errorf("AES-GCM: %v", p)
	}
	if p := algProp("crypto:algorithm:aes-xts-plain64 (512-bit key)"); p["primitive"] != "block-cipher" || p["parameterSetIdentifier"] != "512" {
		t.Errorf("disk cipher: %v", p)
	}
	if p := algProp("crypto:algorithm:curve25519"); p["nistQuantumSecurityLevel"] != float64(0) {
		t.Errorf("WireGuard key agreement: %v", p)
	}
	for ref := range comps {
		if strings.Contains(ref, "lzo") {
			t.Errorf("compression reported as a cryptographic asset: %s", ref)
		}
	}

	tls13 := comps["crypto:protocol:tls:1.3"]["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)
	suites := tls13["cipherSuites"].([]any)
	if tls13["type"] != "tls" || tls13["version"] != "1.3" || len(suites) != 1 || suites[0].(map[string]any)["name"] != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("TLS 1.3 protocol: %v", tls13)
	}
	for _, ref := range []string{"crypto:protocol:tls:1.2", "crypto:protocol:ssh:2.0", "crypto:protocol:wireguard", "library:openssl", "kernel", "workload:ssh.service"} {
		if comps[ref] == nil {
			t.Errorf("missing component %s", ref)
		}
	}

	nginx := deps["workload:nginx.service"]
	for _, want := range []string{"crypto:protocol:tls:1.3", "crypto:protocol:tls:1.2", "crypto:algorithm:x25519mlkem768",
		"crypto:algorithm:ml-dsa-65", "crypto:algorithm:rsa", "library:openssl"} {
		if !slices.Contains(nginx, want) {
			t.Errorf("nginx does not depend on %s: %v", want, nginx)
		}
	}
	if !slices.Contains(deps["host"], "workload:nginx.service") || !slices.Contains(deps["host"], "kernel") {
		t.Errorf("host dependencies: %v", deps["host"])
	}
	if !slices.Contains(deps["crypto:protocol:wireguard"], "crypto:algorithm:curve25519") {
		t.Errorf("wireguard dependencies: %v", deps["crypto:protocol:wireguard"])
	}
	// Every dependency edge must point at a component that exists.
	for from, tos := range deps {
		for _, to := range append(tos, from) {
			if to != "host" && comps[to] == nil {
				t.Errorf("dangling reference %s (from %s)", to, from)
			}
		}
	}

	var observed []string
	for _, p := range comps["workload:nginx.service"]["properties"].([]any) {
		observed = append(observed, p.(map[string]any)["value"].(string))
	}
	joined := strings.Join(observed, "\n")
	for _, want := range []string{"count=98", "kex=X25519MLKEM768", "client_offers_pq=98", "op=sign algorithm=ML-DSA-65", "first_seen=2026-01-02T03:04:05Z"} {
		if !strings.Contains(joined, want) {
			t.Errorf("nginx evidence lacks %q:\n%s", want, joined)
		}
	}
}

func TestWriteEmpty(t *testing.T) {
	doc, comps, deps := build(t, Input{})
	if len(comps) != 0 || doc["metadata"].(map[string]any)["component"].(map[string]any)["name"] != "unknown-host" {
		t.Errorf("empty input: %v", doc)
	}
	if !strings.HasPrefix(doc["serialNumber"].(string), "urn:uuid:") || len(doc["serialNumber"].(string)) != 45 {
		t.Errorf("serial %v", doc["serialNumber"])
	}
	_ = deps
}

// TestSymmetricPrimitives checks the primitive given to the ciphers and
// digests the library probes name.
func TestSymmetricPrimitives(t *testing.T) {
	wl := inventory.Workload{Unit: "app.service"}
	var ops []inventory.LibraryOp
	want := map[string]string{
		"AES-128-GCM": "ae", "CHACHA20-POLY1305": "ae", "XSALSA20-POLY1305": "ae", "AEGIS-256": "ae", "AES-128-OCB": "ae",
		"AES-256-CBC": "block-cipher", "AES-256": "block-cipher", "DES-EDE3": "block-cipher",
		"CHACHA20": "stream-cipher", "RC4": "stream-cipher", "SALSA20": "stream-cipher",
		"SHA384": "hash", "BLAKE2B": "hash", "SHAKE128": "xof",
	}
	for alg := range want {
		op := "cipher"
		if p := want[alg]; p == "hash" || p == "xof" {
			op = "digest"
		}
		ops = append(ops, inventory.LibraryOp{Workload: wl, Library: "nettle", Op: op, Algorithm: alg, Count: 1, Untimed: true, Sampled: op == "digest"})
	}
	_, comps, _ := build(t, Input{Meta: inventory.Meta{Host: "h"}, LibraryOps: ops, Now: time.Now(), Serial: "urn:uuid:00000000-0000-4000-8000-000000000000"})
	for alg, prim := range want {
		c := comps["crypto:algorithm:"+strings.ToLower(alg)]
		if c == nil {
			t.Errorf("%s: no component", alg)
			continue
		}
		if got := c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["primitive"]; got != prim {
			t.Errorf("%s: %v, want %s", alg, got, prim)
		}
	}
}
