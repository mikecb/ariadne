package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pat, val string
		want     bool
	}{
		{"", "", true}, {"", "x", false}, {"?*", "", false}, {"?*", "x", true},
		{"tlsv1.2", "TLSv1.2", true}, {"*RC4*", "ECDHE-RSA-RC4-SHA", true}, {"*RC4*", "AES256-SHA", false},
		{"*nginx*", "/usr/sbin/nginx", true}, {"/usr/*/nginx", "/usr/local/sbin/nginx", true},
		{"*-SHA", "AES256-SHA", true}, {"*-SHA", "AES256-SHA256", false},
		{"a*b*c", "aXXbYYc", true}, {"a*b*c", "aXXbYY", false}, {"*", "", true},
		{"hmac-sha1*", "hmac-sha1-etm@openssh.com", true}, {"[x]", "[x]", true},
	} {
		if got := glob(c.pat, c.val); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.pat, c.val, got)
		}
	}
}

func tlsHS(role, workload, version, group, suite, quantum string, offersPQ bool) inventory.Handshake {
	return inventory.Handshake{Protocol: "tls", Role: role, Local: "10.0.0.1:443", Remote: "h-1:5555",
		Workload: inventory.Workload{Unit: workload}, KexQuantum: quantum, ClientOffersPQ: offersPQ,
		TLS: &inventory.TLS{Version: version, Group: group, CipherSuite: suite}}
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule.ID)
	}
	slices.Sort(out)
	return out
}

func evaluate(t *testing.T, profile string, facts ...Fact) []Finding {
	t.Helper()
	p, err := Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEvaluator(p)
	for _, f := range facts {
		e.Add(f)
	}
	return e.Findings()
}

func TestShippedProfilesLoad(t *testing.T) {
	names := Shipped()
	if !slices.Equal(names, []string{"baseline-hygiene", "cnsa-2.0", "pqc-readiness"}) {
		t.Fatalf("shipped: %v", names)
	}
	for _, n := range names {
		p, err := Load(n)
		if err != nil {
			t.Errorf("%s: %v", n, err)
			continue
		}
		if p.Name != n || p.Description == "" || p.Basis == "" {
			t.Errorf("%s: name %q, description or basis missing", n, p.Name)
		}
	}
	if _, err := Load("no-such-profile"); err == nil || !strings.Contains(err.Error(), "pqc-readiness") {
		t.Errorf("unknown profile error should list the built-in ones: %v", err)
	}
}

func TestPQCReadiness(t *testing.T) {
	pq := FromHandshake(tlsHS("server", "nginx.service", "TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", inventory.QuantumHybrid, true))
	if got := evaluate(t, "pqc-readiness", pq); len(got) != 0 {
		t.Errorf("a hybrid TLS 1.3 handshake produced findings: %v", ids(got))
	}

	classical := FromHandshake(tlsHS("server", "nginx.service", "TLSv1.3", "x25519", "TLS_AES_256_GCM_SHA384", inventory.QuantumVulnerable, false))
	got := evaluate(t, "pqc-readiness", classical, classical, pq)
	if !slices.Equal(ids(got), []string{"peer-does-not-offer-pq", "tls-kex-classical"}) {
		t.Fatalf("findings: %v", ids(got))
	}
	if got[0].Rule.ID != "tls-kex-classical" || got[0].Count != 2 || got[0].Rule.Deadline == "" {
		t.Errorf("most severe finding first, counted twice: %+v", got[0])
	}
	if len(got[0].Subjects) != 1 || got[0].Subjects[0].Name != "nginx.service server :443" {
		t.Errorf("subjects: %+v", got[0].Subjects)
	}

	old := tlsHS("client", "app.service", "TLSv1.2", "secp256r1", "ECDHE-RSA-AES256-GCM-SHA384", inventory.QuantumVulnerable, false)
	old.TLS.ServerCert = &inventory.Cert{KeyAlg: "RSA", KeyBits: 2048, SigAlg: "SHA256-RSA"}
	if got := ids(evaluate(t, "pqc-readiness", FromHandshake(old))); !slices.Equal(got, []string{"tls-auth-classical", "tls-kex-classical", "tls-version-blocks-pq"}) {
		t.Errorf("TLS 1.2 client: %v", got)
	}

	ssh := inventory.Handshake{Protocol: "ssh", Role: "client", Remote: "h-2:22", KexQuantum: inventory.QuantumHybrid,
		SSH: &inventory.SSH{Kex: "mlkem768x25519-sha256", HostKey: "ssh-ed25519", CipherC2S: "chacha20-poly1305@openssh.com"}}
	if got := ids(evaluate(t, "pqc-readiness", FromHandshake(ssh))); !slices.Equal(got, []string{"ssh-host-key-classical"}) {
		t.Errorf("PQ SSH: %v", got)
	}

	wg := FromKernel(inventory.KernelUse{Subsystem: "wireguard", Object: "wg0", Algorithms: []inventory.KernelAlg{
		{Use: "key-agreement", Name: "curve25519", Quantum: "vulnerable"}, {Use: "aead", Name: "chacha20poly1305"}}})
	if got := evaluate(t, "pqc-readiness", wg...); len(got) != 1 || got[0].Rule.ID != "wireguard-classical" || got[0].Count != 1 {
		t.Errorf("wireguard: %+v", got)
	}

	ops := []Fact{
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "sign", Algorithm: "RSA", Quantum: "vulnerable", Count: 40}),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "key-agreement", Algorithm: "X25519", Quantum: "vulnerable", Count: 7}),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "sign", Algorithm: "ML-DSA-65", Quantum: "pq", Count: 5}),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "kdf", Algorithm: "HKDF", Count: 900}),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "cipher", Algorithm: "AES-128-GCM", Quantum: "symmetric-ok", Count: 9}),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "digest", Algorithm: "MD5", Quantum: "symmetric-weak", Count: 9, Sampled: true}),
	}
	got = evaluate(t, "pqc-readiness", ops...)
	if !slices.Equal(ids(got), []string{"library-key-establishment-classical", "library-signature-classical"}) {
		t.Fatalf("library ops: %v", ids(got))
	}
	for _, f := range got {
		if (f.Rule.ID == "library-signature-classical" && f.Count != 40) || (f.Rule.ID == "library-key-establishment-classical" && f.Count != 7) {
			t.Errorf("%s weighted %d", f.Rule.ID, f.Count)
		}
	}
}

func TestBaselineHygiene(t *testing.T) {
	good := tlsHS("server", "a", "TLSv1.3", "x25519", "TLS_AES_256_GCM_SHA384", inventory.QuantumVulnerable, false)
	good12 := tlsHS("server", "a", "TLSv1.2", "x25519", "ECDHE-RSA-AES256-GCM-SHA384", inventory.QuantumVulnerable, false)
	good12.TLS.ServerCert = &inventory.Cert{KeyAlg: "RSA", KeyBits: 2048, SigAlg: "SHA256-RSA"}
	good12.TLS.KexSigAlg = "rsa_pss_rsae_sha256"
	goodSSH := inventory.Handshake{Protocol: "ssh", Role: "server", Local: "h:22", SSH: &inventory.SSH{
		Kex: "curve25519-sha256", HostKey: "ssh-ed25519", CipherC2S: "aes256-gcm@openssh.com", MACC2S: "implicit"}}
	luks2 := FromKernel(inventory.KernelUse{Subsystem: "dm-crypt", Object: "root", Note: "LUKS2", Algorithms: []inventory.KernelAlg{
		{Use: "cipher", Name: "aes-xts-plain64", KeyBits: 512}, {Use: "kdf", Name: "argon2id"}}})
	clean := append([]Fact{FromHandshake(good), FromHandshake(good12), FromHandshake(goodSSH),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "cipher", Algorithm: "AES-256-ECB", Quantum: "symmetric-ok", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Library: "boringssl", Op: "digest", Algorithm: "SHA256", Quantum: "symmetric-ok", Count: 1, Sampled: true})}, luks2...)
	if got := evaluate(t, "baseline-hygiene", clean...); len(got) != 0 {
		t.Fatalf("clean configuration produced findings: %v", ids(got))
	}

	bad := tlsHS("server", "legacy", "TLSv1.0", "", "AES256-SHA", inventory.QuantumVulnerable, false)
	bad.TLS.ServerCert = &inventory.Cert{KeyAlg: "RSA", KeyBits: 1024, SigAlg: "SHA1-RSA"}
	rc4 := tlsHS("server", "legacy", "TLSv1.2", "x25519", "ECDHE-RSA-RC4-SHA", inventory.QuantumVulnerable, false)
	badSSH := inventory.Handshake{Protocol: "ssh", Role: "server", Local: "h:22", SSH: &inventory.SSH{
		Kex: "diffie-hellman-group14-sha1", HostKey: "ssh-rsa", CipherC2S: "aes128-cbc", MACC2S: "hmac-sha1"}}
	luks1 := FromKernel(inventory.KernelUse{Subsystem: "dm-crypt", Object: "old", Note: "LUKS1", Algorithms: []inventory.KernelAlg{
		{Use: "cipher", Name: "aes-cbc-essiv:sha256", KeyBits: 256}, {Use: "kdf", Name: "pbkdf2-sha256"}}})
	md5 := FromKernel(inventory.KernelUse{Subsystem: "crypto-api", Algorithms: []inventory.KernelAlg{{Use: "hash", Name: "hmac(md5)"}}})
	facts := append(append([]Fact{FromHandshake(bad), FromHandshake(rc4), FromHandshake(badSSH),
		FromLibraryOp(inventory.LibraryOp{Library: "openssl", Op: "cipher", Algorithm: "DES-EDE3-CBC", Quantum: "symmetric-weak", Count: 2})}, luks1...), md5...)
	got := evaluate(t, "baseline-hygiene", facts...)
	want := []string{"disk-luks1", "disk-weak-cipher-mode", "kernel-broken-algorithm", "library-weak-symmetric", "ssh-cbc-cipher", "ssh-weak-host-key", "ssh-weak-kex",
		"ssh-weak-mac", "tls-broken-cipher", "tls-cbc-cipher", "tls-no-forward-secrecy", "tls-obsolete-version", "tls-sha1-certificate", "tls-small-rsa-key"}
	if !slices.Equal(ids(got), want) {
		t.Errorf("findings:\n got %v\nwant %v", ids(got), want)
	}
	if got[0].Rule.Severity != "critical" {
		t.Errorf("first finding should be the critical one, got %s (%s)", got[0].Rule.ID, got[0].Rule.Severity)
	}
}

func TestCNSA(t *testing.T) {
	ok := FromHandshake(tlsHS("server", "a", "TLSv1.3", "SecP384r1MLKEM1024", "TLS_AES_256_GCM_SHA384", inventory.QuantumHybrid, true))
	okOps := []Fact{
		FromLibraryOp(inventory.LibraryOp{Op: "sign", Algorithm: "ML-DSA-87", Quantum: "pq", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Op: "encapsulate", Algorithm: "ML-KEM-1024", Quantum: "pq", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Op: "kdf", Algorithm: "HKDF", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Op: "cipher", Algorithm: "AES-256-GCM", Quantum: "symmetric-ok", Count: 1}),
		// A key schedule whose mode is not known (Nettle, wolfSSL).
		FromLibraryOp(inventory.LibraryOp{Library: "nettle", Op: "cipher", Algorithm: "AES-256", Quantum: "symmetric-ok", Count: 1, Sampled: true}),
		FromLibraryOp(inventory.LibraryOp{Op: "digest", Algorithm: "SHA384", Quantum: "symmetric-ok", Count: 1, Sampled: true}),
		// A JVM's request for a cipher is not a symmetric cipher.
		FromLibraryOp(inventory.LibraryOp{Library: "java", Op: "cipher", Algorithm: "RSA/ECB/OAEPPadding", Count: 1, Requests: true}),
	}
	if got := evaluate(t, "cnsa-2.0", append(okOps, ok)...); len(got) != 0 {
		t.Fatalf("compliant observations produced findings: %v", ids(got))
	}
	notOK := FromHandshake(tlsHS("server", "a", "TLSv1.3", "X25519MLKEM768", "TLS_AES_128_GCM_SHA256", inventory.QuantumHybrid, true))
	xts256 := FromKernel(inventory.KernelUse{Subsystem: "dm-crypt", Object: "d", Note: "LUKS2", Algorithms: []inventory.KernelAlg{{Use: "cipher", Name: "aes-xts-plain64", KeyBits: 256}}})
	facts := append(xts256, notOK, FromLibraryOp(inventory.LibraryOp{Op: "sign", Algorithm: "ML-DSA-65", Quantum: "pq", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Op: "cipher", Algorithm: "AES-128-GCM", Quantum: "symmetric-ok", Count: 1}),
		FromLibraryOp(inventory.LibraryOp{Op: "digest", Algorithm: "SHA256", Quantum: "symmetric-ok", Count: 1, Sampled: true}))
	if got := ids(evaluate(t, "cnsa-2.0", facts...)); !slices.Equal(got, []string{"cipher-not-aes256", "disk-key-under-256", "kex-not-mlkem1024",
		"library-cipher-not-aes256", "library-digest-not-sha384", "library-signature-not-mldsa87", "tls-hash-not-sha384"}) {
		t.Errorf("findings: %v", got)
	}
}

func ikeHS(version, encr, prf, integ, ke string, addke []string, quantum string) inventory.Handshake {
	return inventory.Handshake{Protocol: "ike", Role: "client", Local: "10.0.0.1:500", Remote: "h-3:500", KexQuantum: quantum,
		Workload: inventory.Workload{Unit: "strongswan.service"},
		IKE:      &inventory.IKE{Version: version, Encr: encr, PRF: prf, Integrity: integ, KE: ke, AddKE: addke}}
}

func TestQUICAndIKE(t *testing.T) {
	quic := tlsHS("client", "browser", "TLSv1.3", "x25519", "TLS_AES_128_GCM_SHA256", inventory.QuantumVulnerable, false)
	quic.Protocol = "quic"
	if got := ids(evaluate(t, "pqc-readiness", FromHandshake(quic))); !slices.Equal(got, []string{"tls-kex-classical"}) {
		t.Errorf("classical QUIC: %v", got)
	}
	if got := ids(evaluate(t, "cnsa-2.0", FromHandshake(quic))); !slices.Contains(got, "tls-hash-not-sha384") || !slices.Contains(got, "cipher-not-aes256") {
		t.Errorf("QUIC under CNSA: %v", got)
	}

	classical := FromHandshake(ikeHS("IKEv2", "aes-gcm-16-256", "hmac-sha2-384", "", "ecp384", nil, inventory.QuantumVulnerable))
	hybrid := FromHandshake(ikeHS("IKEv2", "aes-gcm-16-256", "hmac-sha2-384", "", "ecp384", []string{"ml-kem-1024"}, inventory.QuantumHybrid))
	ppk := FromHandshake(ikeHS("IKEv2", "aes-gcm-16-256", "hmac-sha2-384", "", "ecp384", nil, inventory.QuantumPSK))
	if hybrid.Fields["kex"] != "ecp384+ml-kem-1024" {
		t.Errorf("IKE kex fact: %q", hybrid.Fields["kex"])
	}
	if got := ids(evaluate(t, "pqc-readiness", classical)); !slices.Equal(got, []string{"ike-kex-classical"}) {
		t.Errorf("classical IKE: %v", got)
	}
	if got := evaluate(t, "pqc-readiness", hybrid); len(got) != 0 {
		t.Errorf("hybrid IKE: %v", ids(got))
	}
	if got := ids(evaluate(t, "pqc-readiness", ppk)); !slices.Equal(got, []string{"ike-pre-shared-key-only"}) {
		t.Errorf("PPK IKE: %v", got)
	}
	// Good IKE is clean under hygiene and, with ML-KEM-1024, under CNSA.
	if got := evaluate(t, "baseline-hygiene", classical, hybrid); len(got) != 0 {
		t.Errorf("clean IKE under hygiene: %v", ids(got))
	}
	if got := evaluate(t, "cnsa-2.0", hybrid); len(got) != 0 {
		t.Errorf("ML-KEM-1024 IKE under CNSA: %v", ids(got))
	}
	if got := ids(evaluate(t, "cnsa-2.0", classical)); !slices.Equal(got, []string{"kex-not-mlkem1024"}) {
		t.Errorf("classical IKE under CNSA: %v", got)
	}

	weak := FromHandshake(ikeHS("IKEv2", "3des", "hmac-sha1", "hmac-md5-96", "modp1024", nil, inventory.QuantumVulnerable))
	v1 := FromHandshake(ikeHS("IKEv1", "", "", "", "", nil, inventory.QuantumUnknown))
	want := []string{"ike-v1", "ike-weak-encryption", "ike-weak-integrity", "ike-weak-key-exchange", "ike-weak-prf-or-integrity"}
	if got := ids(evaluate(t, "baseline-hygiene", weak, v1)); !slices.Equal(got, want) {
		t.Errorf("weak IKE: %v", got)
	}
	if got := ids(evaluate(t, "pqc-readiness", v1)); !slices.Equal(got, []string{"ikev1-blocks-pq"}) {
		t.Errorf("IKEv1 readiness: %v", got)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, y := range map[string]string{
		"typo in key":      "name: x\nrules:\n  - {id: a, title: t, severity: high, mtach: {kind: handshake}}",
		"unknown field":    "name: x\nrules:\n  - {id: a, title: t, severity: high, match: {kex_qantum: vulnerable}}",
		"bad severity":     "name: x\nrules:\n  - {id: a, title: t, severity: urgent, match: {kind: handshake}}",
		"no condition":     "name: x\nrules:\n  - {id: a, title: t, severity: high}",
		"only a not":       "name: x\nrules:\n  - {id: a, title: t, severity: high, not: {kex: x}}",
		"duplicate id":     "name: x\nrules:\n  - {id: a, title: t, severity: high, match: {kind: kernel}}\n  - {id: a, title: t, severity: high, match: {kind: kernel}}",
		"no rules":         "name: x\nrules: []",
		"not yaml at all":  "{{{",
		"unknown below":    "name: x\nrules:\n  - {id: a, title: t, severity: high, below: {bits: 5}}",
		"missing id/title": "name: x\nrules:\n  - {severity: high, match: {kind: kernel}}",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte("name: x\nrules:\n  - {id: a, title: t, severity: low, match: {kind: kernel, algorithm: [a, b]}, below: {key_bits: 128}}")); err != nil {
		t.Errorf("valid profile rejected: %v", err)
	}
}

func TestExpectation(t *testing.T) {
	var facts []Fact
	add := func(n int, workload, group, quantum string) {
		for i := 0; i < n; i++ {
			facts = append(facts, FromHandshake(tlsHS("server", workload, "TLSv1.3", group, "TLS_AES_256_GCM_SHA384", quantum, quantum == inventory.QuantumHybrid)))
		}
	}
	add(98, "nginx.service", "X25519MLKEM768", inventory.QuantumHybrid)
	add(2, "nginx.service", "x25519", inventory.QuantumVulnerable)
	add(50, "other.service", "x25519", inventory.QuantumVulnerable)
	facts = append(facts, FromLibraryOp(inventory.LibraryOp{Workload: inventory.Workload{Unit: "nginx.service"}, Op: "sign", Algorithm: "RSA", Quantum: "vulnerable", Count: 1000}))

	check := func(s string) Outcome {
		t.Helper()
		e, err := ParseExpectation(s)
		if err != nil {
			t.Fatal(err)
		}
		return e.Check(facts)
	}
	o := check("kex_quantum=pq-hybrid >= 98% where kind=handshake,workload=nginx.service")
	if !o.OK || o.Selected != 100 || o.Meeting != 98 || o.Percent != 98 {
		t.Errorf("%+v", o)
	}
	o = check("kex_quantum=pq-hybrid >= 99% where kind=handshake, workload=nginx.service")
	if o.OK || len(o.Residual) != 1 || o.Residual[0].Count != 2 || !strings.Contains(o.Residual[0].Name, "kex_quantum=vulnerable") {
		t.Errorf("should fail and name the residual: %+v", o)
	}
	if o := check("kex_quantum=vulnerable <= 5% where kind=handshake,workload=nginx.service"); !o.OK {
		t.Errorf("%+v", o)
	}
	if o := check("kex!=x25519 >= 50% where kind=handshake"); !o.OK || o.Selected != 150 || o.Meeting != 98 {
		t.Errorf("negation: %+v", o)
	}
	// Weighted by operation count, and globbing.
	if o := check("quantum=pq* >= 1% where kind=library-op"); o.OK || o.Selected != 1000 {
		t.Errorf("library ops: %+v", o)
	}
	// Nothing selected is a failure, not a vacuous pass.
	if o := check("kex_quantum=pq-hybrid >= 0% where workload=absent.service"); o.OK || o.Selected != 0 {
		t.Errorf("empty selection passed: %+v", o)
	}
	for _, bad := range []string{"", "kex=x", "kex=x >= 101%", "kex >= 5%", "=x >= 5%", "kex=x > 5%", "kex=x >= 5% where"} {
		if _, err := ParseExpectation(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFacts(t *testing.T) {
	h := tlsHS("client", "", "TLSv1.2", "", "AES256-GCM-SHA384", inventory.QuantumVulnerable, false)
	h.Workload = inventory.Workload{Exe: "/usr/bin/curl"}
	h.Remote, h.TLS.SNI = "h-9:8443", "api.example.org"
	h.TLS.ServerCert = &inventory.Cert{KeyAlg: "RSA", KeyBits: 4096, SigAlg: "SHA256-RSA", NotAfter: time.Now()}
	f := FromHandshake(h)
	for k, want := range map[string]string{"endpoint": "api.example.org:8443", "workload": "/usr/bin/curl", "forward_secrecy": "false",
		"auth_bits": "4096", "kind": "handshake", "kex": ""} {
		if f.Fields[k] != want {
			t.Errorf("%s = %q, want %q", k, f.Fields[k], want)
		}
	}
	h.TLS.ServerCert, h.TLS.Resumed = nil, true
	if got := FromHandshake(h).Fields["forward_secrecy"]; got != "unknown" {
		t.Errorf("resumed session forward secrecy = %q", got)
	}
	// Every field used here must be documented, since Parse validates against the docs.
	documented := map[string]bool{"kind": true}
	for _, fs := range FieldDocs {
		for _, d := range fs {
			documented[d[0]] = true
		}
	}
	all := []Fact{f, FromLibraryOp(inventory.LibraryOp{})}
	all = append(all, FromKernel(inventory.KernelUse{Subsystem: "dm-crypt", Note: "LUKS2", Algorithms: []inventory.KernelAlg{{KeyBits: 1}}})...)
	ssh := inventory.Handshake{Protocol: "ssh", SSH: &inventory.SSH{}}
	all = append(all, FromHandshake(ssh))
	for _, f := range all {
		for k := range f.Fields {
			if !documented[k] {
				t.Errorf("fact field %q is not in FieldDocs", k)
			}
		}
	}
}
