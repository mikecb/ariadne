package ossl

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func TestSymNames(t *testing.T) {
	for _, c := range []struct {
		library byte
		nid     int32
		want    string
		quantum string
	}{
		{symOpenSSL, 901, "AES-256-GCM", "symmetric-ok"},
		{symOpenSSL, 1018, "CHACHA20-POLY1305", "symmetric-ok"},
		{symOpenSSL, 44, "DES-EDE3-CBC", "symmetric-weak"},
		{symOpenSSL, 5, "RC4", "symmetric-weak"},
		{symOpenSSL, 64, "SHA1", "symmetric-weak"},
		{symOpenSSL, 4, "MD5", "symmetric-weak"},
		{symOpenSSL, 114, "MD5-SHA1", "symmetric-weak"},
		{symOpenSSL, 673, "SHA384", "symmetric-ok"},
		{symOpenSSL, 1097, "SHA3-256", "symmetric-ok"},
		{symOpenSSL, 1101, "SHAKE256", "symmetric-ok"},
		{symOpenSSL, 426, "AES-256-ECB", "symmetric-ok"},
		{symOpenSSL, 790, "AES-256-WRAP", "symmetric-ok"},
		{symOpenSSL, 950, "AES-256-CBC-HMAC-SHA256", "symmetric-ok"},
		{symOpenSSL, 99999, "nid:99999", ""},
		{symOpenSSL, 0, "unidentified", ""},
		// BoringSSL's NIDs part from OpenSSL's at 948.
		{symBoringSSL, 950, "CHACHA20-POLY1305", "symmetric-ok"},
		{symBoringSSL, 962, "SHA512-256", "symmetric-ok"},
		{symBoringSSL, 1018, "nid:1018", ""},
		{symBoringSSL, 895, "AES-128-GCM", "symmetric-ok"},
		{symBoringSSL, symAEAD + int32(bsAEADIndex["aead_chacha20_poly1305"]), "CHACHA20-POLY1305", "symmetric-ok"},
		{symBoringSSL, symAEAD + int32(bsAEADIndex["EVP_aead_aes_256_gcm_tls13_storage"]), "AES-256-GCM", "symmetric-ok"},
		{symBoringSSL, symAEAD + int32(bsAEADIndex["aead_des_ede3_cbc_sha1_tls"]), "DES-EDE3-CBC-HMAC-SHA1", "symmetric-weak"},
		{symBoringSSL, symAEAD + int32(bsAEADIndex["aead_aes_128_cbc_sha1_tls"]), "AES-128-CBC-HMAC-SHA1", "symmetric-ok"},
	} {
		if got := symAlgorithm(c.library, c.nid); got != c.want {
			t.Errorf("library %d nid %d: %q, want %q", c.library, c.nid, got, c.want)
		}
		if q := symQuantum(c.want); q != c.quantum {
			t.Errorf("%s: %q, want %q", c.want, q, c.quantum)
		}
	}
	// Every name is one the classification knows.
	for nid, name := range symNIDNames {
		if symQuantum(name) == "" && !strings.HasPrefix(name, "WHIRLPOOL") {
			t.Errorf("nid %d %s is not classified", nid, name)
		}
	}
	for _, a := range bsAEADs {
		if symQuantum(a.name) == "" {
			t.Errorf("AEAD %s is not classified", a.name)
		}
	}
	for sym, want := range map[string]string{
		"_ZL22aead_chacha20_poly1305":               "aead_chacha20_poly1305",
		"_ZN12_GLOBAL__N_1L20aead_aes_256_gcm_sivE": "aead_aes_256_gcm_siv",
		"aead_aes_128_eax.llvm.12345":               "aead_aes_128_eax",
		"EVP_aead_aes_128_gcm_storage":              "EVP_aead_aes_128_gcm_storage",
		"bcm_EVP_aead_aes_256_gcm_tls13_storage":    "EVP_aead_aes_256_gcm_tls13_storage",
	} {
		if got := objectName(sym); got != want {
			t.Errorf("objectName(%q) = %q, want %q", sym, got, want)
		}
	}
	// The cookie, as bpf/ossl.bpf.c reads it.
	c := symCookie(symTarget{op: opDigest, alg: 2, ctxOff: 240, sampled: true}, symBoringSSL, 0)
	if c&0xff != opDigest || (c>>8)&7 != 0 || (c>>11)&7 != 2 || (c>>14)&1 != 0 || (c>>15)&1 != 1 || (c>>16)&0xff != flavorSym ||
		(c>>24)&0xff != symBoringSSL || (c>>40)&0xff != 240 {
		t.Errorf("cookie %#x", c)
	}
	c = symCookie(symTarget{op: opCipher, key: 3, alg: 2, byAddr: true}, symOpenSSL, 3)
	if (c>>8)&7 != 3 || (c>>14)&1 != 1 || (c>>15)&1 != 0 || (c>>32)&0xff != 3 {
		t.Errorf("cookie %#x", c)
	}
}

// TestDetectSym checks that the system libcrypto's setup functions are
// found, and split between continuous and sampled probes.
func TestDetectSym(t *testing.T) {
	paths, _ := filepath.Glob("/usr/lib/*/libcrypto.so.3")
	if len(paths) == 0 {
		t.Skip("no libcrypto.so.3")
	}
	lib := detect(paths[0])
	if lib.flavor != 3 {
		t.Fatalf("flavor %d", lib.flavor)
	}
	t.Logf("continuous %v, sampled %v", lib.symSymbols, lib.winSymbols)
	if len(lib.symSymbols) != 7 || len(lib.winSymbols) != 5 {
		t.Errorf("%d continuous and %d sampled setup functions, want 7 and 5", len(lib.symSymbols), len(lib.winSymbols))
	}
	for _, s := range lib.symSymbols {
		if s == "EVP_CipherInit_ex" || strings.HasPrefix(s, "EVP_Digest") {
			t.Errorf("%s is probed continuously", s)
		}
	}
}

// TestSymProbes runs a program that sets up a known number of ciphers
// with the system OpenSSL, then, in a sampling window, the functions only
// probed in windows.
func TestSymProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bin := buildC(t, "testdata/openssl/sym.c", "-lcrypto")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "OPENSSL_CONF=/dev/null")
	in, _ := cmd.StdinPipe()
	outPipe, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	out := bufio.NewReader(outPipe)
	expect := func(want string) {
		t.Helper()
		for {
			line, err := out.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %q: %v", want, err)
			}
			if strings.TrimSpace(line) == want {
				return
			}
		}
	}
	expect("ready")
	sel, _ := ParseSelector(fmt.Sprintf("pid:%d", cmd.Process.Pid))
	m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1})
	if err != nil {
		skipOrFail(t, err.Error())
	}
	defer m.Close()
	if _, notices := m.Poll(time.Now()); len(notices) != 0 || m.Probed() != 1 {
		t.Fatalf("probed %d, notices %v", m.Probed(), notices)
	}
	p := m.procs[cmd.Process.Pid]
	if len(p.symLinks) == 0 || len(p.windows) == 0 {
		t.Fatalf("%d symmetric links, %d files with sampled probes", len(p.symLinks), len(p.windows))
	}
	fmt.Fprintln(in)
	expect("done")
	// The sampled functions run for three seconds; the window opened by
	// this poll lasts one.
	// It may close early, where its probes cost more than windowCost.
	fmt.Fprintln(in)
	start := time.Now()
	ops, notices := m.Poll(time.Now())
	if len(notices) != 0 {
		t.Errorf("notices: %v", notices)
	}
	var sampledHits, hits uint64
	m.objs.SampledHits.Lookup(uint32(cmd.Process.Pid), &sampledHits)
	m.objs.Hits.Lookup(uint32(cmd.Process.Pid), &hits)
	t.Logf("window of %v: %d sampled probe hits, at %v each; %d other probe hits", time.Since(start), sampledHits, m.HitCost, hits)
	if sampledHits == 0 {
		t.Error("no window was opened")
	}
	if cost := time.Duration(sampledHits) * m.HitCost; cost > 2*windowCost {
		t.Errorf("the window cost %v, above twice its cap", cost)
	}
	if !p.nextWindow.After(time.Now().Add(9 * time.Minute)) {
		t.Errorf("next window at %v", p.nextWindow)
	}
	expect("done")

	got := map[string]uint64{}
	var sampled []inventory.LibraryOp
	for _, o := range ops {
		if o.Op != "cipher" && o.Op != "digest" {
			continue
		}
		t.Logf("%-7s %-20s %-15s x%-4d sampled=%v", o.Op, o.Algorithm, o.Quantum, o.Count, o.Sampled)
		if o.Library != "openssl" || o.Layout == "" || !o.Untimed || o.MeanMicros != 0 || o.Quantum == "" {
			t.Errorf("record: %+v", o)
		}
		if o.Sampled {
			sampled = append(sampled, o)
		} else {
			got[o.Op+" "+o.Algorithm] = o.Count
		}
	}
	compareCounts(t, got, map[string]uint64{
		"cipher AES-256-GCM": 3, "cipher DES-EDE3-CBC": 2, "cipher AES-128-CBC": 1, "cipher CHACHA20-POLY1305": 1,
	}, false)
	for _, want := range []string{"cipher AES-128-CTR", "digest SHA384"} {
		found := false
		for _, o := range sampled {
			found = found || o.Op+" "+o.Algorithm == want && o.Count > 0
		}
		if !found {
			t.Errorf("no sampled %s record", want)
		}
	}
}
