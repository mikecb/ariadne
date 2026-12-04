package ossl

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/mikecb/ariadne/internal/libscan"
)

// TestBoringSSLProbes links BoringSSL statically into a C program that
// performs a known number of each public-key operation, and compares the
// counts; then into one that performs TLS handshakes. ARIADNE_BORINGSSL
// names a BoringSSL checkout with libcrypto.a and libssl.a built in build/,
// as scripts/build-boringssl.sh leaves it.
func TestBoringSSLProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	src := os.Getenv("ARIADNE_BORINGSSL")
	if src == "" {
		t.Skip("set ARIADNE_BORINGSSL to a BoringSSL checkout with build/libcrypto.a")
	}
	dir := t.TempDir()
	compile := func(name string, libs ...string) string {
		bin := filepath.Join(dir, name)
		args := []string{"-O2", "-I", filepath.Join(src, "include"), "testdata/boringssl/" + name + ".c"}
		for _, l := range libs {
			args = append(args, filepath.Join(src, "build", l))
		}
		build := exec.Command("cc", append(args, "-lstdc++", "-lpthread", "-o", bin)...)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("cc: %v\n%s", err, out)
		}
		return bin
	}
	bin := compile("bssl", "libcrypto.a")

	// Three handshakes over each key exchange: each side's key share,
	// the server's signature and the client's check of it. A lower bound:
	// what a handshake needs, whatever else BoringSSL chooses to do.
	t.Run("tls", func(t *testing.T) {
		got := map[string]uint64{}
		for _, o := range runProbed(t, compile("tls", "libssl.a", "libcrypto.a")) {
			got[o.Op+" "+o.Algorithm] = o.Count
		}
		t.Logf("recorded: %v", got)
		// Each side installs four record keys per handshake, two for each
		// direction, through EVP_AEAD_CTX_init_with_direction.
		if aead := got["cipher AES-128-GCM"] + got["cipher CHACHA20-POLY1305"] + got["cipher AES-256-GCM"]; aead < 2*9 {
			t.Errorf("%d record keys set up, at least %d", aead, 2*9)
		}
		for k, n := range map[string]uint64{
			"keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
			"keygen X25519": 12, "key-agreement X25519": 12,
			"keygen EC-P-256": 6, "key-agreement ECDH-P-256": 6,
			"sign ECDSA-P-256": 9, "verify ECDSA-P-256": 9,
		} {
			if got[k] < n {
				t.Errorf("%-28s counted %d, at least %d performed", k, got[k], n)
			}
		}
	})

	t.Run("stripped", func(t *testing.T) {
		copy := filepath.Join(t.TempDir(), "bssl")
		if out, err := exec.Command("strip", "-o", copy, bin).CombinedOutput(); err != nil {
			t.Skipf("strip: %v\n%s", err, out)
		}
		if lib := detect(copy); lib.flavor != 0 {
			t.Errorf("a stripped program was taken for %+v", lib)
		}
	})

	lib := detect(bin)
	if v, ok := lib.versions["boringssl"]; lib.flavor != flavorNamed || !ok || v != "" || len(lib.versions) != 1 {
		t.Fatalf("not recognised: flavor %d, libraries %v", lib.flavor, lib.versions)
	}
	// --boringssl-probes=false leaves it out; --rust-probes=false does not.
	if l := lib.without(func(l string) bool { return l == "boringssl" }); l.flavor != 0 {
		t.Errorf("left after removing BoringSSL: %v", l.versions)
	}
	if l := lib.without(func(l string) bool { return l != "boringssl" }); len(l.offsets) != len(lib.offsets) {
		t.Errorf("%d of %d functions left after removing the Rust libraries", len(l.offsets), len(lib.offsets))
	}
	if libs := new(libscan.Scanner).Executable(bin); !slices.Contains(libs, "boringssl-static") {
		t.Errorf("libscan found %v", libs)
	}
	t.Logf("%d functions to probe, %d curves and AEADs known", len(lib.offsets), len(lib.objects))
	aeads := map[string]bool{}
	for _, v := range lib.objects {
		if v >= symAEAD {
			aeads[bsAEADs[v-symAEAD].object] = true
		}
	}
	t.Logf("symmetric: continuous %v, sampled %v, AEADs %v", lib.symSymbols, lib.winSymbols, aeads)
	if len(lib.symSymbols) != 5 || len(lib.winSymbols) != 5 {
		t.Errorf("%d continuous and %d sampled setup functions, want 5 and 5", len(lib.symSymbols), len(lib.winSymbols))
	}
	for _, a := range []string{"EVP_aead_aes_128_gcm_storage", "EVP_aead_aes_128_gcm_tls13_storage", "aead_chacha20_poly1305"} {
		if !aeads[a] {
			t.Errorf("AEAD %s not found", a)
		}
	}
	if l := lib.without(func(l string) bool { return l == "boringssl" }); len(l.symOffsets)+len(l.winOffsets) != 0 {
		t.Error("symmetric probes left after removing BoringSSL")
	}

	want := map[string]uint64{
		// Two parties' keys for each agreement, and each ECDSA key.
		"keygen X25519": 6, "key-agreement X25519": 3,
		// Again, with EC_POINT_mul.
		"keygen EC-P-256": 15, "key-agreement ECDH-P-256": 6, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3,
		"keygen EC-P-384": 15, "key-agreement ECDH-P-384": 6, "sign ECDSA-P-384": 3, "verify ECDSA-P-384": 3,
		"keygen ED25519": 3, "sign ED25519": 3, "verify ED25519": 3,
		"keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
		"keygen ML-KEM-1024": 3, "encapsulate ML-KEM-1024": 3, "decapsulate ML-KEM-1024": 3,
		"keygen ML-DSA-65": 3, "sign ML-DSA-65": 3, "verify ML-DSA-65": 3,
		// PKCS #1 v1.5 and PSS signatures, OAEP encryption.
		"keygen RSA": 1, "sign RSA": 6, "verify RSA": 6, "encrypt RSA": 3, "decrypt RSA": 3,
		// Counted, not timed.
		"cipher AES-128-GCM": 3, "cipher CHACHA20-POLY1305": 2, "cipher DES-EDE3-CBC": 2, "cipher AES-256-CTR": 1,
	}
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		sym := o.Op == "cipher" || o.Op == "digest"
		if o.Library != "boringssl" || o.Layout != "" || o.Untimed != sym || !sym && o.MeanMicros <= 0 || o.Quantum == "" || o.Sampled {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	var keys []string
	for k := range want {
		keys = append(keys, k)
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got[k] != want[k] {
			t.Errorf("%-28s counted %d, performed %d", k, got[k], want[k])
		}
	}
}
