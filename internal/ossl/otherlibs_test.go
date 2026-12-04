package ossl

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDetectOtherLibs(t *testing.T) {
	for _, c := range []struct {
		file, library, version string
		want                   []string
	}{
		{"libsodium.so", "libsodium", `^1\.0\.\d+$`, []string{"crypto_box_keypair", "crypto_box_easy", "crypto_sign_detached", "crypto_kx_client_session_keys"}},
		{"libmbedcrypto.so", "mbedtls", `^2\.28\.\d+$`, []string{"mbedtls_ecdsa_write_signature", "mbedtls_ecdh_calc_secret", "mbedtls_ecdh_make_public", "mbedtls_rsa_pkcs1_sign"}},
		{"libwolfssl.so", "wolfssl", `^5\.\d+\.\d+$`, []string{"wc_ecc_make_key_ex", "wc_ecc_sign_hash", "wc_ecc_shared_secret", "wc_curve25519_shared_secret_ex", "wc_RsaPSS_Sign"}},
	} {
		t.Run(c.library, func(t *testing.T) {
			// The development symlink, whatever the soname on this release.
			path := findLib(t, c.file)
			lib := detect(path)
			if lib.flavor != flavorNamed || !lib.shared {
				t.Fatalf("not recognised: flavor %d", lib.flavor)
			}
			if v := lib.versions[c.library]; !regexp.MustCompile(c.version).MatchString(v) {
				t.Errorf("version %q", v)
			}
			probed := map[string]bool{}
			for _, s := range lib.symbols {
				probed[s] = true
			}
			for _, w := range c.want {
				if !probed[w] {
					t.Errorf("%s not probed", w)
				}
			}
			if Layout(path) != "" {
				t.Errorf("taken for an OpenSSL layout")
			}
			if l := lib.without(func(l string) bool { return l == c.library }); l.flavor != 0 {
				t.Errorf("left after removing it: %v", l.versions)
			}
			t.Logf("%s %s: %d functions to probe", c.library, lib.versions[c.library], len(lib.offsets))
		})
	}
}

// target finds the named target that probes a function.
func target(t *testing.T, fn string) int {
	t.Helper()
	for i, tg := range namedTargets {
		for _, f := range tg.funcs {
			if name, _, _ := strings.Cut(f, ":"); name == fn {
				return i
			}
		}
	}
	t.Fatalf("no target for %s", fn)
	return 0
}

// TestVariants checks how the numbers the kernel side reads name curves and
// parameter sets, and where it is told to read them.
func TestVariants(t *testing.T) {
	for _, c := range []struct {
		fn   string
		mark int32 // with setMark; -1 for none read
		want string
	}{
		{"mbedtls_ecdsa_write_signature", 3, "ECDSA-P-256"},
		{"mbedtls_ecdsa_read_signature", 4, "ECDSA-P-384"},
		{"mbedtls_ecdh_calc_secret", 9, "X25519"},
		{"mbedtls_ecdh_compute_shared", 3, "ECDH-P-256"},
		{"mbedtls_ecdh_make_public", 13, "X448"},
		{"mbedtls_ecdsa_genkey", 6, "EC-brainpoolP256r1"},
		{"mbedtls_ecdsa_sign", 0, "ECDSA"},
		{"mbedtls_ecdsa_sign", 99, "ECDSA"},
		{"mbedtls_ecdsa_sign", -1, "ECDSA"},
		{"wc_ecc_make_key_ex", 7, "EC-P-256"},
		{"wc_ecc_make_key_ex", 0, "EC"},
		{"wc_ecc_sign_hash", 15, "ECDSA-P-384"},
		{"wc_ecc_shared_secret", 16, "ECDH-P-521"},
		{"wc_ecc_shared_secret", 29, "X25519"},
		{"wc_MlKemKey_Encapsulate", 1, "ML-KEM-768"},
		{"wc_MlKemKey_MakeKey", 0, "ML-KEM-512"},
		{"wc_MlKemKey_Decapsulate", 0x11, "KYBER768"},
		{"wc_KyberKey_Encapsulate", 1, "KYBER768/ML-KEM-768"},
		{"wc_dilithium_sign_msg", 3, "ML-DSA-65"},
		{"wc_dilithium_verify_msg", 5, "ML-DSA-87"},
		{"wc_dilithium_sign_ctx_msg", -1, "ML-DSA"},
		{"crypto_box_seal", -1, "X25519"},
		{"crypto_sign_detached", -1, "ED25519"},
	} {
		i := target(t, c.fn)
		nid := int32(i)
		if c.mark >= 0 {
			nid |= (setMark | c.mark) << 16
		}
		if _, got, _, _, _ := namedAlgorithm(nid); got != c.want {
			t.Errorf("%s, %#x: %q, want %q", c.fn, c.mark, got, c.want)
		}
	}
	// Where each reads its number: wolfSSL's curve through the key's
	// pointer to its parameters, ML-DSA's level a byte into the key.
	for _, c := range []struct {
		fn       string
		ptr, off uint64
		byteWide bool
		value    bool
		arg      uint64
	}{
		{"wc_ecc_sign_hash", 2, 4, false, false, 6},
		{"wc_ecc_make_key_ex", 0, 0, false, true, 4},
		{"wc_dilithium_sign_msg", 0, 2, true, false, 5},
		{"mbedtls_ecdh_calc_secret", 0, 0, false, false, 1},
	} {
		i := target(t, c.fn)
		cookie := namedCookie(i, c.arg, 0)
		if c.value {
			if cookie&setValueBit == 0 || cookie&setPtrBit != 0 {
				t.Errorf("%s: cookie %#x", c.fn, cookie)
			}
			continue
		}
		if cookie&setPtrBit == 0 || cookie>>presetBit&0xff != c.off || cookie>>setPtrShift&0x3f != c.ptr ||
			(cookie&setByteBit != 0) != c.byteWide || cookie>>8&7 != c.arg {
			t.Errorf("%s: cookie %#x", c.fn, cookie)
		}
	}
	for alg, q := range map[string]string{"KYBER768/ML-KEM-768": "pq", "ML-DSA-65": "pq", "EC-brainpoolP256r1": "vulnerable", "X448": "vulnerable"} {
		if _, got := classify(opSign, alg); got != q {
			t.Errorf("%s classified %q, want %q", alg, got, q)
		}
	}
}

// probeCounts runs a test program, checks its records are a library's, and
// compares their counts.
func probeCounts(t *testing.T, bin, library string, want map[string]uint64) {
	t.Helper()
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		if o.Op == "cipher" || o.Op == "digest" {
			continue // symmetric_test.go, symlibs_test.go
		}
		if o.Library != library || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(o.Layout) || o.Untimed || o.MeanMicros <= 0 || o.Quantum == "" {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	compareCounts(t, got, want, false)
}

func TestSodiumProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	probeCounts(t, buildC(t, "testdata/sodium/sodium.c", "libsodium"), "libsodium", map[string]uint64{
		"keygen X25519": 2 + 1 + 1, "key-agreement X25519": 4 + 2 + 2 + 1,
		"keygen ED25519": 1, "sign ED25519": 3 + 1, "verify ED25519": 3 + 1,
	})
}

func TestMbedTLSProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	probeCounts(t, buildC(t, "testdata/mbedtls/mbedtls.c", "-lmbedcrypto"), "mbedtls", map[string]uint64{
		"keygen RSA": 1, "sign RSA": 3, "verify RSA": 3, "encrypt RSA": 2, "decrypt RSA": 2,
		"keygen EC-P-256": 1 + 2, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3, "key-agreement ECDH-P-256": 2,
		"keygen X25519": 2, "key-agreement X25519": 2,
		"keygen EC-P-384": 2, "key-agreement ECDH-P-384": 2,
	})
}

// TestWolfSSLProbes runs the test program against the system's wolfSSL, and
// against one with ML-KEM and ML-DSA, as scripts/build-wolfssl.sh leaves it
// in DIR/install, where ARIADNE_WOLFSSL names that.
func TestWolfSSLProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	want := func(pq bool) map[string]uint64 {
		w := map[string]uint64{
			"keygen RSA": 1, "sign RSA": 3, "verify RSA": 3, "encrypt RSA": 2, "decrypt RSA": 2,
			"keygen EC-P-256": 2, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3, "key-agreement ECDH-P-256": 2,
			"keygen EC-P-384": 1, "sign ECDSA-P-384": 1, "keygen EC": 1,
			"keygen X25519": 2, "key-agreement X25519": 2,
			"keygen ED25519": 1, "sign ED25519": 2, "verify ED25519": 2,
		}
		if pq {
			w["keygen ML-KEM-768"], w["encapsulate ML-KEM-768"], w["decapsulate ML-KEM-768"] = 1, 2, 2
			w["keygen ML-DSA-65"], w["sign ML-DSA-65"], w["verify ML-DSA-65"] = 1, 2, 2
		}
		return w
	}
	t.Run("system", func(t *testing.T) {
		bin := buildC(t, "testdata/wolfssl/wolfssl.c", "wolfssl")
		out, _ := exec.Command(bin, "pq").Output()
		probeCounts(t, bin, "wolfssl", want(strings.TrimSpace(string(out)) == "yes"))
	})
	t.Run("pq", func(t *testing.T) {
		dir := os.Getenv("ARIADNE_WOLFSSL")
		if dir == "" {
			t.Skip("set ARIADNE_WOLFSSL to a wolfSSL installation with ML-KEM and ML-DSA (scripts/build-wolfssl.sh)")
		}
		lib := filepath.Join(dir, "lib")
		bin := filepath.Join(t.TempDir(), "wolfssl")
		if out, err := exec.Command("cc", "-O2", "-I", filepath.Join(dir, "include"), "testdata/wolfssl/wolfssl.c",
			"-L", lib, "-Wl,-rpath,"+lib, "-lwolfssl", "-o", bin).CombinedOutput(); err != nil {
			t.Fatalf("cc: %v\n%s", err, out)
		}
		if out, _ := exec.Command(bin, "pq").Output(); strings.TrimSpace(string(out)) != "yes" {
			t.Fatal("no ML-KEM and ML-DSA in this wolfSSL")
		}
		probeCounts(t, bin, "wolfssl", want(true))
	})
}

// TestOtherVersions checks the release strings of releases not on this
// host: Mbed TLS 2.28.0, on Ubuntu 22.04, still wrote "mbed TLS".
func TestOtherVersions(t *testing.T) {
	for _, c := range []struct{ lib, s, want string }{
		{"mbedtls", "mbed TLS 2.28.0", "2.28.0"},
		{"mbedtls", "Mbed TLS 3.6.2", "3.6.2"},
		{"wolfssl", "wolfSSL 5.2.0", "5.2.0"},
		{"wolfssl", "5.8.2", "5.8.2"},
		{"wolfssl", "TLS 1.2.3", ""},
		{"libsodium", "1.0.18", "1.0.18"},
	} {
		m := otherVersions[c.lib].FindStringSubmatch(c.s)
		if c.want == "" {
			if m != nil {
				t.Errorf("%s %q: %q", c.lib, c.s, m)
			}
			continue
		}
		if m == nil || m[1] != c.want {
			t.Errorf("%s %q: %q", c.lib, c.s, m)
		}
	}
}
