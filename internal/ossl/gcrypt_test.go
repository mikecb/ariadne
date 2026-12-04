package ossl

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDetectGcrypt(t *testing.T) {
	path := findLib(t, "libgcrypt.so.20")
	lib := detect(path)
	if lib.flavor != flavorGcrypt {
		t.Fatalf("not recognised: flavor %d", lib.flavor)
	}
	if v := lib.versions["libgcrypt"]; !regexp.MustCompile(`^1\.\d+\.\d+$`).MatchString(v) {
		t.Errorf("version %q", v)
	}
	probed := map[string]bool{}
	for _, s := range lib.symbols {
		probed[s] = true
	}
	// gcry_pk_hash_sign is from 1.10 (Ubuntu 22.04 has 1.9).
	for _, want := range []string{"gcry_pk_genkey", "gcry_pk_sign", "gcry_pk_verify", "gcry_pk_encrypt", "gcry_pk_decrypt", "gcry_ecc_mul_point"} {
		if !probed[want] {
			t.Errorf("%s not probed", want)
		}
	}
	if Layout(path) != "" {
		t.Errorf("libgcrypt taken for an OpenSSL layout")
	}
	t.Logf("libgcrypt %s: %d functions to probe", lib.versions["libgcrypt"], len(lib.offsets))
}

// gcryptName builds what the probe reads from a key's S-expression.
func gcryptName(alg, curve string) (raw [32]int8) {
	for i := 0; i < len(alg) && i < 8; i++ {
		raw[i] = int8(alg[i])
	}
	for i := 0; i < len(curve) && i < 23; i++ {
		raw[8+i] = int8(curve[i])
	}
	return raw
}

func TestGcryptAlgorithm(t *testing.T) {
	for _, c := range []struct {
		op     uint32
		nid    int32
		raw    [32]int8
		wantOp uint32
		want   string
	}{
		{opKeygen, 0, gcryptName("rsa", ""), opKeygen, "RSA"},
		{opSign, 0, gcryptName("rsa", ""), opSign, "RSA"},
		{opDecrypt, 0, gcryptName("rsa", ""), opDecrypt, "RSA"},
		{opKeygen, 0, gcryptName("ecc", "nistp256"), opKeygen, "EC-P-256"},
		{opSign, 0, gcryptName("ecc", "NIST P-256"), opSign, "ECDSA-P-256"},
		{opVerify, 0, gcryptName("ecdsa", "1.3.132.0.34"), opVerify, "ECDSA-P-384"},
		{opSign, 0, gcryptName("ecc", ""), opSign, "ECDSA"},
		{opSign, 0, gcryptName("ecc", "brainpoolP256r1"), opSign, "ECDSA-brainpoolP256r1"},
		{opSign, 0, gcryptName("ecc", "Ed25519"), opSign, "ED25519"},
		{opKeygen, 0, gcryptName("ecc", "Ed448"), opKeygen, "ED448"},
		{opEncrypt, 0, gcryptName("ecc", "NIST P-521"), opDerive, "ECDH-P-521"},
		{opDecrypt, 0, gcryptName("ecc", "Curve25519"), opDerive, "X25519"},
		{opKeygen, 0, gcryptName("ecc", "Curve25519"), opKeygen, "X25519"},
		{opDecrypt, 0, gcryptName("ecc", "X448"), opDerive, "X448"},
		{opSign, 0, gcryptName("ecc", "sm2p256v1"), opSign, "SM2"},
		{opSign, 0, gcryptName("dsa", ""), opSign, "DSA"},
		{opEncrypt, 0, gcryptName("elg", ""), opEncrypt, "ELGAMAL"},
		{opSign, 0, gcryptName("", ""), opSign, "unidentified"},
		{opKeygen, gcryptNumKEM<<16 | 4, gcryptName("", ""), opKeygen, "ML-KEM-768"},
		{opEncapsulate, gcryptNumKEM<<16 | 5, gcryptName("", ""), opEncapsulate, "ML-KEM-1024"},
		{opDecapsulate, gcryptNumKEM<<16 | 31, gcryptName("", ""), opDecapsulate, "X25519"},
		{opEncapsulate, gcryptNumKEM<<16 | 1, gcryptName("", ""), opEncapsulate, "SNTRUP761"},
		{opEncapsulate, gcryptNumKEM<<16 | 99, gcryptName("", ""), opEncapsulate, "kem:99"},
		{opKeygen, gcryptNumCurve<<16 | 1, gcryptName("", ""), opKeygen, "X25519"},
		{opDerive, gcryptNumCurve<<16 | 2, gcryptName("", ""), opDerive, "X448"},
	} {
		op, got := gcryptAlgorithm(c.op, c.nid, c.raw)
		if op != c.wantOp || got != c.want {
			t.Errorf("op %d nid %#x %v: got %d %q, want %d %q", c.op, c.nid, c.raw, op, got, c.wantOp, c.want)
		}
	}
	for alg, q := range map[string]string{"ELGAMAL": "vulnerable", "SNTRUP761": "pq", "MCELIECE-6688128F": "pq", "ECDSA-brainpoolP256r1": "vulnerable"} {
		if _, got := classify(opSign, alg); got != q {
			t.Errorf("%s classified %q, want %q", alg, got, q)
		}
	}
}

// TestGcryptProbes runs a program that uses libgcrypt as GnuPG does and
// compares the counts: against the system's libgcrypt, and against one
// with the KEM interface, as scripts/build-libgcrypt.sh leaves it in
// DIR/install, where ARIADNE_LIBGCRYPT names that.
func TestGcryptProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Run("system", func(t *testing.T) {
		gcryptProbes(t, buildC(t, "testdata/gcrypt/gcrypt.c", "libgcrypt"), false)
	})
	t.Run("kem", func(t *testing.T) {
		dir := os.Getenv("ARIADNE_LIBGCRYPT")
		if dir == "" {
			t.Skip("set ARIADNE_LIBGCRYPT to a libgcrypt 1.11 installation (scripts/build-libgcrypt.sh)")
		}
		lib := filepath.Join(dir, "lib")
		bin := filepath.Join(t.TempDir(), "gcrypt")
		if out, err := exec.Command("cc", "-O2", "-I", filepath.Join(dir, "include"), "testdata/gcrypt/gcrypt.c",
			"-L", lib, "-Wl,-rpath,"+lib, "-lgcrypt", "-lgpg-error", "-o", bin).CombinedOutput(); err != nil {
			t.Fatalf("cc: %v\n%s", err, out)
		}
		gcryptProbes(t, bin, true)
	})
}

// gcryptProbes runs the test program and compares its counts; kem says it
// must have the KEM interface.
func gcryptProbes(t *testing.T, bin string, kem bool) {
	t.Helper()
	want := map[string]uint64{
		"keygen RSA": 1, "sign RSA": 3, "verify RSA": 3, "encrypt RSA": 2, "decrypt RSA": 2,
		"keygen EC-P-256": 1, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3, "key-agreement ECDH-P-256": 2,
		"keygen ED25519": 1, "sign ED25519": 2, "verify ED25519": 2,
		// gcry_pk_genkey, then gcry_ecc_mul_point.
		"keygen X25519": 1 + 2, "key-agreement X25519": 2 + 2,
	}
	if out, _ := exec.Command(bin, "hash").Output(); strings.TrimSpace(string(out)) == "yes" {
		want["sign ECDSA-P-256"]++
		want["verify ECDSA-P-256"]++
	}
	if out, _ := exec.Command(bin, "kem").Output(); strings.TrimSpace(string(out)) == "yes" {
		want["keygen ML-KEM-768"], want["encapsulate ML-KEM-768"], want["decapsulate ML-KEM-768"] = 1, 2, 2
	} else if kem {
		t.Fatal("no KEM interface in this libgcrypt")
	} else {
		t.Log("no KEM interface in this libgcrypt")
	}
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		if o.Op == "cipher" || o.Op == "digest" {
			continue // symmetric_test.go, symlibs_test.go
		}
		if o.Library != "libgcrypt" || !regexp.MustCompile(`^1\.\d+\.\d+$`).MatchString(o.Layout) || o.Untimed || o.MeanMicros <= 0 || o.Quantum == "" {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	compareCounts(t, got, want, false)
}

// TestGnuPGAgent probes a gpg-agent, which holds GnuPG's private keys and
// does its key generation, signing and decryption, while gpg generates
// keys, signs and decrypts. The counts are lower bounds: gpg also has the
// agent sign each key it makes.
func TestGnuPGAgent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"gpg", "gpg-agent", "gpgconf", "gpg-connect-agent"} {
		if _, err := exec.LookPath(tool); err != nil {
			skipOrFail(t, "no "+tool+": install gnupg")
		}
	}
	home := t.TempDir()
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, append([]string{"--homedir", home}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	gpg := func(args ...string) string {
		t.Helper()
		return run("gpg", append([]string{"--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", "--trust-model", "always"}, args...)...)
	}
	run("gpgconf", "--launch", "gpg-agent")
	defer exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
	out := run("gpg-connect-agent", "getinfo pid", "/bye")
	pid := 0
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "D" {
			pid, _ = strconv.Atoi(f[1])
		}
	}
	if pid == 0 {
		t.Fatalf("no agent pid in %q", out)
	}
	sel, _ := ParseSelector(fmt.Sprintf("pid:%d", pid))
	m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1})
	if err != nil {
		skipOrFail(t, err.Error())
	}
	defer m.Close()
	if _, notices := m.Poll(time.Now()); len(notices) != 0 || m.Probed() != 1 {
		t.Fatalf("probed %d, notices %v", m.Probed(), notices)
	}

	// Ed25519 to sign, X25519 to decrypt; then P-256 for both.
	gpg("--quick-gen-key", "ed <ed@example.invalid>", "ed25519", "sign", "never")
	gpg("--quick-add-key", fingerprint(t, gpg("--with-colons", "--list-keys", "ed@example.invalid")), "cv25519", "encr", "never")
	gpg("--quick-gen-key", "p256 <p256@example.invalid>", "nistp256", "sign", "never")
	gpg("--quick-add-key", fingerprint(t, gpg("--with-colons", "--list-keys", "p256@example.invalid")), "nistp256", "encr", "never")
	msg := filepath.Join(home, "msg")
	os.WriteFile(msg, []byte("message"), 0o600)
	for _, who := range []string{"ed", "p256"} {
		enc := filepath.Join(home, who+".gpg")
		gpg("-r", who+"@example.invalid", "-o", enc, "-e", msg)
		for i := 0; i < handshakes; i++ {
			gpg("-u", who+"@example.invalid", "-o", os.DevNull, "--detach-sign", msg)
			gpg("-o", os.DevNull, "-d", enc)
		}
	}
	ops, _ := m.Poll(time.Now().Add(time.Second))
	atLeast(t, ops, "libgcrypt", map[string]uint64{
		"keygen ED25519": 1, "keygen X25519": 1, "keygen EC-P-256": 2,
		"sign ED25519": handshakes, "sign ECDSA-P-256": handshakes,
		"key-agreement X25519": handshakes, "key-agreement ECDH-P-256": handshakes,
	})
}

// fingerprint is the first key's, from gpg --with-colons.
func fingerprint(t *testing.T, listing string) string {
	t.Helper()
	for _, line := range strings.Split(listing, "\n") {
		if f := strings.Split(line, ":"); len(f) > 9 && f[0] == "fpr" {
			return f[9]
		}
	}
	t.Fatalf("no fingerprint in %q", listing)
	return ""
}
