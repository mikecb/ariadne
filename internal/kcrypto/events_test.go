package kcrypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestQuantum(t *testing.T) {
	for name, want := range map[string]string{
		"gcm(aes)": "", "xts(aes)": "", "hmac(sha256)": "", "sha512": "", "cbc(aes)": "",
		"rsa": "vulnerable", "pkcs1(rsa,sha256)": "vulnerable", "pkcs1pad(rsa)": "vulnerable",
		"ecdsa-nist-p256": "vulnerable", "ecdh-nist-p384": "vulnerable", "dh": "vulnerable", "curve25519": "vulnerable",
		"mldsa65": "pq", "ml-dsa-65": "", // the second is not a kernel spelling
		"drbg_nopr_hmac_sha512": "", "crc32c": "",
	} {
		if got := Quantum(name); got != want {
			t.Errorf("Quantum(%q) = %q, want %q", name, got, want)
		}
	}
}

// addAsymmetricKey asks the kernel to parse an X.509 certificate, which makes
// it verify the self-signature through the crypto API.
func addAsymmetricKey(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ariadne kcrypto test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	typ, _ := syscall.BytePtrFromString("asymmetric")
	desc, _ := syscall.BytePtrFromString("ariadne-test")
	const keySpecProcessKeyring = ^uintptr(1) // -2
	if _, _, errno := syscall.Syscall6(syscall.SYS_ADD_KEY, uintptr(unsafe.Pointer(typ)), uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(&der[0])), uintptr(len(der)), keySpecProcessKeyring, 0); errno != 0 {
		t.Skipf("add_key(asymmetric) not available: %v", errno)
	}
}

func TestEvents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	e, err := OpenEvents()
	if err != nil {
		// Some hosts refuse fentry programs altogether; the agent treats
		// that as "kernel events unavailable", and so does this test.
		t.Skipf("kernel events unavailable here: %v", err)
	}
	defer e.Close()
	t.Logf("attached: %v", e.Attached)
	t.Logf("missing: %v", e.Missing)
	if !slices.Contains(e.Attached, "crypto_alloc_shash") {
		t.Fatalf("crypto_alloc_shash not attached")
	}

	addAsymmetricKey(t)

	uses, err := e.Read(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var sawRSA bool
	for _, u := range uses {
		t.Logf("%s %-12s %+v x%d", u.Subsystem, u.Comm, u.Algorithms, u.Count)
		if u.Subsystem != "crypto-api" || len(u.Algorithms) != 1 || u.Count == 0 || u.Source != "event" {
			t.Errorf("malformed record %+v", u)
			continue
		}
		a := u.Algorithms[0]
		if a.Quantum == "vulnerable" && (a.Use == "signature" || a.Use == "public-key-encryption") {
			sawRSA = true
		}
	}
	if !sawRSA {
		t.Errorf("no classical public-key allocation seen after the kernel verified an RSA certificate")
	}
}
