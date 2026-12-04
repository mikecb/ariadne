package ossl

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// findLib returns the first of a library's usual places that exists.
func findLib(t *testing.T, name string) string {
	t.Helper()
	for _, dir := range []string{"/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib"} {
		if p := filepath.Join(dir, name); fileExists(p) {
			return p
		}
	}
	t.Skipf("no %s here", name)
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func TestDetectNettle(t *testing.T) {
	path := findLib(t, "libhogweed.so.6")
	lib := detect(path)
	if lib.flavor != flavorNamed || !lib.shared {
		t.Fatalf("not recognised: flavor %d, shared %v", lib.flavor, lib.shared)
	}
	if v := lib.versions["nettle"]; !regexp.MustCompile(`^6\.\d+$`).MatchString(v) {
		t.Errorf("version %q from %s", v, path)
	}
	for _, want := range []string{"nettle_ecdsa_sign", "nettle_rsa_pkcs1_sign_tr", "nettle_ed25519_sha512_sign", "nettle_curve25519_mul"} {
		found := false
		for _, s := range lib.symbols {
			found = found || s == want
		}
		if !found {
			t.Errorf("%s not probed", want)
		}
	}
	curves := map[string]bool{}
	for _, mark := range lib.objects {
		curves[namedMarkers[mark-1].name] = true
	}
	for _, c := range []string{"P-256", "P-384", "P-521"} {
		if !curves[c] {
			t.Errorf("curve %s not known: %v", c, curves)
		}
	}
	if lib.base != 0 {
		t.Logf("first segment at %#x", lib.base)
	}
	if l := lib.without(func(l string) bool { return l == "nettle" }); l.flavor != 0 {
		t.Errorf("left after removing Nettle: %v", l.versions)
	}
	t.Logf("%d functions to probe, %d curves known", len(lib.offsets), len(lib.objects))
}

func TestDetectNSS(t *testing.T) {
	path := findLib(t, "libnss3.so")
	lib := detect(path)
	if lib.flavor != flavorNSS {
		t.Fatalf("not recognised: flavor %d", lib.flavor)
	}
	if v := lib.versions["nss"]; !strings.HasPrefix(v, "3.") {
		t.Errorf("version %q", v)
	}
	if len(lib.offsets) < 15 {
		t.Errorf("only %v probed", lib.symbols)
	}
	if Layout(path) != "" {
		t.Errorf("NSS taken for an OpenSSL layout")
	}
	// The libraries beside it are not probed.
	for _, other := range []string{"libnssutil3.so", "libsoftokn3.so", "libfreeblpriv3.so", "libgnutls.so.30"} {
		if p := filepath.Join(filepath.Dir(path), other); fileExists(p) {
			if l := detect(p); l.flavor != 0 {
				t.Errorf("%s taken for flavor %d", other, l.flavor)
			}
		}
	}
	t.Logf("NSS %s: %d functions to probe", lib.versions["nss"], len(lib.offsets))
}

// nssName builds what the probe reads for an NSS call.
func nssName(keyType, pubType byte, extra uint16, oid string) (raw [32]int8) {
	b := []byte{keyType, pubType, byte(extra), byte(extra >> 8), byte(len(oid))}
	b = append(b, oid...)
	for i, v := range b {
		raw[i] = int8(v)
	}
	return raw
}

func TestNSSAlgorithm(t *testing.T) {
	const p256, x25519, ed25519 = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", "\x06\x09\x2b\x06\x01\x04\x01\xda\x47\x0f\x01", "\x06\x03\x2b\x65\x70"
	for _, c := range []struct {
		op   uint32
		mech uint32
		raw  [32]int8
		want string
	}{
		{opKeygen, ckmECKeyGen, nssName(0, 0, 0, p256), "EC-P-256"},
		{opKeygen, ckmECKeyGen, nssName(0, 0, 0, x25519), "X25519"},
		{opKeygen, ckmECKeyGen, nssName(0, 0, 0, "\x06\x05\x2b\x81\x04\x00\x0a"), "EC"},
		{opKeygen, ckmRSAKeyGen, nssName(0, 0, 0, ""), "RSA"},
		{opKeygen, ckmKyberKeyGen, nssName(0, 0, 0, ""), "KYBER768"},
		{opSign, ckmECDSA, nssName(6, 0, 0, ""), "ECDSA"},
		{opSign, 0, nssName(6, 0, 0, ""), "ECDSA"},
		{opSign, 0, nssName(1, 0, 0, ""), "RSA"},
		{opSign, ckmRSAPSS, nssName(1, 0, 0, ""), "RSA-PSS"},
		{opVerify, ckmECDSA, nssName(0, 6, 0, p256), "ECDSA-P-256"},
		{opVerify, 0, nssName(0, 6, 0, ed25519), "ED25519"},
		{opVerify, ckmEdDSA, nssName(0, 6, 0, ed25519), "ED25519"},
		{opDerive, ckmECDH, nssName(6, 6, 0, p256), "ECDH-P-256"},
		{opDerive, ckmECDH, nssName(6, 6, 0, x25519), "X25519"},
		{opDerive, ckmDHDerive, nssName(4, 4, 0, ""), "DH"},
		{opEncapsulate, 0, nssName(0, 9, 1, ""), "KYBER768"},
		{opEncapsulate, 0, nssName(0, 9, 7, ""), "ML-KEM"},
		{opDecapsulate, 0, nssName(9, 0, 1088, ""), "KYBER768/ML-KEM-768"},
		{opEncrypt, ckmRSAOAEP, nssName(0, 1, 0, ""), "RSA"},
		{opDecrypt, 0, nssName(1, 0, 0, ""), "RSA"},
		{opSign, 0, nssName(0, 0, 0, ""), "unidentified"},
		{opSign, 0x1234, nssName(1, 0, 0, ""), "mechanism:0x1234"},
	} {
		if got := nssAlgorithm(c.op, c.mech, c.raw); got != c.want {
			t.Errorf("op %d mechanism %#x: got %q, want %q", c.op, c.mech, got, c.want)
		}
	}
	for alg, q := range map[string]string{"KYBER768": "pq", "KYBER768/ML-KEM-768": "pq", "EdDSA": "vulnerable", "mechanism:0x1234": ""} {
		if _, got := classify(opSign, alg); got != q {
			t.Errorf("%s classified %q, want %q", alg, got, q)
		}
	}
}

// buildC compiles a test program against libraries pkg-config knows, and
// any given as linker flags ("-lgmp").
func buildC(t *testing.T, src string, pkgs ...string) string {
	t.Helper()
	var libs []string
	for i := 0; i < len(pkgs); i++ {
		if strings.HasPrefix(pkgs[i], "-l") {
			libs = append(libs, pkgs[i])
			pkgs = append(pkgs[:i:i], pkgs[i+1:]...)
			i--
		}
	}
	var flags []byte
	if _, err := exec.LookPath("cc"); err != nil {
		skipOrFail(t, "no C compiler")
	}
	if len(pkgs) > 0 {
		var err error
		if flags, err = exec.Command("pkg-config", append([]string{"--cflags", "--libs"}, pkgs...)...).Output(); err != nil {
			skipOrFail(t, "pkg-config "+strings.Join(pkgs, " ")+": install their development packages")
		}
	}
	bin := filepath.Join(t.TempDir(), filepath.Base(strings.TrimSuffix(src, ".c")))
	args := append(append([]string{"-O2", src, "-o", bin}, strings.Fields(string(flags))...), libs...)
	if out, err := exec.Command("cc", args...).CombinedOutput(); err != nil {
		// Without pkg-config, a missing development package shows as a
		// missing header or library.
		if len(pkgs) == 0 && (strings.Contains(string(out), "No such file") || strings.Contains(string(out), "cannot find -l")) {
			skipOrFail(t, "cc "+strings.Join(libs, " ")+": install the development package\n"+string(out))
		}
		t.Fatalf("cc: %v\n%s", err, out)
	}
	return bin
}

// compareCounts checks probed counts against those performed. With atLeast,
// a library may do more than the program asked of it.
func compareCounts(t *testing.T, got, want map[string]uint64, atLeast bool) {
	t.Helper()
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
		if got[k] == want[k] || atLeast && want[k] > 0 && got[k] > want[k] {
			continue
		}
		t.Errorf("%-34s counted %d, performed %d", k, got[k], want[k])
	}
}

// TestNettleProbes runs a program that uses Nettle as GnuTLS does and
// compares the counts.
func TestNettleProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// The program uses GMP itself, which hogweed's pkg-config file lists
	// only for static links.
	bin := buildC(t, "testdata/nettle/nettle.c", "hogweed", "nettle", "-lgmp")
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		if o.Op == "cipher" || o.Op == "digest" {
			continue // symmetric_test.go, symlibs_test.go
		}
		if o.Library != "nettle" || !regexp.MustCompile(`^\d+\.\d+$`).MatchString(o.Layout) || o.Untimed || o.MeanMicros <= 0 || o.Quantum != "vulnerable" {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	compareCounts(t, got, map[string]uint64{
		"keygen RSA": 1, "sign RSA": 3, "verify RSA": 3, "encrypt RSA": 2, "decrypt RSA": 2,
		"keygen EC-P-256": 1, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3, "key-agreement ECDH-P-256": 2,
		"keygen EC-P-384": 1, "sign ECDSA-P-384": 1, "verify ECDSA-P-384": 1, "key-agreement ECDH-P-384": 2,
		"keygen X25519": 2, "key-agreement X25519": 2,
		"keygen ED25519": 1, "sign ED25519": 3, "verify ED25519": 3,
	}, false)
}

// TestNSSProbes runs a program that uses NSS's PK11 interface as NSS's TLS
// does and compares the counts.
func TestNSSProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bin := buildC(t, "testdata/nss/nss.c", "nss")
	want := map[string]uint64{
		"keygen EC-P-256": 2, "sign ECDSA": 3, "verify ECDSA-P-256": 3, "key-agreement ECDH-P-256": 2,
		"keygen X25519": 2, "key-agreement X25519": 2,
		"keygen RSA": 1, "sign RSA": 2, "verify RSA": 2,
	}
	if out, _ := exec.Command(bin, "kyber").Output(); strings.TrimSpace(string(out)) == "yes" {
		want["keygen KYBER768"], want["encapsulate KYBER768"], want["decapsulate KYBER768/ML-KEM-768"] = 1, 2, 2
	}
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		if o.Op == "cipher" || o.Op == "digest" {
			continue // symmetric_test.go, symlibs_test.go
		}
		if o.Library != "nss" || !strings.HasPrefix(o.Layout, "3.") || o.Untimed || o.MeanMicros <= 0 || o.Quantum == "" {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	compareCounts(t, got, want, true)
}

// TestLeancryptoSets checks how a leancrypto parameter set, as the kernel
// side reads it, completes an algorithm.
func TestLeancryptoSets(t *testing.T) {
	found := map[string]bool{}
	for i, tg := range namedTargets {
		if tg.library != "leancrypto" || tg.set == "" {
			continue
		}
		for _, f := range tg.funcs {
			name, arg, _ := strings.Cut(f, ":")
			if arg == "" {
				t.Errorf("%s: no argument for the parameter set", name)
			}
			found[name] = true
		}
		c := namedCookie(i, 1, 0)
		if c&(setPtrBit|setValueBit) == 0 || (c&setValueBit != 0) != tg.setValue || !tg.setValue && c>>presetBit != 0 {
			t.Errorf("%s: cookie %#x", tg.funcs[0], c)
		}
		// The kernel side: the set, flagged, is the mark.
		alg := strings.TrimPrefix(tg.set, "lc-")
		names := map[string][]string{"ML-KEM": {"1024", "768", "512"}, "ML-DSA": {"87", "65", "44"}}[alg]
		for set, n := range names {
			nid := int32(i) | int32(setMark|(set+1))<<16
			if _, got, _, _, _ := namedAlgorithm(nid); got != alg+"-"+n {
				t.Errorf("%s, set %d: %q", tg.funcs[0], set+1, got)
			}
		}
		// An unknown set, and none read.
		for _, mark := range []int32{setMark | 7, 0} {
			if _, got, _, _, _ := namedAlgorithm(int32(i) | mark<<16); got != alg {
				t.Errorf("%s, mark %#x: %q", tg.funcs[0], mark, got)
			}
		}
	}
	for _, f := range []string{"lc_kyber_keypair", "lc_kyber_enc", "lc_kyber_dec", "lc_dilithium_keypair_from_seed", "lc_dilithium_sign", "lc_dilithium_verify"} {
		if !found[f] {
			t.Errorf("%s, which GnuTLS calls, is not a target", f)
		}
	}
	for _, alg := range []string{"ML-KEM", "ML-KEM-768", "ML-DSA-65"} {
		if _, q := classify(opSign, alg); q != "pq" {
			t.Errorf("%s classified %q", alg, q)
		}
	}
}

// TestLeancryptoProbes runs a program that uses leancrypto as GnuTLS does
// and compares the counts. ARIADNE_LEANCRYPTO names an installation, as
// scripts/build-leancrypto.sh leaves one in DIR/install.
func TestLeancryptoProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := os.Getenv("ARIADNE_LEANCRYPTO")
	if dir == "" {
		t.Skip("set ARIADNE_LEANCRYPTO to a leancrypto installation (scripts/build-leancrypto.sh)")
	}
	lib := filepath.Join(dir, "lib")
	bin := filepath.Join(t.TempDir(), "lc")
	if out, err := exec.Command("cc", "-O2", "-I", filepath.Join(dir, "include"), "-I", filepath.Join(dir, "include", "leancrypto"),
		"testdata/leancrypto/lc.c", "-L", lib, "-Wl,-rpath,"+lib, "-lleancrypto", "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	matches, _ := filepath.Glob(filepath.Join(lib, "libleancrypto.so.*.*.*"))
	if len(matches) == 0 {
		t.Fatalf("no libleancrypto.so in %s", lib)
	}
	if l := detect(matches[0]); l.flavor != flavorNamed || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(l.versions["leancrypto"]) {
		t.Fatalf("%s not recognised: flavor %d, versions %v", matches[0], l.flavor, l.versions)
	}
	got := map[string]uint64{}
	for _, o := range runProbed(t, bin) {
		if o.Op == "cipher" || o.Op == "digest" {
			continue // symmetric_test.go, symlibs_test.go
		}
		if o.Library != "leancrypto" || o.Layout == "" || o.Untimed || o.MeanMicros <= 0 || o.Quantum != "pq" {
			t.Errorf("record: %+v", o)
		}
		got[o.Op+" "+o.Algorithm] = o.Count
	}
	compareCounts(t, got, map[string]uint64{
		"keygen ML-KEM-768": 1, "encapsulate ML-KEM-768": 2, "decapsulate ML-KEM-768": 2,
		"keygen ML-KEM-1024": 1, "encapsulate ML-KEM-1024": 1, "decapsulate ML-KEM-1024": 1,
		// Generic, then per set.
		"keygen ML-DSA-65": 1 + 1, "sign ML-DSA-65": 3 + 2, "verify ML-DSA-65": 3 + 2,
		"keygen ML-DSA-44": 1, "sign ML-DSA-44": 1, "verify ML-DSA-44": 1,
	}, false)
}
