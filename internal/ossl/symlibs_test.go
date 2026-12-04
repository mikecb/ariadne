package ossl

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLibSymNames(t *testing.T) {
	for code, l := range libSyms {
		if len(l.targets) > 255 {
			t.Errorf("%s: %d targets, more than the cookie's 8 bits hold", l.name, len(l.targets))
		}
		seen := map[string]bool{}
		for _, tg := range l.targets {
			k := fmt.Sprint(tg.symbol, tg.machine)
			if seen[k] && tg.versions == nil {
				t.Errorf("%s: %s listed twice", l.name, tg.symbol)
			}
			seen[k] = true
			if tg.name == nil && symQuantum(tg.alg) == "" && !strings.HasPrefix(tg.alg, "GOST") {
				t.Errorf("%s: %s names %q, which is not classified", l.name, tg.symbol, tg.alg)
			}
		}
		if code <= symBoringSSL {
			t.Errorf("%s: library code %d", l.name, code)
		}
	}
	for _, c := range []struct {
		code      byte
		symbol    string
		a, b      uint32
		want      string
		wantQuant string
	}{
		{symNettle, "nettle_gcm_aes_set_key", 32, 0, "AES-256-GCM", "symmetric-ok"},
		{symNettle, "nettle_des3_set_key", 0, 0, "DES-EDE3", "symmetric-weak"},
		{symNettle, "nettle_blowfish_set_key", 0, 0, "BF", "symmetric-weak"},
		{symGcrypt, "gcry_cipher_open", 9, 9, "AES-256-GCM", "symmetric-ok"},
		{symGcrypt, "gcry_cipher_open", 316, 10, "CHACHA20-POLY1305", "symmetric-ok"},
		{symGcrypt, "gcry_cipher_open", 301, 4, "RC4", "symmetric-weak"},
		{symGcrypt, "gcry_cipher_open", 7, 0, "AES-128", "symmetric-ok"},
		{symGcrypt, "gcry_md_open", 0, 0, "", ""},
		{symGcrypt, "gcry_md_open", 327, 0, "SHA512-256", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x1087, 16, "AES-128-GCM", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x1087, 0, "AES-GCM", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x1071, 64, "AES-256-XTS", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x4021, 32, "CHACHA20-POLY1305", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x436c, 32, "CHACHA20-POLY1305", "symmetric-ok"},
		{symNSS, "PK11_CreateContextBySymKey", 0x251, 32, "", ""}, // CKM_SHA256_HMAC
		{symNSS, "PK11_CreateDigestContext", 192, 0, "SHA384", "symmetric-ok"},
		{symMbedTLS, "mbedtls_sha512_starts", 0, 1, "SHA384", "symmetric-ok"},
		{symMbedTLS, "mbedtls_sha256_starts_ret", 0, 0, "SHA256", "symmetric-ok"},
		{symWolfSSL, "wc_AesGcmSetKey", 24, 0, "AES-192-GCM", "symmetric-ok"},
		{symWolfSSL, "wc_AesXtsSetKey", 64, 0, "AES-256-XTS", "symmetric-ok"},
		{symWolfSSL, "wc_InitSha512_256", 0, 0, "SHA512-256", "symmetric-ok"},
		{symSodium, "crypto_secretbox_easy", 0, 0, "XSALSA20-POLY1305", "symmetric-ok"},
		{symSodium, "crypto_aead_aegis256_encrypt", 0, 0, "AEGIS-256", "symmetric-ok"},
	} {
		index := -1
		for i, tg := range libSyms[c.code].targets {
			if tg.symbol == c.symbol {
				index = i
			}
		}
		if index < 0 {
			t.Errorf("%s: not a target", c.symbol)
			continue
		}
		_, alg := libSymAlgorithm(c.code, byte(index), int32(c.a|c.b<<16))
		if alg != c.want || symQuantum(alg) != c.wantQuant {
			t.Errorf("%s(%d, %d): %q, %q; want %q, %q", c.symbol, c.a, c.b, alg, symQuantum(alg), c.want, c.wantQuant)
		}
	}
}

func TestLibSymCookie(t *testing.T) {
	tg := libSymTarget{op: opCipher, key: 2, a: 1, b: 3, bPtr: true, bOff: nssSymKeySize, sampled: true}
	c := libSymCookie(tg, symNSS, 200)
	for _, f := range []struct {
		name       string
		shift, len uint
		want       uint64
	}{{"op", 0, 8, opCipher}, {"key", 8, 3, 2}, {"a", 11, 3, 1}, {"a pointer", 14, 1, 0}, {"sampled", 15, 1, 1},
		{"flavor", 16, 8, flavorSym}, {"library", 24, 8, symNSS}, {"index", 32, 8, 200}, {"a offset", 40, 8, 0},
		{"b", 48, 3, 3}, {"b pointer", 51, 1, 1}, {"b offset", 52, 8, nssSymKeySize}, {"string", 60, 1, 0}, {"generic", 63, 1, 1}} {
		if got := c >> f.shift & (1<<f.len - 1); got != f.want {
			t.Errorf("%s: %d, want %d", f.name, got, f.want)
		}
	}
	if b := libSymCookie(libSymTarget{a: 2, aPtr: true, aOff: 10, aByte: true}, symMbedTLS, 0); b>>14&1 != 1 || b>>61&1 != 1 || b>>40&0xff != 10 {
		t.Errorf("byte cookie %#x", b)
	}
}

// TestMbedTLSCiphers checks the cipher enum of each generation of Mbed TLS
// against entries in its headers, and that each release gets one cipher
// setup target.
func TestMbedTLSCiphers(t *testing.T) {
	for _, c := range []struct {
		release int
		n       uint32
		want    string
	}{
		{2, 1, "NULL"}, {2, 14, "AES-128-GCM"}, {2, 16, "AES-256-GCM"}, {2, 37, "DES-EDE3-CBC"}, {2, 39, "BF-CBC"}, {2, 42, "RC4"},
		{2, 43, "AES-128-CCM"}, {2, 73, "CHACHA20-POLY1305"}, {2, 79, "AES-256-KWP"}, {2, 80, ""}, {2, 8, "AES-128-CFB"},
		{30, 16, "AES-256-GCM"}, {30, 37, "DES-EDE3-CBC"}, {30, 38, "AES-128-CCM"}, {30, 41, "CAMELLIA-128-CCM"},
		{30, 68, "CHACHA20-POLY1305"}, {30, 74, "AES-256-KWP"},
		{31, 16, "AES-256-GCM"}, {31, 38, "AES-128-CCM"}, {31, 44, "CAMELLIA-128-CCM"}, {31, 77, "CHACHA20-POLY1305"}, {31, 83, "AES-256-KWP"},
	} {
		if got := mbedtlsCipherName(c.release)(c.n, 0); got != c.want {
			t.Errorf("%d: %d is %q, want %q", c.release, c.n, got, c.want)
		}
	}
	for v, want := range map[string]string{"2.28.8": "2-0", "2.16.12": "2-0", "3.0.0": "30-0", "3.4.1": "31-0", "3.5.0": "31-10", "3.6.4": "31-10", "4.0.0": "", "2.7.0": "", "": ""} {
		var got []string
		for _, tg := range libSyms[symMbedTLS].targets {
			if tg.symbol == "mbedtls_cipher_setup" && tg.versions(v) {
				r, _, _ := mbedtlsRelease(v)
				got = append(got, fmt.Sprintf("%d-%d", r, tg.aOff))
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %v, want %s", v, got, want)
		}
	}
}

// TestNettleVersion checks that libnettle's version is told as
// libhogweed's.
func TestNettleVersion(t *testing.T) {
	path := "/usr/lib/x86_64-linux-gnu/libnettle.so.8"
	if _, err := os.Stat(path); err != nil {
		path = "/usr/lib/aarch64-linux-gnu/libnettle.so.8"
		if _, err := os.Stat(path); err != nil {
			t.Skip("no libnettle.so.8")
		}
	}
	lib := detect(path)
	if v := lib.versions["nettle"]; !regexp.MustCompile(`^6\.\d+$`).MatchString(v) || cookieLibrary(lib.symCookies[0]) != "nettle" || len(lib.symOffsets) == 0 || len(lib.offsets) != 0 {
		t.Errorf("version %q, library %q, %d continuous, %d other", v, cookieLibrary(lib.symCookies[0]), len(lib.symOffsets), len(lib.offsets))
	}
	if l := lib.without(func(l string) bool { return l == "nettle" }); l.flavor != 0 {
		t.Errorf("without nettle: %+v", l)
	}
}

// runSym runs a symmetric test program (testdata/sym/symtest.h) under the
// probes and returns what was counted continuously, and what was found in a
// sampling window, of one library's cipher and digest records (any
// library's, with library "").
func runSym(t *testing.T, bin, library string, args ...string) (counted map[string]uint64, sampled map[string]bool) {
	t.Helper()
	cmd := exec.Command(bin, args...)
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
	fmt.Fprintln(in)
	expect("done")
	fmt.Fprintln(in)
	ops, notices := m.Poll(time.Now())
	if len(notices) != 0 {
		t.Errorf("notices: %v", notices)
	}
	expect("done")
	counted, sampled = map[string]uint64{}, map[string]bool{}
	for _, o := range ops {
		if o.Op != "cipher" && o.Op != "digest" {
			continue
		}
		t.Logf("%-7s %-20s %-15s x%-4d sampled=%v %s %s", o.Op, o.Algorithm, o.Quantum, o.Count, o.Sampled, o.Library, o.Layout)
		// library "": pure-Rust crates, each its own library, whose
		// version is only known where its source paths are in the program.
		if o.Library != library && library != "" || o.Library == "" || o.Layout == "" && library != "" || !o.Untimed || o.MeanMicros != 0 || o.Quantum == "" {
			t.Errorf("record: %+v", o)
		}
		if o.Sampled {
			sampled[o.Op+" "+o.Algorithm] = o.Count > 0
		} else {
			counted[o.Op+" "+o.Algorithm] = o.Count
		}
	}
	return counted, sampled
}

// TestLibSymProbes runs a program for each library that sets up ciphers
// and digests as its TLS (or its users) do, and compares the counts, and
// what a sampling window found.
func TestLibSymProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, c := range []struct {
		library string
		build   []string
		counted map[string]uint64
		sampled []string
	}{
		{"nettle", []string{"nettle"}, map[string]uint64{"cipher AES-256-GCM": 3, "cipher AES-128-GCM": 1, "cipher CHACHA20-POLY1305": 2,
			"cipher AES-128-CCM": 1, "cipher DES-EDE3": 1, "cipher RC4": 1},
			[]string{"cipher AES-128", "digest SHA256", "digest SHA3-384"}},
		{"libgcrypt", []string{"libgcrypt"}, map[string]uint64{"cipher AES-256-GCM": 3, "cipher DES-EDE3-CBC": 2,
			"cipher CHACHA20-POLY1305": 1, "cipher RC4": 1},
			[]string{"digest SHA384", "digest SHA512", "digest SHA256"}},
		{"nss", []string{"nss"}, map[string]uint64{"cipher AES-256-CBC": 3, "cipher DES-EDE3-CBC": 2},
			[]string{"cipher AES-256-CBC", "digest SHA384", "digest SHA256"}},
		{"mbedtls", []string{"-lmbedcrypto"}, map[string]uint64{"cipher AES-256-GCM": 3, "cipher DES-EDE3-CBC": 2, "cipher CHACHA20-POLY1305": 1},
			[]string{"digest SHA224", "digest SHA384"}},
		{"wolfssl", []string{"wolfssl"}, map[string]uint64{"cipher AES-256-GCM": 3, "cipher AES-128": 1, "cipher DES-EDE3": 2},
			[]string{"digest SHA256", "digest SHA384", "cipher CHACHA20"}},
		{"libsodium", []string{"libsodium"}, map[string]uint64{"cipher XCHACHA20-POLY1305": 2},
			[]string{"cipher CHACHA20-POLY1305", "digest BLAKE2B", "digest SHA256"}},
	} {
		t.Run(c.library, func(t *testing.T) {
			dir := map[string]string{"libgcrypt": "gcrypt", "libsodium": "sodium"}[c.library]
			if dir == "" {
				dir = c.library
			}
			counted, sampled := runSym(t, buildC(t, "testdata/"+dir+"/sym.c", c.build...), c.library)
			compareCounts(t, counted, c.counted, false)
			for _, want := range c.sampled {
				if !sampled[want] {
					t.Errorf("no sampled %s record", want)
				}
			}
		})
	}
}
