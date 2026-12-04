package ossl

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// goVersions are the toolchains the Go probes are checked against: the one
// running the test, plus any named in ARIADNE_GO_VERSIONS ("go1.20.14
// go1.23.12"), which the go command downloads.
func goVersions() []string {
	return append([]string{""}, strings.Fields(os.Getenv("ARIADNE_GO_VERSIONS"))...)
}

// TestGoProbes runs a Go program that performs a known number of each
// public-key operation and compares the counts.
func TestGoProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command to build the test program")
	}
	// The current toolchain once more with symbols stripped, as release
	// builds often are, and once more also linked by the system linker, as
	// cgo programs are: there C code comes before Go's own.
	for _, version := range append(goVersions(), "stripped", "external") {
		name := version
		if name == "" {
			name = "current"
		}
		t.Run(name, func(t *testing.T) {
			bin := buildGo(t, "testdata/gocrypto", version)
			lib := detect(bin)
			if lib.flavor != flavorGo {
				t.Fatalf("not recognised as a Go program: %+v", lib)
			}
			t.Logf("%s: %d functions to probe", lib.version, len(lib.offsets))
			modern := !strings.HasPrefix(lib.version, "go1.20") && !strings.HasPrefix(lib.version, "go1.21") &&
				!strings.HasPrefix(lib.version, "go1.22") && !strings.HasPrefix(lib.version, "go1.23")

			c := exec.Command(bin)
			in, _ := c.StdinPipe()
			outPipe, _ := c.StdoutPipe()
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { in.Close(); c.Wait() }()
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

			sel, _ := ParseSelector(fmt.Sprintf("pid:%d", c.Process.Pid))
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
			ops, _ := m.Poll(time.Now().Add(time.Second))

			got := map[string]uint64{}
			for _, o := range ops {
				if o.Op == "cipher" || o.Op == "digest" {
					continue // TestGoSymProbes
				}
				if o.Library != "go" || o.Layout != lib.version || !o.Untimed || o.MeanMicros != 0 || o.Quantum == "" {
					t.Errorf("record: %+v", o)
				}
				got[o.Op+" "+o.Algorithm] = o.Count
			}
			want := map[string]uint64{
				"keygen X25519": 3, "key-agreement X25519": 3,
				"keygen ECDH-P-256": 3, "key-agreement ECDH-P-256": 3,
				"keygen ECDH-P-384": 3, "key-agreement ECDH-P-384": 3,
				"keygen ECDH-P-521": 3, "key-agreement ECDH-P-521": 3,
				"keygen ED25519": 3, "sign ED25519": 3, "verify ED25519": 3,
				"keygen RSA": 1, "sign RSA": 6, "verify RSA": 6, "encrypt RSA": 6, "decrypt RSA": 6,
			}
			if modern {
				for _, c := range []string{"256", "384"} {
					want["keygen ECDSA-P-"+c], want["sign ECDSA-P-"+c], want["verify ECDSA-P-"+c] = 3, 3, 3
				}
				for _, k := range []string{"768", "1024"} {
					want["keygen ML-KEM-"+k], want["encapsulate ML-KEM-"+k], want["decapsulate ML-KEM-"+k] = 3, 3, 3
				}
			} else {
				// One function body for every curve: the curve is not known.
				want["keygen ECDSA"], want["sign ECDSA"], want["verify ECDSA"] = 6, 6, 6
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
		})
	}
}

// buildGo builds a test program with one of goVersions, or "stripped" or
// "external": the current toolchain with symbols stripped, as release builds
// often are, or also linked by the system linker, as cgo programs are, where
// C code comes before Go's own.
func buildGo(t *testing.T, dir, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), filepath.Base(dir))
	build := exec.Command("go", "build", "-o", bin, ".")
	cgo := "CGO_ENABLED=0"
	switch version {
	case "stripped":
		build.Args = append(build.Args[:2], append([]string{"-ldflags=-s -w", "-trimpath"}, build.Args[2:]...)...)
		version = ""
	case "external":
		if _, err := exec.LookPath("gcc"); err != nil {
			t.Skip("needs gcc")
		}
		build.Args = append(build.Args[:2], append([]string{"-ldflags=-linkmode=external -s -w", "-trimpath"}, build.Args[2:]...)...)
		cgo, version = "CGO_ENABLED=1", ""
	}
	build.Dir = dir
	build.Env = append(os.Environ(), cgo, "GOFLAGS=-buildvcs=false")
	if version != "" {
		build.Env = append(build.Env, "GOTOOLCHAIN="+version)
	}
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// TestGoSymProbes runs a Go program that sets up a known number of ciphers,
// then hashes for a while, and compares the counts, and what a sampling
// window found.
func TestGoSymProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command to build the test program")
	}
	for _, version := range append(goVersions(), "stripped", "external") {
		name := version
		if name == "" {
			name = "current"
		}
		t.Run(name, func(t *testing.T) {
			bin := buildGo(t, "testdata/gosym", version)
			lib := detect(bin)
			if lib.flavor != flavorGo {
				t.Fatalf("not recognised as a Go program: %+v", lib)
			}
			t.Logf("%s: continuous %v, sampled %v", lib.version, lib.symSymbols, lib.winSymbols)
			counted, sampled := runSym(t, bin, "go")
			want := map[string]uint64{"cipher AES-128": 1, "cipher AES-192": 2, "cipher AES-256": 3,
				"cipher DES": 1, "cipher DES-EDE3": 2, "cipher RC4": 1, "cipher CHACHA20-POLY1305": 4}
			if !slices.Contains(lib.symSymbols, "crypto/des.NewCipher") {
				// Inlined into every caller, and so not in the program
				// (Go 1.22).
				delete(want, "cipher DES")
			}
			for k, n := range want {
				if counted[k] != n {
					t.Errorf("%-28s counted %d, performed %d", k, counted[k], n)
				}
			}
			for k, n := range counted {
				if _, ok := want[k]; !ok {
					t.Errorf("%-28s counted %d, performed 0", k, n)
				}
			}
			for _, k := range []string{"digest SHA256", "digest SHA224", "digest SHA512", "digest SHA384", "digest SHA512-256", "digest SHA1", "digest MD5"} {
				if !sampled[k] {
					t.Errorf("%s: not seen in a sampling window", k)
				}
				delete(sampled, k)
			}
			for k := range sampled {
				t.Errorf("%s: seen in a sampling window, and not performed", k)
			}
		})
	}
}
