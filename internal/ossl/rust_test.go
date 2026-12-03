package ossl

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/libscan"
)

func TestRustPath(t *testing.T) {
	for _, c := range []struct {
		path, symbol string
		want         bool
	}{
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p256_ecdh", true},
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_ZN4ring2ec7suite_b4ecdh9p256_ecdh17h0123456789abcdefE", true},
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p384_ecdh", false},
		{"ring::ec::suite_b::ecdh::ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p256_ecdh", false},
		{"ring::ec::suite_b::verify_jacobian_point_is_on_the_curve", "_RNvNtNtCskn6yFXVp0ZS_4ring2ec7suite_b42verify_affine_point_is_on_the_curve_scaled.llvm.8929109820464811974", false},
		{"<ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair>::sign", "_RNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB5_12EcdsaKeyPair4sign", true},
		{"<ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair>::sign", "_ZN4ring2ec7suite_b5ecdsa7signing12EcdsaKeyPair4sign17h0123456789abcdefE", true},
		{"<ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair>::sign", "_RNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB5_12EcdsaKeyPair3new", false},
		// A closure inside the function is not the function.
		{"<ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair>::sign", "_RNCNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB7_12EcdsaKeyPair4sign0B9_", false},
		{"<ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair>::sign", "_ZN4ring2ec7suite_b5ecdsa7signing12EcdsaKeyPair4sign28_$u7b$$u7b$closure$u7d$$u7d$17h0123456789abcdefE", false},
		{"<ring::ec::suite_b::ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			"_RNvXNtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa12verificationNtB2_26EcdsaVerificationAlgorithmNtNtBa_9signature21VerificationAlgorithm6verify", true},
		{"<ring::ec::suite_b::ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			"_ZN106_$LT$ring..ec..suite_b..ecdsa..verification..EcdsaVerificationAlgorithm$u20$as$u20$ring..signature..VerificationAlgorithm$GT$6verify17h0123456789abcdefE", true},
		{"<ring::ec::curve25519::ed25519::verification::EdDSAParameters as ring::signature::VerificationAlgorithm>::verify",
			"_RNvXNtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa12verificationNtB2_26EcdsaVerificationAlgorithmNtNtBa_9signature21VerificationAlgorithm6verify", false},
	} {
		if got := parseRustPath(c.path).match(c.symbol); got != c.want {
			t.Errorf("%s against %s: %v", c.path, c.symbol, got)
		}
	}
}

// TestRustProbes runs Rust programs that perform a known number of each
// public-key operation, one per crypto library, and compares the counts.
func TestRustProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// ARIADNE_RUST_BIN names a directory of the test programs already
	// built, for where cargo cannot be run as root. Otherwise they are
	// built here, into a directory kept between runs: AWS-LC is a large C
	// library to compile.
	bins := os.Getenv("ARIADNE_RUST_BIN")
	if bins == "" {
		if _, err := exec.LookPath("cargo"); err != nil {
			t.Skip("needs cargo to build the test programs")
		}
		target := filepath.Join(os.TempDir(), "ariadne-rust-target")
		build := exec.Command("cargo", "build", "--release", "--quiet", "--locked")
		build.Dir = "testdata/rustcrypto"
		build.Env = append(os.Environ(), "CARGO_TARGET_DIR="+target)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("cargo build: %v\n%s", err, out)
		}
		bins = filepath.Join(target, "release")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyFile := filepath.Join(t.TempDir(), "rsa.der")
	if err := os.WriteFile(keyFile, der, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		bin, arg, library string
		// want is exact. For the TLS handshakes it is a lower bound: what
		// a handshake needs, whatever else rustls chooses to do.
		want    map[string]uint64
		atLeast bool
	}{
		{bin: "awslc", library: "aws-lc", want: map[string]uint64{
			// Two parties generate a key for each agreement.
			"keygen X25519": 6, "key-agreement X25519": 3,
			"keygen EC-P-256": 9, "key-agreement ECDH-P-256": 3, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3,
			"keygen EC-P-384": 9, "key-agreement ECDH-P-384": 3, "sign ECDSA-P-384": 3, "verify ECDSA-P-384": 3,
			"keygen ED25519": 3, "sign ED25519": 3, "verify ED25519": 3,
			"keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
			"keygen ML-KEM-1024": 3, "encapsulate ML-KEM-1024": 3, "decapsulate ML-KEM-1024": 3,
			"keygen RSA": 1, "sign RSA": 6, "verify RSA": 6,
		}},
		{bin: "ring", library: "ring", want: map[string]uint64{
			"keygen X25519": 6, "key-agreement X25519": 3,
			"keygen EC-P-256": 6, "key-agreement ECDH-P-256": 3, "keygen ECDSA-P-256": 3, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3,
			"keygen EC-P-384": 6, "key-agreement ECDH-P-384": 3, "keygen ECDSA-P-384": 3, "sign ECDSA-P-384": 3, "verify ECDSA-P-384": 3,
			"keygen ED25519": 3, "sign ED25519": 3, "verify ED25519": 3,
			"sign RSA": 3, "verify RSA": 3,
		}},
		// Three handshakes between a rustls client and server in one
		// process: each side agrees a key, the server signs, the client
		// checks that and the certificate's own signature.
		{bin: "tls", arg: "aws-lc-rs", library: "aws-lc", atLeast: true, want: map[string]uint64{
			"key-agreement X25519": 6, "keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
			"sign ECDSA-P-256": 3, "verify ECDSA-P-256": 6,
		}},
		{bin: "tls", arg: "ring", library: "ring", atLeast: true, want: map[string]uint64{
			"keygen X25519": 6, "key-agreement X25519": 6, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 6,
		}},
	} {
		for _, stripped := range []bool{false, true} {
			name := strings.TrimSpace(c.bin + " " + c.arg)
			if stripped && c.arg != "" {
				continue
			}
			if stripped {
				name += " stripped"
			}
			t.Run(name, func(t *testing.T) {
				bin := filepath.Join(bins, c.bin)
				if stripped {
					// Nothing names a function in a stripped Rust
					// program: it must be left alone, not guessed at.
					copy := filepath.Join(t.TempDir(), c.bin)
					if out, err := exec.Command("strip", "-o", copy, bin).CombinedOutput(); err != nil {
						t.Skipf("strip: %v\n%s", err, out)
					}
					if lib := detect(copy); lib.flavor != 0 {
						t.Errorf("a stripped program was taken for %+v", lib)
					}
					// It is still reported as having the library.
					crate := map[string]string{"aws-lc": "rust/aws-lc-rs", "ring": "rust/ring"}[c.library]
					if libs := new(libscan.Scanner).Executable(copy); !slices.Contains(libs, crate) {
						t.Errorf("libraries found in the stripped program: %v", libs)
					}
					return
				}
				lib := detect(bin)
				if lib.flavor != flavorNamed || lib.versions[c.library] == "" {
					t.Fatalf("not recognised: %+v", lib)
				}
				if c.arg == "" && len(lib.versions) != 1 {
					t.Errorf("libraries found: %v", lib.versions)
				}
				t.Logf("%s %s: %d functions and %d markers to probe", c.library, lib.versions[c.library], len(lib.offsets), len(lib.markOffsets))

				arg := keyFile
				if c.arg != "" {
					arg = c.arg
				}
				cmd := exec.Command(bin, arg)
				in, _ := cmd.StdinPipe()
				outPipe, _ := cmd.StdoutPipe()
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
				ops, _ := m.Poll(time.Now().Add(time.Second))

				var hits uint64
				m.objs.Hits.Lookup(uint32(cmd.Process.Pid), &hits)
				t.Logf("%d probe hits", hits)
				got := map[string]uint64{}
				for _, o := range ops {
					if o.Library != c.library || o.Layout != lib.versions[c.library] || o.Untimed || o.MeanMicros <= 0 || o.Quantum == "" {
						t.Errorf("record: %+v", o)
					}
					got[o.Op+" "+o.Algorithm] = o.Count
				}
				if c.atLeast {
					t.Logf("recorded: %v", got)
					for k, n := range c.want {
						if got[k] < n {
							t.Errorf("%-28s counted %d, at least %d performed", k, got[k], n)
						}
					}
					return
				}
				var keys []string
				for k := range c.want {
					keys = append(keys, k)
				}
				for k := range got {
					if _, ok := c.want[k]; !ok {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				for _, k := range keys {
					if got[k] != c.want[k] {
						t.Errorf("%-28s counted %d, performed %d", k, got[k], c.want[k])
					}
				}
			})
		}
	}
}
