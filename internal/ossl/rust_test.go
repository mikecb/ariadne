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
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/libscan"
)

// rustMatch reports whether a function spec, as namedTargets write them,
// names a symbol, and the variant marker it would get.
func rustMatch(spec, sym string) (bool, string) {
	path, full, ok := rustName(sym)
	if !ok {
		return false, ""
	}
	spec, token, _ := strings.Cut(spec, "|")
	if !globRe(spec).MatchString(path) || !strings.Contains(full, token) {
		return false, ""
	}
	if m := variantMarker(full); m > 0 {
		return true, namedMarkers[m-1].name
	}
	return true, ""
}

func TestRustName(t *testing.T) {
	const legacyHash = "17h0123456789abcdefE"
	for _, c := range []struct {
		spec, symbol string
		want         bool
		variant      string
	}{
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p256_ecdh", true, ""},
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_ZN4ring2ec7suite_b4ecdh9p256_ecdh" + legacyHash, true, ""},
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p384_ecdh", false, ""},
		{"ring::ec::suite_b::ecdh::ecdh", "_RNvNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b4ecdh9p256_ecdh", false, ""},
		{"ring::ec::suite_b::verify_jacobian_point_is_on_the_curve", "_RNvNtNtCskn6yFXVp0ZS_4ring2ec7suite_b42verify_affine_point_is_on_the_curve_scaled.llvm.8929109820464811974", false, ""},
		// An inherent method, in both manglings.
		{"ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair::sign", "_RNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB5_12EcdsaKeyPair4sign", true, ""},
		{"ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair::sign", "_ZN4ring2ec7suite_b5ecdsa7signing12EcdsaKeyPair4sign" + legacyHash, true, ""},
		{"ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair::sign", "_RNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB5_12EcdsaKeyPair3new", false, ""},
		// A closure inside the function is not the function.
		{"ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair::sign", "_RNCNvMs1_NtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa7signingNtB7_12EcdsaKeyPair4sign0B9_", false, ""},
		{"ring::ec::suite_b::ecdsa::signing::EcdsaKeyPair::sign", "_ZN4ring2ec7suite_b5ecdsa7signing12EcdsaKeyPair4sign28_$u7b$$u7b$closure$u7d$$u7d$" + legacyHash, false, ""},
		// A trait method.
		{"<ring::ec::suite_b::ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			"_RNvXNtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa12verificationNtB2_26EcdsaVerificationAlgorithmNtNtBa_9signature21VerificationAlgorithm6verify", true, ""},
		{"<ring::ec::suite_b::ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			"_ZN125_$LT$ring..ec..suite_b..ecdsa..verification..EcdsaVerificationAlgorithm$u20$as$u20$ring..signature..VerificationAlgorithm$GT$6verify" + legacyHash, true, ""},
		{"<ring::ec::curve25519::ed25519::verification::EdDSAParameters as ring::signature::VerificationAlgorithm>::verify",
			"_RNvXNtNtNtNtCskn6yFXVp0ZS_4ring2ec7suite_b5ecdsa12verificationNtB2_26EcdsaVerificationAlgorithmNtNtBa_9signature21VerificationAlgorithm6verify", false, ""},
		// Generic functions: the newer mangling names the curve or
		// parameter set, the older one does not.
		{"elliptic_curve::scalar::nonzero::NonZeroScalar::random",
			"_RINvMNtNtCsejnZxrJjyll_14elliptic_curve6scalar7nonzeroINtB3_13NonZeroScalarNtCs1abrsTf8fFf_4p3848NistP384E6randomNtNtCs39nzazunpCx_9rand_core2os5OsRngECs35KfaMvKT6B_10rustcrypto", true, "P-384"},
		{"elliptic_curve::scalar::nonzero::NonZeroScalar::random", "_ZN14elliptic_curve6scalar7nonzero22NonZeroScalar$LT$C$GT$6random" + legacyHash, true, ""},
		{"elliptic_curve::ecdh::diffie_hellman",
			"_RINvNtCsejnZxrJjyll_14elliptic_curve4ecdh14diffie_hellmanNtCs9DrJTdiWuNF_4p2568NistP256INtNtNtB4_6scalar7nonzero13NonZeroScalarBT_ERINtNtCsdjugAoclEC2_10primeorder6affine11AffinePointBT_EECs35KfaMvKT6B_10rustcrypto", true, "P-256"},
		{"<* as ecdsa::hazmat::SignPrimitive>::try_sign_prehashed_rfc6979",
			"_RINvYNtNtNtCs9DrJTdiWuNF_4p25610arithmetic6scalar6ScalarINtNtCshQKzKTuw7zM_5ecdsa6hazmat13SignPrimitiveNtB9_8NistP256E26try_sign_prehashed_rfc6979NtNtCsgqZXwf9z0Ya_4sha26Sha256ECs35KfaMvKT6B_10rustcrypto", true, "P-256"},
		{"ecdsa::hazmat::SignPrimitive::try_sign_prehashed_rfc6979", "_ZN5ecdsa6hazmat13SignPrimitive26try_sign_prehashed_rfc6979" + legacyHash, true, ""},
		{"ml_kem::pke::EncryptionKey::encrypt", "_RNvMs_NtCscKGuw37Nwso_6ml_kem3pkeINtB4_13EncryptionKeyNtB6_14MlKem768ParamsE7encryptCs35KfaMvKT6B_10rustcrypto", true, "768"},
		// A required part of the full name.
		{"<x25519_dalek::x25519::PublicKey as core::convert::From>::from|Secret",
			"_ZN117_$LT$x25519_dalek..x25519..PublicKey$u20$as$u20$core..convert..From$LT$$RF$x25519_dalek..x25519..StaticSecret$GT$$GT$4from" + legacyHash, true, ""},
		{"<x25519_dalek::x25519::PublicKey as core::convert::From>::from|Secret",
			"_ZN99_$LT$x25519_dalek..x25519..PublicKey$u20$as$u20$core..convert..From$LT$$u5b$u8$u3b$$u20$32$u5d$$GT$$GT$4from" + legacyHash, false, ""},
		// Not Rust.
		{"ring::ec::suite_b::ecdh::p256_ecdh", "_ZN4ring2ec7suite_b4ecdh9p256_ecdhE", false, ""},
	} {
		got, variant := rustMatch(c.spec, c.symbol)
		if got != c.want || variant != c.variant {
			path, full, _ := rustName(c.symbol)
			t.Errorf("%s against %s (%q, %q): %v %q", c.spec, c.symbol, path, full, got, variant)
		}
	}
}

// legacyVariant is what a name gets of a curve or parameter set, which
// the older mangling leaves out.
var legacyVariant = regexp.MustCompile(`-(P-\d+|\d+)$`)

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
	bins := rustBins(t)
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
		// pure: library is "" and each operation is in its own crate,
		// which is where any curve or parameter set comes from.
		pure bool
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
		{bin: "rustcrypto", pure: true, want: map[string]uint64{
			"keygen X25519": 3, "key-agreement X25519": 3,
			// Each ECDSA key, and the one party to an agreement whose
			// public key is computed.
			"keygen EC-P-256": 6, "key-agreement ECDH-P-256": 3, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 3,
			"keygen EC-P-384": 6, "key-agreement ECDH-P-384": 3, "sign ECDSA-P-384": 3, "verify ECDSA-P-384": 3,
			"keygen ED25519": 3, "sign ED25519": 3, "verify ED25519": 3,
			"keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
			"keygen ML-KEM-1024": 3, "encapsulate ML-KEM-1024": 3, "decapsulate ML-KEM-1024": 3,
			// PKCS #1 v1.5 and PSS signatures; PKCS #1 v1.5 and OAEP
			// encryption, of which only OAEP decryption has a function
			// of its own.
			"keygen RSA": 1, "sign RSA": 6, "verify RSA": 6, "encrypt RSA": 6, "decrypt RSA": 3,
		}},
		// Three handshakes between a rustls client and server in one
		// process: each side agrees a key, the server signs, the client
		// checks that and the certificate's own signature.
		{bin: "tls", arg: "aws-lc-rs", library: "aws-lc", atLeast: true, want: map[string]uint64{
			"key-agreement X25519": 6, "keygen ML-KEM-768": 3, "encapsulate ML-KEM-768": 3, "decapsulate ML-KEM-768": 3,
			"sign ECDSA-P-256": 3, "verify ECDSA-P-256": 6,
			// Each side's handshake and application keys, one for each
			// direction.
			"cipher AES-256-GCM": 24,
		}},
		{bin: "tls", arg: "ring", library: "ring", atLeast: true, want: map[string]uint64{
			"keygen X25519": 6, "key-agreement X25519": 6, "sign ECDSA-P-256": 3, "verify ECDSA-P-256": 6,
			"cipher AES-256-GCM": 24,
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
					crate := map[string]string{"aws-lc": "rust/aws-lc-rs", "ring": "rust/ring", "": "rust/rsa"}[c.library]
					if libs := new(libscan.Scanner).Executable(copy); !slices.Contains(libs, crate) {
						t.Errorf("libraries found in the stripped program: %v", libs)
					}
					return
				}
				lib := detect(bin)
				want := c.want
				if c.pure {
					crates := []string{"ecdsa", "ed25519-dalek", "elliptic-curve", "ml-kem", "rsa", "x25519-dalek"}
					// Of the public-key crates: the digests' (sha2,
					// keccak) have symmetric probes, in windows.
					var found []string
					for _, c := range lib.cookies {
						if l := cookieLibrary(c); !slices.Contains(found, l) {
							found = append(found, l)
						}
					}
					sort.Strings(found)
					if lib.flavor != flavorNamed || !slices.Equal(found, crates) {
						t.Fatalf("not recognised: %+v", lib)
					}
					// Every crate is there to see in its functions'
					// symbols.
					libs := new(libscan.Scanner).Executable(bin)
					for _, c := range []string{"rust/ecdsa", "rust/ed25519-dalek", "rust/ml-kem", "rust/rsa", "rust/x25519-dalek"} {
						if !slices.Contains(libs, c) {
							t.Errorf("libscan found %v, not %s", libs, c)
						}
					}
					// The older mangling does not name a curve.
					legacy := true
					for _, s := range lib.symbols {
						legacy = legacy && !strings.HasPrefix(s, "_R")
					}
					if legacy {
						want = map[string]uint64{}
						for k, n := range c.want {
							want[legacyVariant.ReplaceAllString(k, "")] += n
						}
					}
				} else {
					if lib.flavor != flavorNamed || lib.versions[c.library] == "" {
						t.Fatalf("not recognised: %+v", lib)
					}
					if c.arg == "" && len(lib.versions) != 1 {
						t.Errorf("libraries found: %v", lib.versions)
					}
				}
				t.Logf("%v: %d functions and %d markers to probe", lib.versions, len(lib.offsets), len(lib.markOffsets))

				arg := keyFile
				if c.arg != "" {
					arg = c.arg
				}
				ops := runProbed(t, bin, arg)
				got := map[string]uint64{}
				for _, o := range ops {
					library := c.library
					if c.pure {
						library = o.Library
					}
					// Counted where part of the operation was inlined,
					// and symmetric setups always.
					untimed := c.pure && o.Op == "encrypt" && o.Algorithm == "RSA" || o.Op == "cipher" || o.Op == "digest"
					if _, ok := lib.versions[o.Library]; !ok || o.Library != library || o.Layout != lib.versions[o.Library] ||
						o.Untimed != untimed || !untimed && o.MeanMicros <= 0 || o.Quantum == "" {
						t.Errorf("record: %+v", o)
					}
					got[o.Op+" "+o.Algorithm] = o.Count
				}
				if c.atLeast {
					t.Logf("recorded: %v", got)
					for k, n := range want {
						if got[k] < n {
							t.Errorf("%-28s counted %d, at least %d performed", k, got[k], n)
						}
					}
					return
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
}

// runProbed starts a test program that prints "ready", waits for a line,
// performs its operations, prints "done" and waits again; and returns what
// the probes recorded of them.
func runProbed(t *testing.T, bin string, args ...string) []inventory.LibraryOp {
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
	// No sampling windows: the program is done by the second poll.
	m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1, SampleEvery: -1})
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
	return ops
}

// rustBins returns the directory of the Rust test programs: ARIADNE_RUST_BIN,
// for where cargo cannot be run as root, or else one they are built into
// here, kept between runs: AWS-LC is a large C library to compile.
func rustBins(t *testing.T) string {
	t.Helper()
	if bins := os.Getenv("ARIADNE_RUST_BIN"); bins != "" {
		return bins
	}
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
	return filepath.Join(target, "release")
}

// TestRustSymProbes runs a Rust program that sets up a known number of AEAD
// keys and then hashes for a while, with aws-lc-rs and with ring, and
// compares the counts, and what a sampling window found; and with
// RustCrypto's crates, encrypts and hashes in the window.
func TestRustSymProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bins := rustBins(t)
	for _, c := range []struct {
		arg, library string
		sampled      []string
	}{
		{"aws-lc-rs", "aws-lc", []string{"digest SHA256", "digest SHA1", "digest SHA384", "digest SHA512"}},
		{"ring", "ring", []string{"digest SHA256", "digest SHA1", "digest SHA384", "digest SHA512"}},
		// A crate each: only seen in the window, AEADs included.
		{"rustcrypto", "", []string{"cipher AES-128-GCM", "cipher AES-256-GCM", "cipher CHACHA20-POLY1305", "cipher XCHACHA20-POLY1305",
			"digest SHA224/SHA256", "digest SHA384/SHA512", "digest SHA1", "digest MD5", "digest KECCAK", "digest BLAKE2B", "digest BLAKE2S",
			// The other ciphers; the modes the AEADs run are not counted
			// again.
			"cipher AES-128", "cipher AES-256", "cipher AES-256-CTR", "cipher AES-128-CBC", "cipher AES-256-GCM-SIV", "cipher AES-128-CCM",
			"cipher CHACHA20", "cipher XCHACHA20", "cipher AES-128-CFB", "cipher AES-256-OFB", "cipher AES-128-XTS"}},
	} {
		t.Run(c.arg, func(t *testing.T) {
			counted, sampled := runSym(t, filepath.Join(bins, "rustsym"), c.library, c.arg)
			want := map[string]uint64{"cipher AES-128-GCM": 1, "cipher AES-256-GCM": 2, "cipher CHACHA20-POLY1305": 3}
			if c.library == "" {
				// DES's key schedule: once for DES, three times for 3DES.
				want = map[string]uint64{"cipher DES/DES-EDE3": 4}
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
			mayInline := map[string]bool{"digest MD5": true, "cipher AES-256-CTR": true, "cipher AES-128-CBC": true,
				"cipher AES-128-CFB": true, "cipher AES-256-OFB": true, "cipher AES-128-XTS": true}
			probes := map[string]bool{}
			lib := detect(filepath.Join(bins, "rustsym"))
			for _, c := range lib.winCookies {
				if c>>16&0xff == flavorNamed {
					t := namedTargets[c>>24&0xffff]
					probes[opNames[uint32(t.op)]+" "+t.algorithm] = true
				}
			}
			for _, k := range c.sampled {
				if mayInline[k] && !probes[k] {
					// A build may leave nothing of it to probe: md-5's
					// compression is #[inline], and the modes call
					// AES's software code (as on arm64) inline too.
					t.Logf("%s: inlined in this build", k)
					continue
				}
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
