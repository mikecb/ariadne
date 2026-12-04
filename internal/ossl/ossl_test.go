package ossl

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func TestSelector(t *testing.T) {
	w := inventory.Workload{PID: 42, Comm: "nginx", Exe: "/usr/sbin/nginx", Unit: "nginx.service", Container: "abcdef0123"}
	for sel, want := range map[string]bool{
		"all": true, "unit:nginx.service": true, "unit:other.service": false, "exe:/usr/sbin/nginx": true,
		"comm:nginx": true, "comm:ngin": false, "container:abcdef": true, "container:ffff": false, "pid:42": true, "pid:4": false,
	} {
		s, err := ParseSelector(sel)
		if err != nil {
			t.Fatal(err)
		}
		if s.Match(w) != want {
			t.Errorf("%s: got %v", sel, !want)
		}
	}
	if (Selector{"container", ""}).Match(inventory.Workload{}) {
		t.Error("empty container prefix matched a non-container")
	}
	for _, bad := range []string{"", "nginx", "unit:", "user:root"} {
		if _, err := ParseSelector(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		op         uint32
		alg        string
		label, qtm string
	}{
		{opDerive, "X25519", "key-agreement", "vulnerable"},
		{opDerive, "HKDF", "kdf", ""},
		{opDerive, "TLS1-PRF", "kdf", ""},
		{opDerive, "TLS13-KDF", "kdf", ""},
		{opSign, "HMAC", "mac", ""},
		{opSign, "RSA", "sign", "vulnerable"},
		{opSign, "RSA-PSS", "sign", "vulnerable"},
		{opSign, "ML-DSA-65", "sign", "pq"},
		{opVerify, "EC", "verify", "vulnerable"},
		{opEncapsulate, "X25519MLKEM768", "encapsulate", "pq-hybrid"},
		{opEncapsulate, "SecP256r1MLKEM768", "encapsulate", "pq-hybrid"},
		{opDecapsulate, "ML-KEM-768", "decapsulate", "pq"},
		{opKeygen, "unidentified", "keygen", ""},
	} {
		if l, q := classify(c.op, c.alg); l != c.label || q != c.qtm {
			t.Errorf("classify(%d, %q) = %q, %q; want %q, %q", c.op, c.alg, l, q, c.label, c.qtm)
		}
	}
	if algorithm(3, 0, "rsaEncryption") != "RSA" || algorithm(3, 0, "id-ml-dsa-65") != "ML-DSA-65" || algorithm(3, 0, "id-ecPublicKey") != "EC" {
		t.Error("OpenSSL 3 aliases")
	}
	if algorithm(3, 0, "X25519") != "X25519" || algorithm(3, 0, "\x01garbage") != "unidentified" || algorithm(3, 0, "") != "unidentified" {
		t.Error("OpenSSL 3 name validation")
	}
	if algorithm(4, 0, "X25519") != "X25519" || algorithm(4, 0, "") != "unidentified" {
		t.Error("OpenSSL 4 names")
	}
	if algorithm(1, 1034, "") != "X25519" || algorithm(1, 77777, "") != "nid:77777" || algorithm(1, -5, "") != "unidentified" {
		t.Error("OpenSSL 1.1 NID mapping")
	}
}

func TestQuantile(t *testing.T) {
	h := make([]uint64, 32)
	h[10], h[20] = 99, 1 // 99 ops near 1-2 µs, one near 1-2 ms
	if got := inventory.Log2Quantile(h, 100, 0.5); got != 2 {
		t.Errorf("p50 = %v, want 2 (µs)", got)
	}
	if got := inventory.Log2Quantile(h, 100, 0.99); got != 2 {
		t.Errorf("p99 = %v, want 2", got)
	}
	if got := inventory.Log2Quantile(h, 100, 1); got != 2097.2 {
		t.Errorf("p100 = %v", got)
	}
}

// build describes one OpenSSL to test against.
type build struct {
	name, bin, libdir string
	version, layout   string
	mlkem             bool
}

// builds returns the system OpenSSL plus every build found under
// $ARIADNE_OPENSSL_DIR, laid out as <dir>/<name>/{bin,lib}. Builds that
// cannot run on this host (for example, built for a newer C library) are
// left out.
func builds(t *testing.T) []build {
	var out []build
	if p, err := exec.LookPath("openssl"); err == nil {
		out = append(out, build{name: "system", bin: p})
	}
	if dir := os.Getenv("ARIADNE_OPENSSL_DIR"); dir != "" {
		bins, _ := filepath.Glob(filepath.Join(dir, "*", "bin", "openssl"))
		for _, bin := range bins {
			root := filepath.Dir(filepath.Dir(bin))
			out = append(out, build{name: filepath.Base(root), bin: bin, libdir: filepath.Join(root, "lib")})
		}
	}
	var usable []build
	for _, b := range out {
		v, err := b.cmd("version").Output()
		if err != nil {
			t.Logf("%s: cannot run on this host, skipped: %v", b.name, err)
			continue
		}
		// "OpenSSL 3.5.4 30 Sep 2025 ..."
		if f := strings.Fields(string(v)); len(f) >= 2 {
			b.version = f[1]
		}
		var major, minor int
		fmt.Sscanf(b.version, "%d.%d", &major, &minor)
		// The layout the probes should pick follows from the version the
		// binary reports. (Looking for a libcrypto file instead is wrong: a
		// host can have both 1.1 and 3 installed.)
		switch {
		case major == 4:
			b.layout = "4"
		case major == 3:
			b.layout = "3"
		case major == 1 && minor == 1:
			b.layout = "1.1"
		}
		b.mlkem = major == 3 && minor >= 5 || major == 4
		usable = append(usable, b)
	}
	return usable
}

// supported returns the builds the probes can attach to, and skips the test
// if there are none.
func supported(t *testing.T) []build {
	var out []build
	for _, b := range builds(t) {
		if b.layout != "" {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		skipOrFail(t, "no openssl binary of a supported version available")
	}
	return out
}

// skipOrFail skips, unless ARIADNE_REQUIRE_PROBES is set: the distribution
// matrix sets it, so that an image where nothing was tested fails instead of
// passing.
func skipOrFail(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("ARIADNE_REQUIRE_PROBES") != "" {
		t.Fatal(why)
	}
	t.Skip(why)
}

func (b build) cmd(args ...string) *exec.Cmd {
	c := exec.Command(b.bin, args...)
	c.Env = append(os.Environ(), "OPENSSL_CONF=/dev/null")
	if b.libdir != "" {
		c.Env = append(c.Env, "LD_LIBRARY_PATH="+b.libdir)
	}
	return c
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startServer runs `openssl s_server` and waits until it accepts connections.
func startServer(t *testing.T, b build, dir string) (*exec.Cmd, int) {
	t.Helper()
	key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	writeCert(t, key, crt)
	port := freePort(t)
	srv := b.cmd("s_server", "-accept", fmt.Sprint(port), "-cert", crt, "-key", key, "-www")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			return srv, port
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: s_server did not start", b.name)
	return nil, 0
}

// writeCert creates an RSA key and self-signed certificate without relying on
// the openssl binary under test.
func writeCert(t *testing.T, keyPath, crtPath string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(k)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600)
	os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// handshake makes one full handshake. The client has an empty session
// cache, so that it asks for session tickets (OpenSSL 4.1 sends none to a
// TLS 1.3 client without psk_key_exchange_modes) but never resumes.
func handshake(t *testing.T, port int, curves ...tls.CurveID) {
	t.Helper()
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, CurvePreferences: curves,
		ClientSessionCache: tls.NewLRUClientSessionCache(1)})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func findOp(ops []inventory.LibraryOp, op, alg string) *inventory.LibraryOp {
	for i, o := range ops {
		if o.Op == op && o.Algorithm == alg {
			return &ops[i]
		}
	}
	return nil
}

// TestProbes runs real OpenSSL servers under the probes. It is the check on
// the struct offsets in layouts: a wrong offset shows up as "unidentified" or
// as a missing algorithm.
func TestProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrFail(t, "needs root")
	}
	bs := builds(t)
	if len(bs) == 0 {
		skipOrFail(t, "no openssl binary available")
	}
	for _, b := range bs {
		t.Run(b.name, func(t *testing.T) {
			t.Logf("OpenSSL %s, expecting layout %q", b.version, b.layout)
			if b.layout == "" {
				skipOrFail(t, fmt.Sprintf("OpenSSL %s is not a version the probes support", b.version))
			}
			srv, port := startServer(t, b, t.TempDir())
			sel, _ := ParseSelector(fmt.Sprintf("pid:%d", srv.Process.Pid))
			m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			t.Logf("probe hit cost %v (calibrated=%v %v)", m.HitCost, m.Calibrated, m.CalibrationErr)
			if !m.Calibrated || m.HitCost <= 0 || m.HitCost > 5*time.Millisecond {
				t.Errorf("implausible calibration: %v", m.HitCost)
			}

			// The warm-up connection made by startServer predates the probes.
			if _, notices := m.Poll(time.Now()); len(notices) != 0 {
				t.Fatalf("notices: %v", notices)
			}
			if m.Probed() != 1 {
				t.Fatalf("%d processes probed, want 1", m.Probed())
			}

			const n = 3
			for i := 0; i < n; i++ {
				handshake(t, port, tls.X25519)
			}
			if b.mlkem {
				handshake(t, port, tls.X25519MLKEM768)
			}
			ops, notices := m.Poll(time.Now())
			if len(notices) != 0 {
				t.Errorf("notices: %v", notices)
			}
			for _, o := range ops {
				t.Logf("%-14s %-16s %-10s x%-3d mean %8.1fµs p50 %8.1fµs reliable=%v", o.Op, o.Algorithm, o.Quantum, o.Count, o.MeanMicros, o.P50Micros, o.LatencyReliable)
				if o.Algorithm == "unidentified" || strings.HasPrefix(o.Algorithm, "nid:") {
					t.Errorf("%s operation with algorithm %q: the layout assumption failed", o.Op, o.Algorithm)
				}
				if o.Layout != b.layout || o.Library != "openssl" || o.Workload.PID != 0 {
					t.Errorf("malformed record %+v", o)
				}
				// Symmetric setup is counted, not timed.
				if sym := o.Op == "cipher" || o.Op == "digest"; sym != o.Untimed || !sym && (o.MeanMicros <= 0 || len(o.Log2NS) == 0) {
					t.Errorf("malformed record %+v", o)
				}
			}
			// The server encrypts each session ticket it issues, two per
			// TLS 1.3 handshake, with AES-256-CBC.
			if o := findOp(ops, "cipher", "AES-256-CBC"); o == nil || o.Count < n || o.Sampled || o.Quantum != "symmetric-ok" {
				t.Errorf("session ticket encryption: %+v, want at least %d", o, n)
			}
			// One ECDHE per handshake on the server: one X25519 key
			// generation and one derivation, recorded once each despite the
			// nested calls OpenSSL makes.
			for _, want := range []struct{ op, alg string }{{"keygen", "X25519"}, {"key-agreement", "X25519"}} {
				o := findOp(ops, want.op, want.alg)
				if o == nil {
					t.Fatalf("no %s %s record", want.op, want.alg)
				}
				if o.Count != n || o.Quantum != "vulnerable" {
					t.Errorf("%s %s: count %d quantum %q, want %d vulnerable", want.op, want.alg, o.Count, o.Quantum, n)
				}
			}
			// The RSA certificate signs once per handshake.
			sign := findOp(ops, "sign", "RSA")
			wantSigns := uint64(n)
			if b.mlkem {
				wantSigns++
			}
			if sign == nil || sign.Count != wantSigns || sign.Quantum != "vulnerable" {
				t.Errorf("RSA signing: %+v, want %d", sign, wantSigns)
			}
			// OpenSSL 1.1 runs its KDF through the key-agreement entry point:
			// HKDF for TLS 1.3, TLS1-PRF before that.
			if b.layout == "1.1" && findOp(ops, "kdf", "HKDF") == nil && findOp(ops, "kdf", "TLS1-PRF") == nil {
				t.Errorf("OpenSSL 1.1 KDF calls were not separated from key agreement")
			}
			if b.mlkem {
				o := findOp(ops, "encapsulate", "X25519MLKEM768")
				if o == nil || o.Count != 1 || o.Quantum != "pq-hybrid" {
					t.Errorf("hybrid KEM: %+v, want exactly one outermost encapsulation", o)
				}
				// Its nested calls each hit probes, so its overhead estimate
				// must exceed that of a simple operation.
				if d := findOp(ops, "key-agreement", "X25519"); o != nil && d != nil && o.ProbeOverheadMicros < 2*d.ProbeOverheadMicros {
					t.Errorf("hybrid overhead %vµs vs plain %vµs: nested probe hits not accounted for", o.ProbeOverheadMicros, d.ProbeOverheadMicros)
				}
				if findOp(ops, "encapsulate", "ML-KEM-768") != nil {
					t.Error("the inner ML-KEM encapsulation was recorded separately")
				}
			}

			// A sampling window, with handshakes throughout: the record
			// keys, installed through EVP_CipherInit_ex, and the digests.
			m.procs[srv.Process.Pid].nextWindow = time.Time{}
			done := make(chan struct{})
			go func() {
				for {
					select {
					case <-done:
						return
					default:
					}
					if c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true}); err == nil {
						c.Close()
					}
				}
			}()
			ops, notices = m.Poll(time.Now())
			close(done)
			if len(notices) != 0 {
				t.Errorf("notices: %v", notices)
			}
			var aead, digest bool
			for _, o := range ops {
				if !o.Sampled {
					continue
				}
				t.Logf("sampled %-6s %-20s x%d", o.Op, o.Algorithm, o.Count)
				if o.Algorithm == "unidentified" || strings.HasPrefix(o.Algorithm, "nid:") || !o.Untimed || o.Quantum == "" {
					t.Errorf("sampled %s with algorithm %q, quantum %q: the layout assumption failed", o.Op, o.Algorithm, o.Quantum)
				}
				aead = aead || o.Op == "cipher" && (strings.HasSuffix(o.Algorithm, "-GCM") || o.Algorithm == "CHACHA20-POLY1305")
				digest = digest || o.Op == "digest" && (o.Algorithm == "SHA256" || o.Algorithm == "SHA384")
			}
			if !aead || !digest {
				t.Errorf("sampling window: record key setup seen %v, handshake digest seen %v", aead, digest)
			}
		})
	}
}

// TestExcludeAndLimit checks the two controls that matter once probing is on
// by default: leaving a workload out, and bounding how many processes are probed.
func TestExcludeAndLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bs := supported(t)
	a, _ := startServer(t, bs[0], t.TempDir())
	b, _ := startServer(t, bs[0], t.TempDir())
	selA, _ := ParseSelector(fmt.Sprintf("pid:%d", a.Process.Pid))
	selB, _ := ParseSelector(fmt.Sprintf("pid:%d", b.Process.Pid))

	m, err := Open(Options{Selectors: []Selector{selA, selB}, Exclude: []Selector{selA}, Budget: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, notices := m.Poll(time.Now()); len(notices) != 0 || m.Probed() != 1 || m.procs[b.Process.Pid] == nil {
		t.Errorf("exclude: probed %d, notices %v", m.Probed(), notices)
	}
	m.Close()

	m, err = Open(Options{Selectors: []Selector{selA, selB}, MaxProcesses: 1, Budget: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, notices := m.Poll(time.Now())
	if m.Probed() != 1 || len(notices) != 1 || !strings.Contains(notices[0], "limit") {
		t.Errorf("limit: probed %d, notices %v", m.Probed(), notices)
	}
	if _, notices := m.Poll(time.Now().Add(time.Second)); len(notices) != 0 {
		t.Errorf("the limit was reported twice: %v", notices)
	}
}

func TestBudget(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bs := supported(t)
	srv, port := startServer(t, bs[0], t.TempDir())
	sel, _ := ParseSelector(fmt.Sprintf("pid:%d", srv.Process.Pid))
	// A budget no real workload could meet.
	m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1e-9})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	now := time.Now()
	m.Poll(now)
	handshake(t, port, tls.X25519)
	m.Poll(now.Add(time.Second)) // first reading of the hit counter
	handshake(t, port, tls.X25519)
	// The symmetric probes go first, and the public-key ones still count.
	_, notices := m.Poll(now.Add(2 * time.Second))
	if len(notices) != 1 || !strings.Contains(notices[0], "symmetric cipher probes removed") || m.Probed() != 1 {
		t.Fatalf("notices %v, probed %d", notices, m.Probed())
	}
	handshake(t, port, tls.X25519)
	ops, notices := m.Poll(now.Add(3 * time.Second))
	if len(notices) != 1 || !strings.Contains(notices[0], "library probes removed") || m.Probed() != 0 {
		t.Fatalf("notices %v, probed %d", notices, m.Probed())
	}
	if o := findOp(ops, "keygen", "X25519"); o == nil || o.Count != 3 {
		t.Errorf("X25519 key generations: %+v, want 3", o)
	}
	// It must stay off, and the server must still work.
	handshake(t, port, tls.X25519)
	if _, notices := m.Poll(now.Add(4 * time.Second)); len(notices) != 0 || m.Probed() != 0 {
		t.Errorf("re-attached after removal: %v", notices)
	}
}

// TestUnsupportedLibrary checks that a process using a libcrypto the probes
// refuse is reported, once, rather than silently left out.
func TestUnsupportedLibrary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	proc := t.TempDir()
	for _, pid := range []string{"101", "102"} {
		dir := filepath.Join(proc, pid)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "comm"), []byte("future\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "maps"), []byte("7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /usr/lib/libcrypto.so.99\n"), 0o644)
		os.Symlink("/", filepath.Join(dir, "root"))
	}
	all, _ := ParseSelector("all")
	m, err := Open(Options{Selectors: []Selector{all}, Proc: proc})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, notices := m.Poll(time.Now())
	if len(notices) != 1 || !strings.Contains(notices[0], "/usr/lib/libcrypto.so.99 is not an OpenSSL version the probes support") || m.Probed() != 0 {
		t.Errorf("probed %d, notices %v", m.Probed(), notices)
	}
	if _, notices := m.Poll(time.Now().Add(2 * time.Minute)); len(notices) != 0 {
		t.Errorf("reported again: %v", notices)
	}
}
