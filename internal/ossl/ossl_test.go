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
	layout            string
	mlkem             bool
}

// builds returns the system OpenSSL plus any found under $ARIADNE_OPENSSL_DIR
// (as <dir>/<version>/{bin,lib}, the layout spike/run-openssl.sh uses).
func builds() []build {
	var out []build
	if p, err := exec.LookPath("openssl"); err == nil {
		out = append(out, build{name: "system", bin: p, layout: "3"})
	}
	if dir := os.Getenv("ARIADNE_OPENSSL_DIR"); dir != "" {
		for _, b := range []build{{name: "1.1.1", layout: "1.1"}, {name: "3.5", layout: "3", mlkem: true}} {
			b.bin, b.libdir = filepath.Join(dir, b.name, "bin/openssl"), filepath.Join(dir, b.name, "lib")
			if _, err := os.Stat(b.bin); err == nil {
				out = append(out, b)
			}
		}
	}
	return out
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

func handshake(t *testing.T, port int, curves ...tls.CurveID) {
	t.Helper()
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, CurvePreferences: curves})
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
		t.Skip("needs root")
	}
	bs := builds()
	if len(bs) == 0 {
		t.Skip("no openssl binary available")
	}
	for _, b := range bs {
		t.Run(b.name, func(t *testing.T) {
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
				if o.Layout != b.layout || o.Library != "openssl" || o.Workload.PID != 0 || o.MeanMicros <= 0 || len(o.Log2NS) == 0 {
					t.Errorf("malformed record %+v", o)
				}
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
			if findOp(ops, "kdf", "HKDF") == nil && findOp(ops, "kdf", "TLS13-KDF") == nil && b.layout == "1.1" {
				t.Errorf("OpenSSL 1.1 HKDF calls were not separated from key agreement")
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
		})
	}
}

func TestBudget(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bs := builds()
	if len(bs) == 0 {
		t.Skip("no openssl binary available")
	}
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
	_, notices := m.Poll(now.Add(2 * time.Second))
	if len(notices) != 1 || !strings.Contains(notices[0], "removed") || m.Probed() != 0 {
		t.Fatalf("notices %v, probed %d", notices, m.Probed())
	}
	// It must stay off, and the server must still work.
	handshake(t, port, tls.X25519)
	if _, notices := m.Poll(now.Add(3 * time.Second)); len(notices) != 0 || m.Probed() != 0 {
		t.Errorf("re-attached after removal: %v", notices)
	}
}
