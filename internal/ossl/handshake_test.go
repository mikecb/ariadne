//go:debug tlsrsakex=1

package ossl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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

// The handshake tests run a TLS server from GnuTLS or NSS, probe it, and
// complete handshakes with it from Go. Only the server is probed: a client
// that starts, handshakes and exits is gone before probes can attach. The
// counts are lower bounds, as for BoringSSL: what a handshake needs,
// whatever else the library chooses to do.

// handshakes is how many of each kind are made.
const handshakes = 3

// serverCert writes a self-signed certificate and key for localhost, in
// PEM, and returns their paths.
func serverCert(t *testing.T, dir, kind string) (certFile, keyFile string) {
	t.Helper()
	var key any
	var pub any
	switch kind {
	case "ec":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, pub = k, &k.PublicKey
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key, pub = k, &k.PublicKey
	}
	// Each its own serial and subject: NSS refuses a second certificate
	// with the same issuer and serial, and files one with the subject of
	// another under that one's nickname.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "ariadne test " + kind}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, kind+".pem"), filepath.Join(dir, kind+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// clientConfigs are the handshakes made with each server, by the
// certificate it needs.
var clientConfigs = []struct {
	cert string
	cfg  func() *tls.Config
	// want is what the server does in these handshakes.
	want map[string]uint64
}{
	{"ec", func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	}, map[string]uint64{"keygen X25519": handshakes, "key-agreement X25519": handshakes}},
	{"ec", func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	}, map[string]uint64{"keygen EC-P-256": handshakes, "key-agreement ECDH-P-256": handshakes}},
	// RSA key transport.
	{"rsa", func() *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	}, map[string]uint64{"decrypt RSA": handshakes}},
}

// handshakeServer probes a server holding one kind of certificate through
// the handshakes that need it, and checks what it counted. ecSign is how
// its ECDSA signatures are reported.
func handshakeServer(t *testing.T, server *exec.Cmd, port int, cert, library, ecSign string) {
	t.Helper()
	var cfgs []*tls.Config
	want := map[string]uint64{}
	for _, c := range clientConfigs {
		if c.cert == cert {
			cfgs = append(cfgs, c.cfg())
			for k, n := range c.want {
				want[k] += n
			}
			if cert == "ec" {
				want[ecSign] += handshakes
			}
		}
	}
	atLeast(t, probeServer(t, server, port, cfgs), library, want)
}

// probeServer starts a server, waits for it to listen on port, probes it,
// makes the handshakes with it, and returns what the probes recorded.
func probeServer(t *testing.T, server *exec.Cmd, port int, cfgs []*tls.Config) []inventory.LibraryOp {
	t.Helper()
	var out strings.Builder
	server.Stdout, server.Stderr = &out, &out
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { server.Wait(); close(exited) }()
	defer func() {
		server.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("server output:\n%s", out.String())
		}
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		select {
		case <-exited:
			if strings.Contains(out.String(), "PR_Bind returned error -5980") {
				// selfserv listens on IPv6, and this host has none.
				skipOrFail(t, "selfserv cannot listen without IPv6")
			}
			t.Fatalf("server exited: %v", server.ProcessState)
		default:
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("server not listening: %v", err)
		}
	}

	sel, _ := ParseSelector(fmt.Sprintf("pid:%d", server.Process.Pid))
	m, err := Open(Options{Selectors: []Selector{sel}, Budget: 1})
	if err != nil {
		skipOrFail(t, err.Error())
	}
	defer m.Close()
	if _, notices := m.Poll(time.Now()); len(notices) != 0 || m.Probed() != 1 {
		t.Fatalf("probed %d, notices %v", m.Probed(), notices)
	}
	for _, cfg := range cfgs {
		cfg.InsecureSkipVerify, cfg.ServerName = true, "localhost"
		for i := 0; i < handshakes; i++ {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, cfg)
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			conn.Close()
		}
	}
	ops, _ := m.Poll(time.Now().Add(time.Second))
	return ops
}

// atLeast checks lower bounds on counts, and logs everything recorded.
func atLeast(t *testing.T, ops []inventory.LibraryOp, library string, want map[string]uint64) {
	t.Helper()
	got := map[string]uint64{}
	for _, o := range ops {
		got[o.Op+" "+o.Algorithm] += o.Count
		t.Logf("%-10s %-8s %-14s %-20s x%d", o.Library, o.Layout, o.Op, o.Algorithm, o.Count)
		if o.Library != library {
			t.Errorf("record from %s: %+v", o.Library, o)
		}
	}
	for k, n := range want {
		if got[k] < n {
			t.Errorf("%-30s counted %d, at least %d performed", k, got[k], n)
		}
	}
}

// TestGnuTLSHandshakes counts a GnuTLS server's side of TLS handshakes:
// its key shares and their agreements, its ECDSA signatures, and RSA key
// transport.
func TestGnuTLSHandshakes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("gnutls-serv"); err != nil {
		skipOrFail(t, "no gnutls-serv: install gnutls-bin")
	}
	dir := t.TempDir()
	for _, cert := range []string{"ec", "rsa"} {
		t.Run(cert, func(t *testing.T) {
			certFile, keyFile := serverCert(t, dir, cert)
			port := freePort(t)
			server := exec.Command("gnutls-serv", "--port", fmt.Sprint(port), "--x509certfile", certFile, "--x509keyfile", keyFile,
				"--priority", "NORMAL:+RSA")
			handshakeServer(t, server, port, cert, "nettle", "sign ECDSA-P-256")
		})
	}
}

// TestNSSHandshakes is TestGnuTLSHandshakes with NSS's selfserv.
func TestNSSHandshakes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"selfserv", "certutil", "pk12util", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			skipOrFail(t, "no "+tool+": install libnss3-tools and openssl")
		}
	}
	dir := t.TempDir()
	db := "sql:" + filepath.Join(dir, "db")
	os.Mkdir(filepath.Join(dir, "db"), 0o700)
	run := func(t *testing.T, name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	run(t, "certutil", "-N", "-d", db, "--empty-password")
	for _, cert := range []string{"ec", "rsa"} {
		t.Run(cert, func(t *testing.T) {
			// Into the database as PKCS #12, the form pk12util imports.
			certFile, keyFile := serverCert(t, dir, cert)
			p12 := filepath.Join(dir, cert+".p12")
			run(t, "openssl", "pkcs12", "-export", "-in", certFile, "-inkey", keyFile, "-name", cert, "-passout", "pass:", "-out", p12)
			run(t, "pk12util", "-i", p12, "-d", db, "-W", "")
			port := freePort(t)
			// -N: no session cache, -U 0: a new ECDHE key for each
			// handshake.
			server := exec.Command("selfserv", "-d", db, "-n", cert, "-p", fmt.Sprint(port), "-V", "tls1.2:tls1.3", "-N", "-U", "0")
			// A signature names no curve in NSS.
			handshakeServer(t, server, port, cert, "nss", "sign ECDSA")
		})
	}
}
