package tlswire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// tap records everything written to a connection.
type tap struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *tap) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.buf.Write(p)
	t.mu.Unlock()
	return t.Conn.Write(p)
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ariadne.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"ariadne.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a real Go TLS handshake and returns the bytes each side sent.
func handshake(t *testing.T, client, server *tls.Config) (c2s, s2c []byte) {
	t.Helper()
	// Real loopback TCP: net.Pipe is unbuffered and deadlocks when both sides
	// write at once, which happens after a HelloRetryRequest.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ct, st := &tap{Conn: a}, &tap{Conn: b}
	server.Certificates = []tls.Certificate{selfSigned(t)}
	client.InsecureSkipVerify = true
	client.ServerName = "ariadne.test"
	done := make(chan error, 1)
	go func() {
		s := tls.Server(st, server)
		err := s.Handshake()
		if err == nil {
			_, err = s.Write([]byte("x"))
		}
		done <- err
	}()
	c := tls.Client(ct, client)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return ct.buf.Bytes(), st.buf.Bytes()
}

func parse(t *testing.T, b []byte) *Flight {
	t.Helper()
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestTLS13Hybrid(t *testing.T) {
	c2s, s2c := handshake(t,
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, NextProtos: []string{"h2"}},
		&tls.Config{NextProtos: []string{"h2"}})
	cf, sf := parse(t, c2s), parse(t, s2c)
	if len(cf.ClientHellos) != 1 || len(sf.ServerHellos) != 1 {
		t.Fatalf("got %d ClientHello, %d ServerHello", len(cf.ClientHellos), len(sf.ServerHellos))
	}
	ch, sh := cf.ClientHellos[0], sf.ServerHellos[0]
	if ch.ServerName != "ariadne.test" || !slices.Equal(ch.ALPN, []string{"h2"}) {
		t.Errorf("SNI %q ALPN %v", ch.ServerName, ch.ALPN)
	}
	if !slices.Contains(ch.Groups, 0x11EC) || !slices.Contains(ch.KeyShares, 0x11EC) {
		t.Errorf("client groups %x key shares %x: want X25519MLKEM768", ch.Groups, ch.KeyShares)
	}
	if !slices.Contains(ch.SupportedVersions, VersionTLS13) || len(ch.SignatureAlgs) == 0 {
		t.Errorf("versions %x sigalgs %x", ch.SupportedVersions, ch.SignatureAlgs)
	}
	if ch.Size < 1200 {
		t.Errorf("ClientHello size %d: expected an ML-KEM key share to exceed 1200 bytes", ch.Size)
	}
	if sh.Version != VersionTLS13 || sh.Group != 0x11EC || sh.HelloRetryRequest {
		t.Errorf("ServerHello %+v", sh)
	}
	if GroupName(sh.Group) != "X25519MLKEM768" || !IsPQGroup(sh.Group) {
		t.Errorf("group naming for %x", sh.Group)
	}
	if CipherSuiteName(sh.CipherSuite)[:4] != "TLS_" {
		t.Errorf("cipher suite %x", sh.CipherSuite)
	}
	if sf.Auth != nil {
		t.Errorf("TLS 1.3 server authentication must not be visible, got %+v", sf.Auth)
	}
}

func TestTLS13HelloRetry(t *testing.T) {
	// Client sends only an X25519 share; server insists on P-384.
	c2s, s2c := handshake(t,
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384}},
		&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}})
	cf, sf := parse(t, c2s), parse(t, s2c)
	if len(sf.ServerHellos) == 0 || !sf.ServerHellos[0].HelloRetryRequest || sf.ServerHellos[0].Group != 24 {
		t.Fatalf("want HelloRetryRequest for secp384r1, got %+v", sf.ServerHellos)
	}
	// The second ClientHello follows a ChangeCipherSpec record, where cleartext
	// parsing of this direction stops; the first one is what matters here.
	if len(cf.ClientHellos) == 0 || !slices.Equal(cf.ClientHellos[0].KeyShares, []uint16{29}) {
		t.Fatalf("ClientHellos %+v", cf.ClientHellos)
	}
}

func TestTLS12(t *testing.T) {
	_, s2c := handshake(t,
		&tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}},
		&tls.Config{MaxVersion: tls.VersionTLS12})
	sf := parse(t, s2c)
	if len(sf.ServerHellos) != 1 || sf.ServerHellos[0].Version != 0x0303 {
		t.Fatalf("ServerHellos %+v", sf.ServerHellos)
	}
	a := sf.Auth
	if a == nil || a.Leaf == nil {
		t.Fatal("TLS 1.2 server certificate should be visible")
	}
	if a.Leaf.PublicKeyAlgorithm != x509.ECDSA || a.Leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 || a.ChainLen != 1 {
		t.Errorf("leaf %v %v chain %d", a.Leaf.PublicKeyAlgorithm, a.Leaf.SignatureAlgorithm, a.ChainLen)
	}
	if a.KeyExchGroup != 23 || a.KeyExchSigAlg == 0 {
		t.Errorf("ServerKeyExchange group %d sigalg %x", a.KeyExchGroup, a.KeyExchSigAlg)
	}
}

func TestTruncatedAndGarbage(t *testing.T) {
	c2s, _ := handshake(t, &tls.Config{}, &tls.Config{})
	if _, err := Parse([]byte("GET / HTTP/1.1\r\n")); err != ErrNotTLS {
		t.Errorf("want ErrNotTLS, got %v", err)
	}
	// Every prefix must parse without panicking; short ones report truncation.
	for i := 0; i < len(c2s); i++ {
		f, err := Parse(c2s[:i])
		if err == nil && i < 100 && !f.Truncated {
			t.Fatalf("prefix %d not marked truncated", i)
		}
	}
	if !IsGREASE(0x0A0A) || !IsGREASE(0xFAFA) || IsGREASE(0x11EC) {
		t.Error("GREASE detection")
	}
}
