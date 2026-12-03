// Package interop holds capture tests against third-party protocol
// implementations. It is a module of its own so that those implementations
// are not dependencies of the agent.
package interop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/wire"
)

func testCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ariadne.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// capture runs the wire source while fn runs, and returns what it reported.
func capture(t *testing.T, fn func()) []inventory.Handshake {
	t.Helper()
	src, err := wire.Open(wire.Options{Idle: time.Second, Resolve: func(pid int, comm string) inventory.Workload {
		return inventory.Workload{PID: pid, Comm: comm}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	var mu sync.Mutex
	var got []inventory.Handshake
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- src.Run(ctx, func(h inventory.Handshake) {
			mu.Lock()
			got = append(got, h)
			mu.Unlock()
		})
	}()
	time.Sleep(200 * time.Millisecond)
	fn()
	time.Sleep(1500 * time.Millisecond) // past the idle time, so partial handshakes are reported too
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	return got
}

// retryCounter counts the Retry packets a server sends, so the test knows
// the Retry it asked for really happened.
type retryCounter struct {
	net.PacketConn
	version quic.Version
	retries atomic.Int32
}

func (c *retryCounter) WriteTo(p []byte, addr net.Addr) (int, error) {
	// Long header; the Retry type is 0b11 in version 1 and 0b00 in version 2.
	retryType := byte(0x30)
	if c.version == quic.Version2 {
		retryType = 0x00
	}
	if len(p) > 0 && p[0]&0x80 != 0 && p[0]&0x30 == retryType {
		c.retries.Add(1)
	}
	return c.PacketConn.WriteTo(p, addr)
}

// quicGoExchange runs one quic-go handshake over loopback and returns the
// server's port. With retry, the server answers the first Initial with a
// Retry packet, and the client starts again with a new connection ID.
func quicGoExchange(t *testing.T, version quic.Version, retry bool) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	counter := &retryCounter{PacketConn: pc, version: version}
	tr := &quic.Transport{Conn: counter, VerifySourceAddress: func(net.Addr) bool { return retry }}
	defer tr.Close()
	conf := &quic.Config{Versions: []quic.Version{version}}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{testCert(t)}, NextProtos: []string{"test"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		if c, err := ln.Accept(ctx); err == nil {
			<-c.Context().Done()
		}
	}()
	c, err := quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "quic-go.test",
		NextProtos: []string{"test"}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ConnectionState().Version; got != version {
		t.Fatalf("negotiated QUIC version %v, want %v", got, version)
	}
	c.CloseWithError(0, "")
	<-accepted
	if n := counter.retries.Load(); (n > 0) != retry {
		t.Fatalf("server sent %d Retry packets, retry=%v", n, retry)
	}
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// TestQUICGo checks QUIC capture against quic-go: versions 1 and 2, each with
// and without a Retry. The agent's own tests use golang.org/x/net/quic, which
// speaks version 1 only and never sends a Retry.
func TestQUICGo(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	type tc struct {
		name    string
		version quic.Version
		retry   bool
	}
	cases := []tc{{"v1", quic.Version1, false}, {"v1-retry", quic.Version1, true}, {"v2", quic.Version2, false}, {"v2-retry", quic.Version2, true}}
	ports := map[string]int{}
	got := capture(t, func() {
		for _, c := range cases {
			ports[c.name] = quicGoExchange(t, c.version, c.retry)
		}
	})
	for _, c := range cases {
		want := "1"
		if c.version == quic.Version2 {
			want = "2"
		}
		for _, role := range []string{"client", "server"} {
			var hs []inventory.Handshake
			for _, h := range got {
				if h.Protocol == "quic" && h.Role == role && (portOf(h.Local) == ports[c.name] || portOf(h.Remote) == ports[c.name]) {
					hs = append(hs, h)
				}
			}
			if len(hs) != 1 {
				t.Errorf("%s/%s: %d handshakes reported, want 1: %+v", c.name, role, len(hs), hs)
				continue
			}
			h := hs[0]
			if h.TLS == nil || h.TLS.QUICVersion != want || h.TLS.Version != "TLSv1.3" || h.TLS.Group != "X25519MLKEM768" ||
				h.KexQuantum != inventory.QuantumHybrid || h.TLS.SNI != "quic-go.test" || h.TLS.CipherSuite == "" || len(h.Partial) != 0 {
				t.Errorf("%s/%s: %+v tls %+v", c.name, role, h, h.TLS)
			}
			if h.Workload.PID != os.Getpid() {
				t.Errorf("%s/%s: pid %d, want ours", c.name, role, h.Workload.PID)
			}
		}
	}
}

func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	var n int
	for _, c := range p {
		n = n*10 + int(c-'0')
	}
	return n
}
