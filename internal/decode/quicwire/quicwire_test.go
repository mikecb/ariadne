package quicwire

import (
	"bytes"
	"context"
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

	"golang.org/x/net/quic"

	"github.com/mikecb/ariadne/internal/decode/tlswire"
)

func cert(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "quic.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"quic.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// relay forwards datagrams between a client and a server and records them.
type relay struct {
	mu       sync.Mutex
	toServer [][]byte
	toClient [][]byte
}

func (r *relay) run(t *testing.T, server net.Addr) net.Addr {
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	var client net.Addr
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			client = from
			r.toServer = append(r.toServer, bytes.Clone(buf[:n]))
			r.mu.Unlock()
			back.WriteTo(buf[:n], server)
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := back.ReadFrom(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			c := client
			r.toClient = append(r.toClient, bytes.Clone(buf[:n]))
			r.mu.Unlock()
			front.WriteTo(buf[:n], c)
		}
	}()
	return front.LocalAddr()
}

// handshake runs a real QUIC handshake through a recording relay.
func handshake(t *testing.T, curves []tls.CurveID) (toServer, toClient [][]byte) {
	t.Helper()
	scfg := &quic.Config{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert(t)}, NextProtos: []string{"test"}, MinVersion: tls.VersionTLS13}}
	srv, err := quic.Listen("udp", "127.0.0.1:0", scfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer srv.Close(ctx)
	go func() {
		if c, err := srv.Accept(ctx); err == nil {
			c.Wait(ctx)
		}
	}()
	var r relay
	addr := r.run(t, net.UDPAddrFromAddrPort(srv.LocalAddr()))

	ccfg := &quic.Config{TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "quic.test", NextProtos: []string{"test"},
		MinVersion: tls.VersionTLS13, CurvePreferences: curves}}
	cli, err := quic.Listen("udp", "127.0.0.1:0", ccfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close(ctx)
	conn, err := cli.Dial(ctx, "udp", addr.String(), ccfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.toServer), slices.Clone(r.toClient)
}

func TestRealHandshake(t *testing.T) {
	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
		group  uint16
		multi  bool // the ClientHello does not fit one datagram
	}{
		{"x25519", []tls.CurveID{tls.X25519}, 29, false},
		{"hybrid", []tls.CurveID{tls.X25519MLKEM768}, 0x11EC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toServer, toClient := handshake(t, tc.curves)
			var dcids [][]byte
			var client, server Stream
			clientPackets := 0
			for _, d := range toServer {
				for _, p := range Parse(d, nil) {
					if !p.FromClient || p.Version != Version1 {
						t.Fatalf("client packet misread: %+v", p)
					}
					clientPackets++
					if !slices.ContainsFunc(dcids, func(x []byte) bool { return bytes.Equal(x, p.DCID) }) {
						dcids = append(dcids, p.DCID)
					}
					client.Add(p.Crypto)
				}
			}
			if clientPackets == 0 {
				t.Fatal("no client Initial could be opened")
			}
			// Without the client's connection ID the server's packets stay shut.
			for _, d := range toClient {
				if len(Parse(d, nil)) != 0 {
					t.Fatal("a server Initial opened without the client's connection ID")
				}
				for _, p := range Parse(d, dcids) {
					if p.FromClient {
						t.Fatal("server packet reported as the client's")
					}
					server.Add(p.Crypto)
				}
			}

			cf := tlswire.ParseHandshake(client.Bytes())
			if len(cf.ClientHellos) != 1 {
				t.Fatalf("ClientHello not recovered from %d bytes in %d packets", len(client.Bytes()), clientPackets)
			}
			ch := cf.ClientHellos[0]
			if ch.ServerName != "quic.test" || !slices.Equal(ch.ALPN, []string{"test"}) || !slices.Contains(ch.Groups, tc.group) {
				t.Errorf("ClientHello: sni %q alpn %v groups %x", ch.ServerName, ch.ALPN, ch.Groups)
			}
			if tc.multi && clientPackets < 2 {
				t.Errorf("expected the hybrid ClientHello (%d bytes) to span packets, saw %d", ch.Size, clientPackets)
			}
			sf := tlswire.ParseHandshake(server.Bytes())
			if len(sf.ServerHellos) != 1 || sf.ServerHellos[0].Group != tc.group || sf.ServerHellos[0].Version != tlswire.VersionTLS13 {
				t.Fatalf("ServerHello: %+v", sf.ServerHellos)
			}
		})
	}
}

func TestStream(t *testing.T) {
	var s Stream
	s.Add([]Frame{{4, []byte("efgh")}, {0, []byte("abcd")}, {2, []byte("cdef")}, {20, []byte("zz")}, {0, []byte("ab")}})
	if got := string(s.Bytes()); got != "abcdefgh" {
		t.Errorf("got %q", got)
	}
	var empty Stream
	if len(empty.Bytes()) != 0 {
		t.Error("empty stream")
	}
}

func TestGarbage(t *testing.T) {
	toServer, _ := handshake(t, []tls.CurveID{tls.X25519})
	first := toServer[0]
	// Every truncation and a corrupted copy must be rejected without panicking.
	for i := 0; i < len(first); i++ {
		Parse(first[:i], nil)
	}
	if len(Parse(first, nil)) == 0 {
		t.Fatal("the unmodified packet did not open")
	}
	// Byte 100 is inside the first packet's ciphertext. (The middle of the
	// datagram need not be: a datagram can be padded after the packet.)
	bad := bytes.Clone(first)
	bad[100] ^= 0xff
	if len(Parse(bad, nil)) != 0 {
		t.Error("a corrupted packet was accepted")
	}
	if len(Parse([]byte{0x40, 1, 2, 3, 4, 5, 6, 7}, nil)) != 0 || len(Parse(nil, nil)) != 0 {
		t.Error("non-Initial input produced packets")
	}
	if v, n, ok := varint([]byte{0x7b, 0xbd}); !ok || n != 2 || v != 15293 {
		t.Errorf("varint: %d %d %v", v, n, ok)
	}
}
