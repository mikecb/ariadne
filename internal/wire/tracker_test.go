package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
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

type recorder struct {
	net.Conn
	out *[]byte
}

func (r recorder) Write(p []byte) (int, error) {
	*r.out = append(*r.out, p...)
	return r.Conn.Write(p)
}

// record runs a Go TLS handshake over loopback and returns each side's bytes.
func record(t *testing.T, ccfg, scfg *tls.Config) (c2s, s2c []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	scfg.Certificates = []tls.Certificate{testCert(t)}
	ccfg.InsecureSkipVerify, ccfg.ServerName = true, "ariadne.test"
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		s := tls.Server(recorder{c, &s2c}, scfg)
		if err = s.Handshake(); err == nil {
			_, err = s.Write([]byte("x"))
		}
		done <- err
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(recorder{raw, &c2s}, ccfg)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.Read(make([]byte, 1))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return c2s, s2c
}

// firstRecord returns the first TLS record of a stream: the ClientHello or
// ServerHello, which is where the kernel side stops in TLS 1.3.
func firstRecord(b []byte) []byte {
	return b[:5+int(b[3])<<8+int(b[4])]
}

// segments cuts b into events of at most n bytes for one direction.
func segments(cookie uint64, dir uint8, b []byte, n int, src, dst netip.AddrPort) []Event {
	var out []Event
	seq := uint32(4_294_967_000) // wraps during the stream
	for off := 0; off < len(b); off += n {
		end := min(off+n, len(b))
		e := Event{Cookie: cookie, Dir: dir, Proto: ProtoTLS, Seq: seq + uint32(off), Src: src, Dst: dst,
			Data: b[off:end], MonoNS: uint64(1000 + off)}
		if dir == DirEgress {
			e.PID, e.Comm = 42, "client"
		}
		if end == len(b) {
			e.Flags = FlagLast
		}
		out = append(out, e)
	}
	return out
}

func TestTrackerReassembly(t *testing.T) {
	c2s, s2c := record(t,
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, &tls.Config{})
	cl, sv := netip.MustParseAddrPort("10.0.0.1:50000"), netip.MustParseAddrPort("10.0.0.2:443")
	eg := segments(7, DirEgress, firstRecord(c2s), 500, cl, sv) // ClientHello in 3+ segments
	in := segments(7, DirIngress, firstRecord(s2c), 400, sv, cl)

	// Deliver out of order, with a retransmission, and interleaved.
	if len(eg) < 3 || len(in) < 3 {
		t.Fatalf("want 3+ segments each way, got %d and %d", len(eg), len(in))
	}
	evs := []Event{eg[1], in[0], eg[0], eg[0], in[2], eg[2], in[1]}
	evs = append(append(evs, eg[3:]...), in[3:]...)
	var got []inventory.Handshake
	tr := &Tracker{Idle: time.Second, Emit: func(h inventory.Handshake) { got = append(got, h) },
		Resolve: func(pid int, comm string) inventory.Workload { return inventory.Workload{PID: pid, Comm: comm} }}
	now := time.Now()
	for _, e := range evs {
		tr.Handle(e, now)
	}
	if len(got) != 1 {
		t.Fatalf("got %d handshakes, want 1 as soon as both directions finished", len(got))
	}
	h := got[0]
	if h.Role != "client" || h.Local != cl.String() || h.Remote != sv.String() || h.Workload.PID != 42 {
		t.Errorf("identity: %+v", h)
	}
	if h.TLS.Group != "X25519MLKEM768" || h.KexQuantum != inventory.QuantumHybrid || !h.ClientOffersPQ {
		t.Errorf("kex: %+v %+v", h, h.TLS)
	}
	if h.TLS.Version != "TLSv1.3" || h.TLS.SNI != "ariadne.test" || h.TLS.ClientHelloBytes < 1200 || len(h.Partial) != 0 {
		t.Errorf("tls: %+v partial %v", h.TLS, h.Partial)
	}
	// Late events for a finished socket must not produce a second record.
	tr.Handle(eg[0], now)
	tr.Sweep(now.Add(time.Hour), true)
	if len(got) != 1 {
		t.Errorf("late event produced another handshake")
	}
}

func TestTrackerServerRoleAndTLS12(t *testing.T) {
	c2s, s2c := record(t, &tls.Config{MaxVersion: tls.VersionTLS12}, &tls.Config{MaxVersion: tls.VersionTLS12})
	cl, sv := netip.MustParseAddrPort("[2001:db8::1]:50000"), netip.MustParseAddrPort("[2001:db8::2]:8443")
	var got []inventory.Handshake
	tr := &Tracker{Idle: time.Second, Emit: func(h inventory.Handshake) { got = append(got, h) },
		Resolve: func(pid int, comm string) inventory.Workload { return inventory.Workload{PID: pid} }}
	now := time.Now()
	// The server's socket: ClientHello arrives, ServerHello flight leaves.
	for _, e := range slices.Concat(segments(9, DirIngress, c2s, 4096, cl, sv), segments(9, DirEgress, s2c, 1400, sv, cl)) {
		tr.Handle(e, now)
	}
	if len(got) != 1 {
		t.Fatalf("got %d handshakes", len(got))
	}
	h := got[0]
	if h.Role != "server" || h.Local != sv.String() || h.KexQuantum != inventory.QuantumVulnerable || h.ClientOffersPQ {
		t.Errorf("%+v", h)
	}
	c := h.TLS.ServerCert
	if h.TLS.Version != "TLSv1.2" || h.TLS.Group == "" || c == nil || c.KeyAlg != "ECDSA" || c.KeyBits != 256 || h.TLS.KexSigAlg == "" {
		t.Errorf("tls %+v cert %+v", h.TLS, c)
	}
}

func TestTrackerIdleAndPartial(t *testing.T) {
	c2s, _ := record(t, &tls.Config{}, &tls.Config{})
	cl, sv := netip.MustParseAddrPort("10.0.0.1:50000"), netip.MustParseAddrPort("10.0.0.2:443")
	var got []inventory.Handshake
	tr := &Tracker{Idle: 2 * time.Second, Emit: func(h inventory.Handshake) { got = append(got, h) },
		Resolve: func(int, string) inventory.Workload { return inventory.Workload{} }}
	now := time.Now()
	evs := segments(1, DirEgress, firstRecord(c2s), 4096, cl, sv)
	tr.Handle(evs[0], now)
	tr.Sweep(now.Add(time.Second), false)
	if len(got) != 0 {
		t.Fatal("reported before the idle timeout")
	}
	tr.Sweep(now.Add(3*time.Second), false)
	if len(got) != 1 {
		t.Fatal("not reported after the idle timeout")
	}
	h := got[0]
	if h.Role != "client" || h.KexQuantum != inventory.QuantumUnknown || !slices.Contains(h.Partial, "no-server-hello") {
		t.Errorf("%+v", h)
	}
	// A socket that never produced a parseable hello is dropped silently.
	tr.Handle(Event{Cookie: 2, Dir: DirEgress, Proto: ProtoTLS, Data: []byte{22, 3, 1}, Src: cl, Dst: sv}, now)
	tr.Sweep(now, true)
	if len(got) != 1 {
		t.Errorf("garbage produced a handshake")
	}
}
