package wire

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/quic"

	ikt "github.com/mikecb/ariadne/internal/decode/ikewire/ikewiretest"
	"github.com/mikecb/ariadne/internal/inventory"
)

// dribble splits every write into small TCP segments so handshake messages
// and record headers straddle packets, as they do on a real network.
type dribble struct {
	net.Conn
	n int
}

func (d dribble) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += d.n {
		if _, err := d.Conn.Write(p[off:min(off+d.n, len(p))]); err != nil {
			return off, err
		}
		time.Sleep(2 * time.Millisecond) // let each chunk leave as its own segment
	}
	return len(p), nil
}

// tlsExchange runs one TLS connection over loopback, sending appData each way
// after the handshake. chunk > 0 dribbles both sides' writes.
func tlsExchange(t *testing.T, ccfg, scfg *tls.Config, chunk int, appData string) (clientPort, serverPort int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	scfg.Certificates = []tls.Certificate{testCert(t)}
	ccfg.InsecureSkipVerify = true
	wrap := func(c net.Conn) net.Conn {
		if chunk > 0 {
			return dribble{c, chunk}
		}
		return c
	}
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		s := tls.Server(wrap(c), scfg)
		buf := make([]byte, len(appData))
		if _, err = io.ReadFull(s, buf); err == nil {
			_, err = s.Write([]byte(appData))
		}
		done <- err
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(wrap(raw), ccfg)
	if _, err := c.Write([]byte(appData)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, len(appData))); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return raw.LocalAddr().(*net.TCPAddr).Port, ln.Addr().(*net.TCPAddr).Port
}

// starttlsExchange speaks a few lines of an SMTP-like protocol in the clear
// and then upgrades the same connection to TLS, as STARTTLS does. The TLS
// hello is each side's 24th packet or so: well past the first few.
const lateRounds = 20

func starttlsExchange(t *testing.T, greeting, appData string) (serverPort int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	expect := func(c net.Conn, want string) error {
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != want {
			return fmt.Errorf("got %q, want %q", buf, want)
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		fmt.Fprint(c, greeting)
		if err := expect(c, "EHLO client.example\r\n"); err != nil {
			done <- err
			return
		}
		fmt.Fprint(c, "250-mail.example\r\n250 STARTTLS\r\n")
		for i := 0; i < lateRounds; i++ {
			if err := expect(c, "NOOP\r\n"); err != nil {
				done <- err
				return
			}
			fmt.Fprint(c, "250 OK\r\n")
		}
		if err := expect(c, "STARTTLS\r\n"); err != nil {
			done <- err
			return
		}
		fmt.Fprint(c, "220 go ahead\r\n")
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{testCert(t)}})
		buf := make([]byte, len(appData))
		if _, err = io.ReadFull(s, buf); err == nil {
			_, err = s.Write([]byte(appData))
		}
		done <- err
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	steps := []struct{ read, write string }{{greeting, "EHLO client.example\r\n"}, {"250-mail.example\r\n250 STARTTLS\r\n", "NOOP\r\n"}}
	for i := 1; i < lateRounds; i++ {
		steps = append(steps, struct{ read, write string }{"250 OK\r\n", "NOOP\r\n"})
	}
	steps = append(steps, struct{ read, write string }{"250 OK\r\n", "STARTTLS\r\n"}, struct{ read, write string }{"220 go ahead\r\n", ""})
	for _, st := range steps {
		if err := expect(c, st.read); err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(c, st.write)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.test", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if _, err := tc.Write([]byte(appData)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tc, make([]byte, len(appData))); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return ln.Addr().(*net.TCPAddr).Port
}

// quicExchange runs a real QUIC handshake over loopback.
func quicExchange(t *testing.T) (serverPort int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scfg := &quic.Config{TLSConfig: &tls.Config{Certificates: []tls.Certificate{testCert(t)}, NextProtos: []string{"test"}, MinVersion: tls.VersionTLS13}}
	srv, err := quic.Listen("udp", "127.0.0.1:0", scfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)
	go func() {
		if c, err := srv.Accept(ctx); err == nil {
			c.Wait(ctx)
		}
	}()
	ccfg := &quic.Config{TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "quic.test", NextProtos: []string{"test"},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}}
	cli, err := quic.Listen("udp", "127.0.0.1:0", ccfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close(ctx)
	conn, err := cli.Dial(ctx, "udp", srv.LocalAddr().String(), ccfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	return int(srv.LocalAddr().Port())
}

// ikeExchange sends a hand-built IKE_SA_INIT request and response between two
// UDP sockets. port must be 500 or 4500; on 4500 the NAT-traversal marker is
// added. It reports false if the port cannot be bound.
func ikeExchange(t *testing.T, port int, addKE uint16, ppk bool) bool {
	t.Helper()
	resp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Logf("cannot bind UDP port %d: %v", port, err)
		return false
	}
	defer resp.Close()
	init, err := net.DialUDP("udp", nil, resp.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer init.Close()

	wrap := func(m []byte) []byte {
		if port == 4500 {
			return append([]byte{0, 0, 0, 0}, m...)
		}
		return m
	}
	offered := [][]byte{ikt.Transform(false, 1, 20, 256), ikt.Transform(false, 2, 6, 0), ikt.Transform(addKE == 0, 4, 20, 0)}
	if addKE != 0 {
		offered = append(offered, ikt.Transform(true, 6, addKE, 0))
	}
	reqPayloads := []ikt.Payload{
		{Type: 33, Body: append(ikt.Proposal(false, 1, offered...), ikt.Proposal(true, 2,
			ikt.Transform(false, 1, 12, 128), ikt.Transform(false, 3, 12, 0), ikt.Transform(false, 2, 5, 0), ikt.Transform(true, 4, 14, 0))...)},
		ikt.KE(20, 96), {Type: 40, Body: make([]byte, 32)}}
	respPayloads := []ikt.Payload{{Type: 33, Body: ikt.Proposal(true, 1, offered...)}, ikt.KE(20, 96), {Type: 40, Body: make([]byte, 32)}}
	if ppk {
		use := ikt.Payload{Type: 41, Body: []byte{0, 0, 0x40, 0x33}}
		reqPayloads, respPayloads = append(reqPayloads, use), append(respPayloads, use)
		// And make these messages larger than one event carries, with
		// the proposals behind 6 KB of vendor ID.
		big := []ikt.Payload{{Type: 43, Body: make([]byte, 6000)}}
		reqPayloads, respPayloads = append(big, reqPayloads...), append(big, respPayloads...)
	}
	if _, err := init.Write(wrap(ikt.Message(false, reqPayloads...))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16384)
	resp.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, from, err := resp.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resp.WriteToUDP(wrap(ikt.Message(true, respPayloads...)), from); err != nil {
		t.Fatal(err)
	}
	init.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := init.Read(buf); err != nil {
		t.Fatal(err)
	}
	// ESP-in-UDP on the NAT-traversal port (no zero marker) must be ignored.
	if port == 4500 {
		init.Write(append([]byte{0xde, 0xad, 0xbe, 0xef}, make([]byte, 60)...))
	}
	return true
}

func sshExchange(t *testing.T) (serverPort int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(signer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := ln.Accept(); err == nil {
			if sc, _, _, err := ssh.NewServerConn(c, scfg); err == nil {
				sc.Close()
			}
		}
	}()
	cc, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	cc.Close()
	<-done
	return ln.Addr().(*net.TCPAddr).Port
}

// TestSource exercises the real BPF programs against real handshakes made by
// this process. It needs root and a cgroup v2 mount.
func TestSource(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// Both ways of finding a socket's process: whichever this kernel picks
	// by itself, and the connect/accept hooks used on kernels that cannot
	// ask for the running task from a packet program.
	t.Run("default", func(t *testing.T) { testSource(t, false) })
	t.Run("hook-attribution", func(t *testing.T) { testSource(t, true) })
}

func testSource(t *testing.T, forceHooks bool) {
	src, err := Open(Options{Idle: time.Second, ForceHookAttribution: forceHooks, Resolve: func(pid int, comm string) inventory.Workload {
		return inventory.Workload{PID: pid, Comm: comm}
	}})
	if err != nil {
		t.Fatalf("%+v", err)
	}
	defer src.Close()
	t.Logf("attribution: %s, unconnected UDP sockets: %v", src.Attribution, src.UDPAttribution)
	if forceHooks && src.Attribution == AttributionPacket {
		t.Fatal("hook attribution was requested but the direct method is in use")
	}
	// wantPID says whether a handshake in this role must carry our pid.
	wantPID := func(role string) bool {
		switch src.Attribution {
		case AttributionPacket, AttributionHooks:
			return true
		case AttributionClientOnly:
			return role == "client"
		}
		return false
	}
	if src.Attribution == AttributionNone {
		t.Error("no way to attribute sockets to processes on this kernel")
	}

	var mu sync.Mutex
	var got []inventory.Handshake
	raw := map[[2]uint64][]chunk{} // (cookie, dir) -> captured chunks
	protoOf := map[uint64]uint8{}
	portsOf := map[uint64][2]uint16{} // other tests on this host also make connections
	src.tap = func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		k := [2]uint64{e.Cookie, uint64(e.Dir)}
		protoOf[e.Cookie] = e.Proto
		portsOf[e.Cookie] = [2]uint16{e.Src.Port(), e.Dst.Port()}
		if len(e.Data) > 0 {
			raw[k] = append(raw[k], chunk{e.Seq, e.Data})
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- src.Run(ctx, func(h inventory.Handshake) {
			mu.Lock()
			got = append(got, h)
			mu.Unlock()
		})
	}()
	time.Sleep(100 * time.Millisecond)

	const secret = "ARIADNE-PLAINTEXT-MUST-NOT-BE-CAPTURED"
	app := strings.Repeat(secret, 20)

	// 1. TLS 1.3 with a PQ hybrid group, whole flights per write.
	_, pqPort := tlsExchange(t, &tls.Config{ServerName: "pq.test", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, &tls.Config{}, 0, app)
	// 2. TLS 1.3, dribbled in 97-byte segments.
	_, dribPort := tlsExchange(t, &tls.Config{ServerName: "dribble.test", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, &tls.Config{}, 97, app)
	// 3. TLS 1.2, dribbled in 7-byte segments so record headers straddle packets.
	_, oldPort := tlsExchange(t, &tls.Config{ServerName: "old.test", MaxVersion: tls.VersionTLS12}, &tls.Config{MaxVersion: tls.VersionTLS12}, 7, app)
	// 4. SSH.
	sshPort := sshExchange(t)
	// 6. TLS that starts after a cleartext exchange (STARTTLS).
	const greeting = "220 mail.example ESMTP GREETING-MUST-NOT-BE-CAPTURED\r\n"
	starttlsPort := starttlsExchange(t, greeting, app)
	// 7. QUIC, with a hybrid ClientHello that spans datagrams.
	quicPort := quicExchange(t)
	// 8. IKE: a hybrid negotiation on port 500, a classical one with a
	// pre-shared key on the NAT-traversal port.
	ike500 := ikeExchange(t, 500, 36, false)
	ike4500 := ikeExchange(t, 4500, 0, true)
	// 5. Plain HTTP, which must be ignored entirely.
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, secret) }))
	if resp, err := http.Get(hs.URL); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	httpPort := hs.Listener.Addr().(*net.TCPAddr).Port
	hs.Close()

	time.Sleep(1500 * time.Millisecond) // longer than Idle, so stragglers are swept
	cancel()
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	st, err := src.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st.Drops != 0 || st.Events == 0 {
		t.Errorf("stats %+v", st)
	}

	find := func(role string, port int) *inventory.Handshake {
		t.Helper()
		suffix := fmt.Sprintf(":%d", port)
		var found *inventory.Handshake
		for i, h := range got {
			addr := h.Remote
			if role == "server" {
				addr = h.Local
			}
			if h.Role == role && strings.HasSuffix(addr, suffix) {
				if found != nil {
					t.Errorf("more than one %s handshake for port %d", role, port)
				}
				found = &got[i]
			}
		}
		if found == nil {
			t.Fatalf("no %s handshake for port %d; got %d handshakes", role, port, len(got))
		}
		return found
	}

	for _, tc := range []struct {
		name          string
		port          int
		version, sni  string
		quantum       string
		offersPQ      bool
		wantCert      bool
		wantNoPartial bool
	}{
		{"pq", pqPort, "TLSv1.3", "pq.test", inventory.QuantumHybrid, true, false, true},
		{"dribbled", dribPort, "TLSv1.3", "dribble.test", inventory.QuantumHybrid, true, false, true},
		{"tls12-split-headers", oldPort, "TLSv1.2", "old.test", inventory.QuantumVulnerable, false, true, true},
	} {
		for _, role := range []string{"client", "server"} {
			h := find(role, tc.port)
			name := tc.name + "/" + role
			if h.Protocol != "tls" || h.TLS.Version != tc.version || h.TLS.SNI != tc.sni || h.KexQuantum != tc.quantum || h.ClientOffersPQ != tc.offersPQ {
				t.Errorf("%s: %+v tls %+v", name, h, h.TLS)
			}
			if wantPID(role) && h.Workload.PID != os.Getpid() {
				t.Errorf("%s: attributed to pid %d (%s), want %d", name, h.Workload.PID, h.Workload.Comm, os.Getpid())
			}
			if !wantPID(role) && h.Workload.PID != 0 {
				t.Errorf("%s: attributed to pid %d although no method covers this role", name, h.Workload.PID)
			}
			if tc.wantNoPartial && len(h.Partial) != 0 {
				t.Errorf("%s: partial %v", name, h.Partial)
			}
			if tc.wantCert && (h.TLS.ServerCert == nil || h.TLS.ServerCert.KeyAlg != "ECDSA" || h.TLS.Group == "") {
				t.Errorf("%s: cert %+v group %q", name, h.TLS.ServerCert, h.TLS.Group)
			}
			if h.TLS.HelloLatencyMS <= 0 || h.TLS.ClientHelloBytes == 0 {
				t.Errorf("%s: latency %v, ClientHello %d bytes", name, h.TLS.HelloLatencyMS, h.TLS.ClientHelloBytes)
			}
		}
	}
	for _, role := range []string{"client", "server"} {
		h := find(role, starttlsPort)
		if h.Protocol != "tls" || !h.TLS.Upgraded || h.TLS.Group != "X25519MLKEM768" || h.KexQuantum != inventory.QuantumHybrid || len(h.Partial) != 0 {
			t.Errorf("starttls/%s: %+v tls %+v", role, h, h.TLS)
		}
		if h.TLS.SNI != "mail.test" || (wantPID(role) && h.Workload.PID != os.Getpid()) {
			t.Errorf("starttls/%s: sni %q pid %d", role, h.TLS.SNI, h.Workload.PID)
		}

		h = find(role, quicPort)
		if h.Protocol != "quic" || h.TLS == nil || h.TLS.QUICVersion != "1" || h.TLS.Version != "TLSv1.3" ||
			h.TLS.Group != "X25519MLKEM768" || h.KexQuantum != inventory.QuantumHybrid || !h.ClientOffersPQ || len(h.Partial) != 0 {
			t.Errorf("quic/%s: %+v tls %+v", role, h, h.TLS)
		}
		if h.TLS != nil && (h.TLS.SNI != "quic.test" || h.TLS.CipherSuite == "" || h.TLS.ClientHelloBytes < 1200 || h.TLS.Upgraded) {
			t.Errorf("quic/%s: tls %+v", role, h.TLS)
		}
		if src.UDPAttribution && h.Workload.PID != os.Getpid() {
			t.Errorf("quic/%s: pid %d", role, h.Workload.PID)
		}

		if ike500 {
			h = find(role, 500)
			if h.Protocol != "ike" || h.IKE == nil || h.IKE.Version != "IKEv2" || h.IKE.Encr != "aes-gcm-16-256" || h.IKE.PRF != "hmac-sha2-384" ||
				h.IKE.KE != "ecp384" || !slices.Equal(h.IKE.AddKE, []string{"ml-kem-768"}) || h.KexQuantum != inventory.QuantumHybrid ||
				!h.ClientOffersPQ || h.IKE.PPK || len(h.Partial) != 0 {
				t.Errorf("ike500/%s: %+v ike %+v", role, h, h.IKE)
			}
			if h.IKE != nil && !slices.Equal(h.IKE.OfferedKE, []string{"ecp384", "modp2048"}) {
				t.Errorf("ike500/%s: offered %v", role, h.IKE.OfferedKE)
			}
			if src.UDPAttribution && h.Workload.PID != os.Getpid() {
				t.Errorf("ike500/%s: pid %d", role, h.Workload.PID)
			}
		}
		if ike4500 {
			h = find(role, 4500)
			if h.Protocol != "ike" || h.IKE == nil || h.IKE.KE != "ecp384" || len(h.IKE.AddKE) != 0 || !h.IKE.PPK ||
				h.KexQuantum != inventory.QuantumPSK || h.ClientOffersPQ {
				t.Errorf("ike4500/%s: %+v ike %+v", role, h, h.IKE)
			}
		}

		h = find(role, sshPort)
		if len(h.Partial) != 0 {
			t.Errorf("ssh/%s: a fully negotiated handshake is marked partial: %v", role, h.Partial)
		}
		if h.Protocol != "ssh" || h.SSH.Kex == "" || h.SSH.HostKey != "ssh-ed25519" || h.SSH.CipherC2S == "" ||
			!strings.HasPrefix(h.SSH.ClientBanner, "SSH-2.0-Go") || slices.Contains(h.Partial, "role-guessed") {
			t.Errorf("ssh/%s: %+v ssh %+v", role, h, h.SSH)
		}
		if wantPID(role) && h.Workload.PID != os.Getpid() {
			t.Errorf("ssh/%s: pid %d", role, h.Workload.PID)
		}
	}
	for _, h := range got {
		// The HTTP server's port is a TCP one: a UDP socket, such as the
		// QUIC server's, can have the same number.
		if h.Protocol == "quic" || h.Protocol == "ike" {
			continue
		}
		if strings.HasSuffix(h.Local, fmt.Sprintf(":%d", httpPort)) || strings.HasSuffix(h.Remote, fmt.Sprintf(":%d", httpPort)) {
			t.Errorf("plain HTTP produced a handshake: %+v", h)
		}
	}

	// Privacy: for TLS, the kernel must have copied handshake records only —
	// every captured byte belongs to a type-22 record — and nothing else.
	var tlsStreams int
	mine := map[uint16]bool{uint16(pqPort): true, uint16(dribPort): true, uint16(oldPort): true, uint16(sshPort): true, uint16(httpPort): true,
		uint16(starttlsPort): true, uint16(quicPort): true, 500: true, 4500: true}
	for k, cs := range raw {
		if p := portsOf[k[0]]; !mine[p[0]] && !mine[p[1]] {
			continue
		}
		data := reassemble(cs)
		for _, c := range cs {
			// Datagrams are not a stream; check each as it was copied.
			if strings.Contains(string(c.data), secret) || strings.Contains(string(c.data), "MUST-NOT-BE-CAPTURED") || strings.Contains(string(c.data), "EHLO") {
				t.Fatalf("cleartext captured on socket %x", k[0])
			}
		}
		switch protoOf[k[0]] {
		case ProtoTLS:
		case ProtoSSH:
			if len(data) > 3072 {
				t.Errorf("SSH capture of %d bytes exceeds the cap", len(data))
			}
			continue
		default:
			continue
		}
		tlsStreams++
		for off := 0; off < len(data); {
			if len(data)-off < 5 {
				t.Errorf("socket %x dir %d: capture ends inside a record header", k[0], k[1])
				break
			}
			if data[off] != 22 {
				t.Errorf("socket %x dir %d: captured a record of type %d", k[0], k[1], data[off])
				break
			}
			off += 5 + int(data[off+3])<<8 + int(data[off+4])
			if off > len(data) {
				t.Errorf("socket %x dir %d: capture ends inside a record", k[0], k[1])
			}
		}
	}
	if tlsStreams != 16 {
		t.Errorf("checked %d TLS stream directions, want 16", tlsStreams)
	}
}
