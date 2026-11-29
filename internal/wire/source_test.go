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
	t.Logf("attribution: %s", src.Attribution)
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
		h := find(role, sshPort)
		if h.Protocol != "ssh" || h.SSH.Kex == "" || h.SSH.HostKey != "ssh-ed25519" || h.SSH.CipherC2S == "" ||
			!strings.HasPrefix(h.SSH.ClientBanner, "SSH-2.0-Go") || slices.Contains(h.Partial, "role-guessed") {
			t.Errorf("ssh/%s: %+v ssh %+v", role, h, h.SSH)
		}
		if wantPID(role) && h.Workload.PID != os.Getpid() {
			t.Errorf("ssh/%s: pid %d", role, h.Workload.PID)
		}
	}
	for _, h := range got {
		if strings.HasSuffix(h.Local, fmt.Sprintf(":%d", httpPort)) || strings.HasSuffix(h.Remote, fmt.Sprintf(":%d", httpPort)) {
			t.Errorf("plain HTTP produced a handshake: %+v", h)
		}
	}

	// Privacy: for TLS, the kernel must have copied handshake records only —
	// every captured byte belongs to a type-22 record — and nothing else.
	var tlsStreams int
	mine := map[uint16]bool{uint16(pqPort): true, uint16(dribPort): true, uint16(oldPort): true, uint16(sshPort): true, uint16(httpPort): true}
	for k, cs := range raw {
		if p := portsOf[k[0]]; !mine[p[0]] && !mine[p[1]] {
			continue
		}
		data := reassemble(cs)
		if strings.Contains(string(data), secret) {
			t.Fatalf("plaintext captured on socket %x", k[0])
		}
		if protoOf[k[0]] != ProtoTLS {
			if len(data) > 3072 {
				t.Errorf("SSH capture of %d bytes exceeds the cap", len(data))
			}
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
	if tlsStreams != 12 {
		t.Errorf("checked %d TLS stream directions, want 12", tlsStreams)
	}
}
