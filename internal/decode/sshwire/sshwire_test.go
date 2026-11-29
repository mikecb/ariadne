package sshwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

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

func (t *tap) bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.buf.Bytes())
}

// handshake runs a real SSH handshake with x/crypto/ssh and returns what each
// side sent, plus the algorithms the library says it negotiated.
func handshake(t *testing.T, kex []string) (c2s, s2c []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(signer)
	var st *tap
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		st = &tap{Conn: c}
		if sc, _, _, err := ssh.NewServerConn(st, scfg); err == nil {
			sc.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ct := &tap{Conn: c}
	ccfg := &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	ccfg.KeyExchanges = kex
	cc, _, _, err := ssh.NewClientConn(ct, "x", ccfg)
	if err != nil {
		t.Fatal(err)
	}
	cc.Close()
	<-done
	return ct.bytes(), st.bytes()
}

func TestNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name string
		kex  []string
		want string
		pq   bool
	}{
		{"pq", []string{"mlkem768x25519-sha256", "curve25519-sha256"}, "mlkem768x25519-sha256", true},
		{"classical", []string{"curve25519-sha256"}, "curve25519-sha256", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c2s, s2c := handshake(t, tc.kex)
			c, err := Parse(c2s)
			if err != nil {
				t.Fatal(err)
			}
			s, err := Parse(s2c)
			if err != nil {
				t.Fatal(err)
			}
			if !c.HasKexInit || !s.HasKexInit || c.Banner[:8] != "SSH-2.0-" || s.Banner[:8] != "SSH-2.0-" {
				t.Fatalf("client %+v server %+v", c, s)
			}
			if isC, known := c.IsClient(); !known || !isC {
				t.Errorf("client role markers not recognised in %v", c.Kex)
			}
			if isC, known := s.IsClient(); !known || isC {
				t.Errorf("server role markers not recognised in %v", s.Kex)
			}
			n := Negotiate(c, s)
			if n.Kex != tc.want || IsPQKex(n.Kex) != tc.pq {
				t.Errorf("kex %q, want %q", n.Kex, tc.want)
			}
			if n.HostKey != "ssh-ed25519" || n.CipherC2S == "" || n.MACC2S == "" {
				t.Errorf("negotiated %+v", n)
			}
		})
	}
}

func TestTruncated(t *testing.T) {
	c2s, _ := handshake(t, nil)
	if _, err := Parse([]byte("HTTP/1.1 200 OK\r\n")); err != ErrNotSSH {
		t.Errorf("want ErrNotSSH, got %v", err)
	}
	// Every prefix must parse without panicking and never claim a KEXINIT
	// it does not fully have.
	full, _ := Parse(c2s)
	for i := 4; i < len(c2s); i++ {
		h, err := Parse(c2s[:i])
		if err != nil {
			continue
		}
		if h.HasKexInit && len(h.Kex) != len(full.Kex) {
			t.Fatalf("prefix %d reported a partial KEXINIT", i)
		}
	}
}
