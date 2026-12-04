// gosym sets up a known number of symmetric ciphers, then hashes for a while,
// so a test can compare what the probes counted with what happened. It
// follows the protocol of the C programs in ../sym: it says "ready" and waits
// for a line; sets the ciphers up and says "done"; told again, hashes for
// about three seconds and says "done"; then waits for its input to close.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/des"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"os"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var sink byte

func main() {
	in := bufio.NewReader(os.Stdin)
	cert := certificate()
	fmt.Println("ready")
	in.ReadString('\n')

	for i, n := range []int{16, 24, 32} {
		for j := 0; j <= i; j++ {
			must(aes.NewCipher(make([]byte, n)))
		}
	}
	must(des.NewCipher(make([]byte, 8)))
	for i := 0; i < 2; i++ {
		must(des.NewTripleDESCipher(make([]byte, 24)))
	}
	must(rc4.NewCipher(make([]byte, 16)))
	// Both ends key ChaCha20-Poly1305 once for each direction.
	handshake(cert)
	fmt.Println("done")
	in.ReadString('\n')

	data := []byte("message")
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		a, b, c, d := sha256.Sum256(data), sha256.Sum224(data), sha512.Sum512(data), sha512.Sum384(data)
		e, f := sha1.Sum(data), md5.Sum(data)
		sink ^= a[0] ^ b[0] ^ c[0] ^ d[0] ^ e[0] ^ f[0]
		for _, h := range []hash.Hash{sha256.New(), sha512.New512_256(), sha1.New(), md5.New()} {
			h.Write(data)
			sink ^= h.Sum(nil)[0]
			h.Reset()
		}
	}
	fmt.Println("done")
	io.Copy(io.Discard, in)
}

// certificate makes an Ed25519 certificate: signing with it uses no AES, as
// ECDSA's does before Go 1.24.
func certificate() tls.Certificate {
	pub, priv := must2(ed25519.GenerateKey(rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gosym"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// handshake runs one TLS 1.2 connection with ChaCha20-Poly1305, without
// session tickets, which are encrypted with AES.
func handshake(cert tls.Certificate) {
	suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305}
	a, b := net.Pipe()
	done := make(chan error)
	go func() {
		s := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
			CipherSuites: suites, SessionTicketsDisabled: true})
		buf := make([]byte, 1)
		_, err := io.ReadFull(s, buf)
		if err == nil {
			_, err = s.Write(buf)
		}
		done <- err
	}()
	c := tls.Client(b, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: suites})
	must(c.Write([]byte{1}))
	must(io.ReadFull(c, make([]byte, 1)))
	if err := <-done; err != nil {
		panic(err)
	}
	c.Close()
	a.Close()
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}
