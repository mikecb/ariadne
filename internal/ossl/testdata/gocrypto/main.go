// gocrypto performs a known number of each public-key operation, so a test
// can compare what the probes counted with what happened. It waits for a line
// on standard input before starting, and for another before exiting.
package main

import (
	"bufio"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"os"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// Each operation below runs this many times, except RSA key generation.
const n = 3

func main() {
	in := bufio.NewReader(os.Stdin)
	fmt.Println("ready")
	in.ReadString('\n')

	digest := sha256.Sum256([]byte("message"))
	for i := 0; i < n; i++ {
		for _, c := range []ecdh.Curve{ecdh.X25519(), ecdh.P256(), ecdh.P384(), ecdh.P521()} {
			a := must(c.GenerateKey(rand.Reader))
			must(a.ECDH(a.PublicKey()))
		}
		for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
			k := must(ecdsa.GenerateKey(c, rand.Reader))
			sig := must(ecdsa.SignASN1(rand.Reader, k, digest[:]))
			if !ecdsa.VerifyASN1(&k.PublicKey, digest[:], sig) {
				panic("ecdsa")
			}
		}
		pub, priv := must2(ed25519.GenerateKey(rand.Reader))
		if !ed25519.Verify(pub, []byte("m"), ed25519.Sign(priv, []byte("m"))) {
			panic("ed25519")
		}
	}
	rk := must(rsa.GenerateKey(rand.Reader, 2048))
	for i := 0; i < n; i++ {
		s := must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:]))
		check(rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, digest[:], s))
		s = must(rsa.SignPSS(rand.Reader, rk, crypto.SHA256, digest[:], nil))
		check(rsa.VerifyPSS(&rk.PublicKey, crypto.SHA256, digest[:], s, nil))
		ct := must(rsa.EncryptOAEP(sha256.New(), rand.Reader, &rk.PublicKey, []byte("m"), nil))
		must(rsa.DecryptOAEP(sha256.New(), rand.Reader, rk, ct, nil))
		ct = must(rsa.EncryptPKCS1v15(rand.Reader, &rk.PublicKey, []byte("m")))
		must(rsa.DecryptPKCS1v15(rand.Reader, rk, ct))
	}
	postQuantum()

	fmt.Println("done")
	in.ReadString('\n')
}

func must2[A, B any](a A, b B, err error) (A, B) {
	check(err)
	return a, b
}
