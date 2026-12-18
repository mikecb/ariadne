package tlswire

import (
	"crypto/tls"
	"testing"
)

// FuzzParse feeds arbitrary bytes to the TLS decoder. The agent runs as root
// and reads these bytes off the network, so whoever is on the other end of a
// connection chooses them. Seeds are real handshakes. To search for new
// inputs: go test -run '^$' -fuzz FuzzParse -fuzztime 1m ./internal/decode/tlswire
func FuzzParse(f *testing.F) {
	for _, cfg := range []*tls.Config{
		{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, NextProtos: []string{"h2"}},
		{MaxVersion: tls.VersionTLS12},
	} {
		c2s, s2c := handshake(f, cfg, &tls.Config{NextProtos: []string{"h2"}})
		f.Add(c2s)
		f.Add(s2c)
	}
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, stream []byte) {
		flight, err := Parse(stream)
		if err != nil && flight != nil {
			t.Fatalf("Parse returned a flight with the error %v", err)
		}
		// The same bytes as a bare handshake stream, which is how QUIC
		// delivers them.
		ParseHandshake(stream)
	})
}
