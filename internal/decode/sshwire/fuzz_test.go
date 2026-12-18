package sshwire

import "testing"

// FuzzParse feeds arbitrary bytes to the SSH decoder, as either side of a
// connection could send them, and negotiates between whatever two hellos come
// out. Seeds are real handshakes.
func FuzzParse(f *testing.F) {
	c2s, s2c := handshake(f, nil)
	f.Add(c2s, s2c)
	f.Add(s2c, c2s)
	f.Add([]byte("SSH-2.0-x\r\n"), []byte("SSH-1.99-y\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\n"), []byte{})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		client, errA := Parse(a)
		server, errB := Parse(b)
		if (errA != nil && client != nil) || (errB != nil && server != nil) {
			t.Fatalf("Parse returned a hello with an error: %v, %v", errA, errB)
		}
		if client != nil && server != nil {
			client.IsClient()
			Negotiate(client, server)
			Negotiate(server, client)
		}
	})
}
