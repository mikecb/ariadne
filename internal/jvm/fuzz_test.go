package jvm

import (
	"encoding/binary"
	"testing"
)

// FuzzParse feeds arbitrary bytes to the flight recording parser. The
// recording is written by the JVM being observed, a process the agent does
// not control, and read by the agent as root.
func FuzzParse(f *testing.F) {
	// The smallest header Parse will look inside: magic, major version 2,
	// chunk size, metadata offset and the compressed-integers flag.
	chunk := make([]byte, 96)
	copy(chunk, "FLR\x00")
	binary.BigEndian.PutUint16(chunk[4:], 2)
	binary.BigEndian.PutUint64(chunk[8:], uint64(len(chunk)))
	binary.BigEndian.PutUint64(chunk[24:], 80)
	binary.BigEndian.PutUint32(chunk[64:], 1)
	chunk[68], chunk[69] = 12, 0 // one 12-byte event of type 0
	f.Add(chunk, "jdk.TLSHandshake")
	f.Add(append(append([]byte{}, chunk...), chunk...), "jdk.X509Certificate")
	f.Add([]byte("FLR\x00"), "")
	f.Add([]byte{}, "jdk.TLSHandshake")
	f.Fuzz(func(t *testing.T, data []byte, eventType string) {
		Parse(data, eventType)
	})
}
