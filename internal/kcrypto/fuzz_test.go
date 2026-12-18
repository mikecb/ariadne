package kcrypto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// FuzzParseLUKS feeds arbitrary bytes to the LUKS header reader, which reads
// the first sectors of block devices. Whoever formatted a disk chose them.
func FuzzParseLUKS(f *testing.F) {
	v1 := make([]byte, 592)
	copy(v1, "LUKS\xba\xbe")
	binary.BigEndian.PutUint16(v1[6:], 1)
	copy(v1[8:], "aes")
	copy(v1[40:], "xts-plain64")
	copy(v1[72:], "sha256")
	binary.BigEndian.PutUint32(v1[108:], 64)
	f.Add(v1)

	meta := []byte(`{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"argon2id"},"area":{"encryption":"aes-xts-plain64"}}},"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}},"digests":{"0":{"type":"pbkdf2","hash":"sha256"}}}`)
	v2 := make([]byte, 4096+4096)
	copy(v2, "LUKS\xba\xbe")
	binary.BigEndian.PutUint16(v2[6:], 2)
	binary.BigEndian.PutUint64(v2[8:], uint64(len(v2)))
	copy(v2[4096:], meta)
	f.Add(v2)
	f.Add(meta)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if algs, err := ParseLUKS(bytes.NewReader(data)); err != nil && algs != nil {
			t.Fatalf("ParseLUKS returned %v with the error %v", algs, err)
		}
		parseLUKS2JSON(data)
	})
}
