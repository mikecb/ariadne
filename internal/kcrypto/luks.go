package kcrypto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sort"

	"github.com/mikecb/ariadne/internal/inventory"
)

var luksMagic = []byte("LUKS\xba\xbe")

// ParseLUKS reads the cipher, key size and key-derivation function from a
// LUKS1 or LUKS2 header. Headers hold no usable key material: keyslots are
// themselves encrypted, and their contents are not read here.
func ParseLUKS(r io.Reader) ([]inventory.KernelAlg, error) {
	hdr := make([]byte, 4096)
	if _, err := io.ReadFull(r, hdr[:592]); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:6], luksMagic) {
		return nil, errors.New("not a LUKS header")
	}
	switch v := binary.BigEndian.Uint16(hdr[6:8]); v {
	case 1:
		cipher := cstr(hdr[8:40]) + "-" + cstr(hdr[40:72])
		hash := cstr(hdr[72:104])
		bits := int(binary.BigEndian.Uint32(hdr[108:112])) * 8
		return []inventory.KernelAlg{
			{Use: "cipher", Name: cipher, KeyBits: bits},
			{Use: "kdf", Name: "pbkdf2-" + hash},
		}, nil
	case 2:
		if _, err := io.ReadFull(r, hdr[592:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint64(hdr[8:16])
		if size <= 4096 || size > 4<<20 {
			return nil, errors.New("implausible LUKS2 header size")
		}
		area := make([]byte, size-4096)
		if _, err := io.ReadFull(r, area); err != nil {
			return nil, err
		}
		return parseLUKS2JSON(bytes.TrimRight(area, "\x00"))
	default:
		return nil, errors.New("unsupported LUKS version")
	}
}

func parseLUKS2JSON(b []byte) ([]inventory.KernelAlg, error) {
	var meta struct {
		Keyslots map[string]struct {
			KeySize int `json:"key_size"`
			KDF     struct {
				Type string `json:"type"`
				Hash string `json:"hash"`
			} `json:"kdf"`
		} `json:"keyslots"`
		Segments map[string]struct {
			Type       string `json:"type"`
			Encryption string `json:"encryption"`
		} `json:"segments"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return nil, err
	}
	var out []inventory.KernelAlg
	keyBits := 0
	kdfs := map[string]bool{}
	for _, k := range meta.Keyslots {
		keyBits = max(keyBits, k.KeySize*8)
		name := k.KDF.Type
		if name == "pbkdf2" && k.KDF.Hash != "" {
			name += "-" + k.KDF.Hash
		}
		if name != "" {
			kdfs[name] = true
		}
	}
	for _, id := range sortedKeys(meta.Segments) {
		if s := meta.Segments[id]; s.Type == "crypt" {
			out = append(out, inventory.KernelAlg{Use: "cipher", Name: s.Encryption, KeyBits: keyBits})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no crypt segment in LUKS2 header")
	}
	for _, k := range sortedKeys(kdfs) {
		out = append(out, inventory.KernelAlg{Use: "kdf", Name: k})
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
