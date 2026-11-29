// Package quicwire recovers the TLS handshake from QUIC Initial packets.
//
// Initial packets are encrypted, but with keys derived from the connection ID
// the client put in its first packet (RFC 9001 section 5.2), so any observer
// can read them. That is by design: the protection is against accidental
// modification, not eavesdropping. Everything after the Initial packets uses
// real handshake keys and is out of reach.
package quicwire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
)

// Versions this package can read.
const (
	Version1 = 0x00000001
	Version2 = 0x6b3343cf
)

type versionParams struct {
	salt        []byte
	initialType byte // value of the two packet-type bits for an Initial packet
	key, iv, hp string
}

var versions = map[uint32]versionParams{
	Version1: {
		salt: []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
		key:  "quic key", iv: "quic iv", hp: "quic hp",
	},
	Version2: {
		salt:        []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9},
		initialType: 1,
		key:         "quicv2 key", iv: "quicv2 iv", hp: "quicv2 hp",
	},
}

// VersionName names a QUIC version.
func VersionName(v uint32) string {
	switch v {
	case Version1:
		return "1"
	case Version2:
		return "2"
	}
	return "unknown"
}

// Frame is one piece of the TLS handshake stream.
type Frame struct {
	Offset uint64
	Data   []byte
}

// Initial is a decrypted Initial packet.
type Initial struct {
	Version    uint32
	DCID, SCID []byte
	// FromClient says which side's keys opened the packet.
	FromClient bool
	Crypto     []Frame
}

var errShort = errors.New("quicwire: truncated packet")

// expandLabel is HKDF-Expand-Label from TLS 1.3 with an empty context.
func expandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

type keys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func initialKeys(v versionParams, dcid []byte, client bool) (keys, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, v.salt)
	if err != nil {
		return keys{}, err
	}
	label := "server in"
	if client {
		label = "client in"
	}
	secret := expandLabel(initial, label, 32)
	block, err := aes.NewCipher(expandLabel(secret, v.key, 16))
	if err != nil {
		return keys{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return keys{}, err
	}
	hp, err := aes.NewCipher(expandLabel(secret, v.hp, 16))
	if err != nil {
		return keys{}, err
	}
	return keys{aead, expandLabel(secret, v.iv, 12), hp}, nil
}

// varint reads a QUIC variable-length integer.
func varint(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n, true
}

// header is the cleartext part of a long-header packet.
type header struct {
	version    uint32
	dcid, scid []byte
	isInitial  bool
	pnOffset   int // offset of the protected packet number
	end        int // offset just past this packet
}

func parseHeader(b []byte) (header, error) {
	var h header
	if len(b) < 7 || b[0]&0x80 == 0 {
		return h, errShort // short header: not a handshake packet
	}
	h.version = binary.BigEndian.Uint32(b[1:5])
	v, known := versions[h.version]
	if !known {
		return h, errors.New("quicwire: unsupported version")
	}
	p := 5
	for _, id := range []*[]byte{&h.dcid, &h.scid} {
		if len(b) < p+1 || len(b) < p+1+int(b[p]) || b[p] > 20 {
			return h, errShort
		}
		*id = b[p+1 : p+1+int(b[p])]
		p += 1 + int(b[p])
	}
	typ := b[0] >> 4 & 3
	h.isInitial = typ == v.initialType
	if h.isInitial {
		n, l, ok := varint(b[p:])
		if !ok || uint64(len(b)-p-l) < n {
			return h, errShort
		}
		p += l + int(n) // token
	} else if typ == v.initialType^3 || (h.version == Version1 && typ == 3) {
		// Retry has no length field; nothing can follow it.
		return h, errors.New("quicwire: retry packet")
	}
	length, l, ok := varint(b[p:])
	if !ok || uint64(len(b)-p-l) < length {
		return h, errShort
	}
	h.pnOffset = p + l
	h.end = h.pnOffset + int(length)
	return h, nil
}

// open removes header protection and decrypts one Initial packet in place on
// a copy. It fails if k are not this packet's keys.
func open(pkt []byte, h header, k keys) ([]byte, error) {
	if h.end-h.pnOffset < 4+16 {
		return nil, errShort
	}
	b := append([]byte(nil), pkt[:h.end]...)
	var mask [16]byte
	k.hp.Encrypt(mask[:], b[h.pnOffset+4:h.pnOffset+20])
	b[0] ^= mask[0] & 0x0f
	pnLen := int(b[0]&3) + 1
	nonce := append([]byte(nil), k.iv...)
	for i := 0; i < pnLen; i++ {
		b[h.pnOffset+i] ^= mask[1+i]
		// Initial packet numbers are small, so the truncated number on the
		// wire is the whole number.
		nonce[len(nonce)-pnLen+i] ^= b[h.pnOffset+i]
	}
	hdrEnd := h.pnOffset + pnLen
	return k.aead.Open(nil, nonce, b[hdrEnd:], b[:hdrEnd])
}

// frames extracts CRYPTO frames from a decrypted Initial payload. Initial
// packets may otherwise only hold padding, pings, acknowledgements and a
// connection close.
func frames(p []byte) []Frame {
	var out []Frame
	for len(p) > 0 {
		typ := p[0]
		p = p[1:]
		switch typ {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			fields := 4
			var ranges uint64
			for i := 0; i < fields; i++ {
				v, n, ok := varint(p)
				if !ok {
					return out
				}
				if i == 2 {
					ranges = v
				}
				p = p[n:]
			}
			skip := 2 * ranges
			if typ == 0x03 {
				skip += 3 // ECN counts
			}
			for ; skip > 0; skip-- {
				_, n, ok := varint(p)
				if !ok {
					return out
				}
				p = p[n:]
			}
		case 0x06: // CRYPTO
			off, n1, ok1 := varint(p)
			if !ok1 {
				return out
			}
			length, n2, ok2 := varint(p[n1:])
			if !ok2 || uint64(len(p)-n1-n2) < length {
				return out
			}
			start := n1 + n2
			out = append(out, Frame{off, p[start : start+int(length)]})
			p = p[start+int(length):]
		default: // CONNECTION_CLOSE, or something that does not belong here
			return out
		}
	}
	return out
}

// Parse decrypts the Initial packets in one UDP datagram.
//
// A client's Initial is protected with keys derived from the destination
// connection ID in its own header. A server's Initial uses keys derived from
// the ID the client first chose, which is not in the server's packet, so the
// caller passes the IDs it has seen from the client on this connection.
// Packets that cannot be opened are skipped.
func Parse(datagram []byte, clientDCIDs [][]byte) []Initial {
	var out []Initial
	for len(datagram) > 0 {
		h, err := parseHeader(datagram)
		if err != nil {
			break // short-header packet, retry, or garbage: nothing more to read
		}
		if h.isInitial {
			v := versions[h.version]
			try := func(dcid []byte, client bool) bool {
				k, err := initialKeys(v, dcid, client)
				if err != nil {
					return false
				}
				plain, err := open(datagram, h, k)
				if err != nil {
					return false
				}
				out = append(out, Initial{Version: h.version, DCID: h.dcid, SCID: h.scid, FromClient: client, Crypto: frames(plain)})
				return true
			}
			if !try(h.dcid, true) {
				for _, id := range clientDCIDs {
					if try(id, false) {
						break
					}
				}
			}
		}
		datagram = datagram[h.end:]
	}
	return out
}

// Stream reassembles CRYPTO frames, which can arrive split, repeated and out
// of order across packets.
type Stream struct {
	frames []Frame
}

// Add records frames.
func (s *Stream) Add(fs []Frame) {
	for _, f := range fs {
		s.frames = append(s.frames, Frame{f.Offset, append([]byte(nil), f.Data...)})
	}
}

// Bytes returns the contiguous handshake data from offset zero.
func (s *Stream) Bytes() []byte {
	sort.SliceStable(s.frames, func(i, j int) bool { return s.frames[i].Offset < s.frames[j].Offset })
	var out []byte
	for _, f := range s.frames {
		have := uint64(len(out))
		if f.Offset > have {
			break // gap
		}
		if end := f.Offset + uint64(len(f.Data)); end > have {
			out = append(out, f.Data[have-f.Offset:]...)
		}
	}
	return out
}
