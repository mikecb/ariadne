// Package ikewire reads the cleartext first exchange of IKE, the protocol
// that negotiates IPsec keys. In IKEv2 that exchange (IKE_SA_INIT) carries
// the cryptographic proposals and the chosen key-exchange methods, including
// the additional post-quantum exchanges of RFC 9370. Everything after it is
// encrypted, so IKEv2 authentication methods are not visible. IKEv1 phase 1
// negotiates the authentication method in the clear along with the rest.
package ikewire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrNotIKE is returned for data that is not an IKE message this package reads.
var ErrNotIKE = errors.New("ikewire: not an IKE handshake message")

const (
	payloadSA     = 33
	payloadKE     = 34
	payloadNotify = 41

	exchangeSAInit = 34

	transformEncr  = 1
	transformPRF   = 2
	transformInteg = 3
	transformKE    = 4
	// Types 6 to 12 are the additional key exchanges of RFC 9370.
	transformAddKEFirst = 6
	transformAddKELast  = 12

	attrKeyLength = 14

	notifyUsePPK = 16435 // RFC 8784: a post-quantum pre-shared key is in use
)

// Proposal is one offered or selected combination of algorithms.
type Proposal struct {
	Encr, PRF, Integ []string
	KE               []uint16 // key-exchange methods ("Diffie-Hellman groups")
	AddKE            []uint16 // additional key exchanges, in slot order
	// Auth is the authentication method, which only IKEv1 negotiates here.
	Auth []string
}

// Message is a parsed IKE_SA_INIT, or an IKEv1 phase 1 message.
type Message struct {
	Version      string // "IKEv2" or "IKEv1"
	InitiatorSPI [8]byte
	Response     bool
	// Mode is "main" or "aggressive" for IKEv1, and empty for IKEv2.
	Mode string
	// Proposals is empty for a message that carries no SA payload: the
	// later messages of IKEv1 main mode, or an IKEv2 response that only
	// asks the initiator to try again (another group, or a cookie).
	Proposals []Proposal
	// KEGroup is the method of the key-exchange payload actually sent.
	KEGroup uint16
	// UsePPK reports that the sender signalled a post-quantum pre-shared key.
	UsePPK bool
}

// Parse reads one IKE message, without the four-byte NAT-traversal marker.
func Parse(b []byte) (*Message, error) {
	if len(b) < 28 {
		return nil, ErrNotIKE
	}
	m := &Message{}
	copy(m.InitiatorSPI[:], b[:8])
	next, version, exchange, flags := b[16], b[17], b[18], b[19]
	switch {
	case version == 0x10 && (exchange == 2 || exchange == 4):
		m.Version, m.Mode = "IKEv1", "main"
		if exchange == 4 {
			m.Mode = "aggressive"
		}
		// The responder's SPI is zero until it has answered. The messages
		// after the first pair cannot be told apart this way, and carry no
		// SA payload.
		m.Response = binary.BigEndian.Uint64(b[8:16]) != 0
		parseV1(m, next, clip(b)[28:])
		return m, nil
	case version == 0x20 && exchange == exchangeSAInit:
		m.Version = "IKEv2"
		m.Response = flags&0x20 != 0
	default:
		return nil, ErrNotIKE
	}
	p := clip(b)[28:]
	for next != 0 && len(p) >= 4 {
		n := int(binary.BigEndian.Uint16(p[2:4]))
		if n < 4 || n > len(p) {
			break
		}
		body := p[4:n]
		switch next {
		case payloadSA:
			m.Proposals = parseProposals(body)
		case payloadKE:
			if len(body) >= 2 {
				m.KEGroup = binary.BigEndian.Uint16(body)
			}
		case payloadNotify:
			if len(body) >= 4 && binary.BigEndian.Uint16(body[2:4]) == notifyUsePPK {
				m.UsePPK = true
			}
		}
		next, p = p[0], p[n:]
	}
	return m, nil
}

// clip cuts a datagram to the length the IKE header gives.
func clip(b []byte) []byte {
	if total := int(binary.BigEndian.Uint32(b[24:28])); total >= 28 && total <= len(b) {
		return b[:total]
	}
	return b
}

// IKEv1 (RFC 2409) numbers.
const (
	v1PayloadSA = 1
	v1PayloadKE = 4

	v1AttrEncr   = 1
	v1AttrHash   = 2
	v1AttrAuth   = 3
	v1AttrGroup  = 4
	v1AttrKeyLen = 14
)

var v1EncrNames = map[uint16]string{1: "des", 2: "idea", 3: "blowfish", 4: "rc5", 5: "3des", 6: "cast", 7: "aes-cbc", 8: "camellia-cbc"}

var v1HashNames = map[uint16]string{1: "md5", 2: "sha1", 3: "tiger", 4: "sha2-256", 5: "sha2-384", 6: "sha2-512"}

// The XAUTH and hybrid methods are from the drafts every vendor implemented.
var v1AuthNames = map[uint16]string{
	1: "psk", 2: "dss-sig", 3: "rsa-sig", 4: "rsa-encr", 5: "rsa-revised-encr",
	9: "ecdsa-sha256", 10: "ecdsa-sha384", 11: "ecdsa-sha512",
	64221: "hybrid-rsa", 64222: "hybrid-rsa",
	65001: "xauth-psk", 65002: "xauth-psk", 65005: "xauth-rsa-sig", 65006: "xauth-rsa-sig",
}

// parseV1 walks the payloads of an IKEv1 phase 1 message. Payload types are
// numbered differently from IKEv2, and the SA payload nests proposals and
// transforms as chained payloads with a "next" byte.
func parseV1(m *Message, next byte, p []byte) {
	for next != 0 && len(p) >= 4 {
		n := int(binary.BigEndian.Uint16(p[2:4]))
		if n < 4 || n > len(p) {
			return
		}
		// SA body: DOI (4), situation (4), then proposals.
		if body := p[4:n]; next == v1PayloadSA && len(body) >= 8 {
			m.Proposals = parseV1Proposals(body[8:])
		}
		next, p = p[0], p[n:]
	}
}

func parseV1Proposals(b []byte) []Proposal {
	var out []Proposal
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 8 || n > len(b) {
			break
		}
		// proposal number, protocol, SPI size, transform count, SPI.
		spiSize := int(b[6])
		if 8+spiSize > n {
			break
		}
		// Each transform of a phase 1 proposal is a complete alternative.
		for t := b[8+spiSize : n]; len(t) >= 8; {
			tn := int(binary.BigEndian.Uint16(t[2:4]))
			if tn < 8 || tn > len(t) {
				break
			}
			out = append(out, parseV1Transform(t[8:tn]))
			more := t[0]
			t = t[tn:]
			if more == 0 {
				break
			}
		}
		more := b[0]
		b = b[n:]
		if more == 0 {
			break
		}
	}
	return out
}

func parseV1Transform(a []byte) Proposal {
	var encr, hash, auth, group, keyLen uint16
	for len(a) >= 4 {
		at := binary.BigEndian.Uint16(a[0:2])
		if at&0x8000 == 0 { // variable length: lifetimes, which do not matter here
			l := int(binary.BigEndian.Uint16(a[2:4]))
			if 4+l > len(a) {
				break
			}
			a = a[4+l:]
			continue
		}
		v := binary.BigEndian.Uint16(a[2:4])
		switch at & 0x7fff {
		case v1AttrEncr:
			encr = v
		case v1AttrHash:
			hash = v
		case v1AttrAuth:
			auth = v
		case v1AttrGroup:
			group = v
		case v1AttrKeyLen:
			keyLen = v
		}
		a = a[4:]
	}
	var p Proposal
	if encr != 0 {
		s := name(v1EncrNames, "encr", encr)
		if keyLen > 0 {
			s += fmt.Sprintf("-%d", keyLen)
		}
		p.Encr = []string{s}
	}
	if hash != 0 {
		// IKEv1 uses the negotiated hash, as HMAC, for both jobs.
		h := "hmac-" + name(v1HashNames, "hash", hash)
		p.PRF, p.Integ = []string{h}, []string{h}
	}
	if auth != 0 {
		p.Auth = []string{name(v1AuthNames, "auth", auth)}
	}
	if group != 0 {
		p.KE = []uint16{group} // the same registry as IKEv2's
	}
	return p
}

func parseProposals(b []byte) []Proposal {
	var out []Proposal
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 8 || n > len(b) {
			break
		}
		spiSize, count := int(b[6]), int(b[7])
		if 8+spiSize > n {
			break
		}
		out = append(out, parseTransforms(b[8+spiSize:n], count))
		more := b[0]
		b = b[n:]
		if more == 0 {
			break
		}
	}
	return out
}

func parseTransforms(b []byte, count int) Proposal {
	var p Proposal
	for i := 0; i < count && len(b) >= 8; i++ {
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 8 || n > len(b) {
			break
		}
		typ, id := b[4], binary.BigEndian.Uint16(b[6:8])
		keyLen := 0
		// Attributes: only the fixed-length key-length attribute matters.
		for a := b[8:n]; len(a) >= 4; {
			at := binary.BigEndian.Uint16(a[0:2])
			if at&0x8000 != 0 {
				if at&0x7fff == attrKeyLength {
					keyLen = int(binary.BigEndian.Uint16(a[2:4]))
				}
				a = a[4:]
				continue
			}
			l := int(binary.BigEndian.Uint16(a[2:4]))
			if 4+l > len(a) {
				break
			}
			a = a[4+l:]
		}
		switch {
		case typ == transformEncr:
			p.Encr = append(p.Encr, encrName(id, keyLen))
		case typ == transformPRF:
			p.PRF = append(p.PRF, name(prfNames, "prf", id))
		case typ == transformInteg:
			p.Integ = append(p.Integ, name(integNames, "integ", id))
		case typ == transformKE:
			p.KE = append(p.KE, id)
		case typ >= transformAddKEFirst && typ <= transformAddKELast:
			if id != 0 { // 0 means "none" for an additional slot
				p.AddKE = append(p.AddKE, id)
			}
		}
		b = b[n:]
	}
	return p
}

var encrNames = map[uint16]string{
	2: "des", 3: "3des", 11: "null", 12: "aes-cbc", 13: "aes-ctr",
	14: "aes-ccm-8", 15: "aes-ccm-12", 16: "aes-ccm-16",
	18: "aes-gcm-8", 19: "aes-gcm-12", 20: "aes-gcm-16",
	23: "camellia-cbc", 28: "chacha20-poly1305",
}

var prfNames = map[uint16]string{
	1: "hmac-md5", 2: "hmac-sha1", 4: "aes128-xcbc", 5: "hmac-sha2-256", 6: "hmac-sha2-384", 7: "hmac-sha2-512", 8: "aes128-cmac",
}

var integNames = map[uint16]string{
	1: "hmac-md5-96", 2: "hmac-sha1-96", 5: "aes-xcbc-96", 8: "aes-cmac-96",
	12: "hmac-sha2-256-128", 13: "hmac-sha2-384-192", 14: "hmac-sha2-512-256",
}

var keNames = map[uint16]string{
	1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096", 17: "modp6144", 18: "modp8192",
	19: "ecp256", 20: "ecp384", 21: "ecp521", 22: "modp1024s160", 23: "modp2048s224", 24: "modp2048s256",
	25: "ecp192", 26: "ecp224", 27: "brainpoolP224r1", 28: "brainpoolP256r1", 29: "brainpoolP384r1", 30: "brainpoolP512r1",
	31: "curve25519", 32: "curve448",
	35: "ml-kem-512", 36: "ml-kem-768", 37: "ml-kem-1024",
}

func name(m map[uint16]string, kind string, id uint16) string {
	if s, ok := m[id]; ok {
		return s
	}
	return fmt.Sprintf("%s-%d", kind, id)
}

func encrName(id uint16, keyLen int) string {
	s := name(encrNames, "encr", id)
	if keyLen > 0 {
		s += fmt.Sprintf("-%d", keyLen)
	}
	return s
}

// KEName names a key-exchange method.
func KEName(id uint16) string { return name(keNames, "ke", id) }

// IsPQ reports whether a key-exchange method is a post-quantum KEM.
func IsPQ(id uint16) bool { return id >= 35 && id <= 37 }
