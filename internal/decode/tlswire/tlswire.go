// Package tlswire extracts cryptographic parameters from the cleartext part of
// a TLS handshake as seen on the wire. It never needs keys: it reads
// ClientHello, ServerHello and, for TLS 1.2 and earlier, the server
// Certificate and ServerKeyExchange messages.
package tlswire

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
)

const (
	recHandshake = 22

	hsClientHello       = 1
	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12

	extServerName        = 0
	extSupportedGroups   = 10
	extSignatureAlgs     = 13
	extALPN              = 16
	extPreSharedKey      = 41
	extSupportedVersions = 43
	extKeyShare          = 51

	VersionTLS13 = 0x0304
)

// ErrNotTLS is returned when the stream does not start with a TLS handshake record.
var ErrNotTLS = errors.New("tlswire: not a TLS handshake stream")

// helloRetryRandom is the fixed ServerHello.random that marks a HelloRetryRequest.
var helloRetryRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ClientHello holds what a client offered.
type ClientHello struct {
	LegacyVersion     uint16
	SupportedVersions []uint16
	CipherSuites      []uint16
	Groups            []uint16 // supported_groups
	KeyShares         []uint16 // groups for which a key share was sent
	SignatureAlgs     []uint16
	ServerName        string
	ALPN              []string
	OffersPSK         bool
	Size              int // handshake message size in bytes
}

// ServerHello holds what a server selected.
type ServerHello struct {
	Version           uint16 // negotiated version (supported_versions if present)
	CipherSuite       uint16
	Group             uint16 // key_share group (TLS 1.3); 0 if absent
	HelloRetryRequest bool
	Resumed           bool // TLS 1.3 PSK accepted
}

// ServerAuth holds server authentication details that are only visible on the
// wire for TLS 1.2 and earlier.
type ServerAuth struct {
	Leaf           *x509.Certificate // nil if the certificate could not be parsed
	ChainLen       int
	KeyExchGroup   uint16 // ServerKeyExchange named group; 0 if not ECDHE
	KeyExchSigAlg  uint16 // ServerKeyExchange signature algorithm; 0 if unknown
	CertificateLen int    // size of the Certificate message in bytes
}

// Flight is everything parsed from one direction of a connection.
type Flight struct {
	ClientHellos []ClientHello // more than one after a HelloRetryRequest
	ServerHellos []ServerHello
	Auth         *ServerAuth
	// Truncated reports that the captured bytes ended inside a record or
	// handshake message; everything before that point is still reported.
	Truncated bool
}

// Parse reads the handshake messages at the start of one direction of a TCP
// stream. It stops at the first record that is not a cleartext handshake
// record, which is where a TLS 1.3 connection becomes opaque.
func Parse(stream []byte) (*Flight, error) {
	if len(stream) < 5 || stream[0] != recHandshake || stream[1] != 3 {
		return nil, ErrNotTLS
	}
	f := &Flight{}
	var hs []byte // reassembled handshake layer
	for len(stream) >= 5 {
		typ, n := stream[0], int(binary.BigEndian.Uint16(stream[3:5]))
		if typ != recHandshake || stream[1] != 3 {
			break
		}
		if len(stream) < 5+n {
			hs = append(hs, stream[5:]...)
			f.Truncated = true
			break
		}
		hs = append(hs, stream[5:5+n]...)
		stream = stream[5+n:]
	}
	f.handshake(hs)
	return f, nil
}

// ParseHandshake reads TLS handshake messages that are not wrapped in TLS
// records, which is how QUIC carries them in its CRYPTO frames.
func ParseHandshake(hs []byte) *Flight {
	f := &Flight{}
	f.handshake(hs)
	return f
}

func (f *Flight) handshake(hs []byte) {
	for len(hs) >= 4 {
		typ := hs[0]
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+n {
			f.Truncated = true
			break
		}
		body := hs[4 : 4+n]
		hs = hs[4+n:]
		switch typ {
		case hsClientHello:
			if ch, ok := parseClientHello(body); ok {
				ch.Size = 4 + n
				f.ClientHellos = append(f.ClientHellos, ch)
			}
		case hsServerHello:
			if sh, ok := parseServerHello(body); ok {
				f.ServerHellos = append(f.ServerHellos, sh)
			}
		case hsCertificate:
			f.auth().parseCertificate(body)
			f.auth().CertificateLen = 4 + n
		case hsServerKeyExchange:
			f.auth().parseServerKeyExchange(body)
		default:
			// After ServerHello in TLS 1.3 everything is encrypted, and in
			// TLS 1.2 nothing after ServerKeyExchange is of interest.
			if len(f.ServerHellos) > 0 && typ > hsServerKeyExchange {
				return
			}
		}
	}
}

func (f *Flight) auth() *ServerAuth {
	if f.Auth == nil {
		f.Auth = &ServerAuth{}
	}
	return f.Auth
}

// reader is a minimal bounds-checked cursor. ok turns false on any short read.
type reader struct {
	b  []byte
	ok bool
}

func (r *reader) take(n int) []byte {
	if !r.ok || n < 0 || len(r.b) < n {
		r.ok = false
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) u8() int {
	v := r.take(1)
	if v == nil {
		return 0
	}
	return int(v[0])
}
func (r *reader) u16() uint16 {
	v := r.take(2)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}
func (r *reader) vec8() reader  { return reader{r.take(r.u8()), r.ok} }
func (r *reader) vec16() reader { return reader{r.take(int(r.u16())), r.ok} }

func u16List(r reader) []uint16 {
	var out []uint16
	for r.ok && len(r.b) >= 2 {
		out = append(out, r.u16())
	}
	return out
}

func parseClientHello(b []byte) (ClientHello, bool) {
	r := reader{b, true}
	var ch ClientHello
	ch.LegacyVersion = r.u16()
	r.take(32) // random
	r.vec8()   // session id
	ch.CipherSuites = u16List(r.vec16())
	r.vec8() // compression methods
	if !r.ok {
		return ch, false
	}
	exts := r.vec16()
	for exts.ok && len(exts.b) >= 4 {
		typ := exts.u16()
		data := exts.vec16()
		if !exts.ok {
			break
		}
		switch typ {
		case extServerName:
			l := data.vec16()
			for l.ok && len(l.b) >= 3 {
				nameType := l.u8()
				name := l.vec16()
				if nameType == 0 && name.ok {
					ch.ServerName = string(name.b)
				}
			}
		case extSupportedGroups:
			ch.Groups = u16List(data.vec16())
		case extSignatureAlgs:
			ch.SignatureAlgs = u16List(data.vec16())
		case extALPN:
			l := data.vec16()
			for l.ok && len(l.b) >= 1 {
				if p := l.vec8(); p.ok {
					ch.ALPN = append(ch.ALPN, string(p.b))
				}
			}
		case extSupportedVersions:
			ch.SupportedVersions = u16List(data.vec8())
		case extKeyShare:
			l := data.vec16()
			for l.ok && len(l.b) >= 4 {
				g := l.u16()
				if l.vec16(); l.ok {
					ch.KeyShares = append(ch.KeyShares, g)
				}
			}
		case extPreSharedKey:
			ch.OffersPSK = true
		}
	}
	return ch, true
}

func parseServerHello(b []byte) (ServerHello, bool) {
	r := reader{b, true}
	var sh ServerHello
	sh.Version = r.u16()
	random := r.take(32)
	r.vec8() // session id echo
	sh.CipherSuite = r.u16()
	r.u8() // compression method
	if !r.ok {
		return sh, false
	}
	sh.HelloRetryRequest = [32]byte(random) == helloRetryRandom
	if len(r.b) == 0 {
		return sh, true // no extensions (old TLS)
	}
	exts := r.vec16()
	for exts.ok && len(exts.b) >= 4 {
		typ := exts.u16()
		data := exts.vec16()
		if !exts.ok {
			break
		}
		switch typ {
		case extSupportedVersions:
			sh.Version = data.u16()
		case extKeyShare:
			sh.Group = data.u16() // same position in ServerHello and HRR
		case extPreSharedKey:
			sh.Resumed = true
		}
	}
	return sh, true
}

func (a *ServerAuth) parseCertificate(b []byte) {
	r := reader{b, true}
	n := r.take(3)
	if n == nil {
		return
	}
	for r.ok && len(r.b) >= 3 {
		l := r.take(3)
		der := r.take(int(l[0])<<16 | int(l[1])<<8 | int(l[2]))
		if der == nil {
			return
		}
		if a.ChainLen == 0 {
			a.Leaf, _ = x509.ParseCertificate(der)
		}
		a.ChainLen++
	}
}

func (a *ServerAuth) parseServerKeyExchange(b []byte) {
	r := reader{b, true}
	if r.u8() != 3 { // curve_type named_curve; other key exchanges are not decoded
		return
	}
	a.KeyExchGroup = r.u16()
	r.vec8() // public key
	if alg := r.u16(); r.ok {
		a.KeyExchSigAlg = alg
	}
}
