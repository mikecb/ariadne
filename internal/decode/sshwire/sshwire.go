// Package sshwire extracts cryptographic parameters from the cleartext start
// of an SSH connection: the identification banner and the KEXINIT message.
package sshwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
)

// ErrNotSSH is returned when the stream does not start with an SSH banner.
var ErrNotSSH = errors.New("sshwire: not an SSH stream")

const msgKexInit = 20

// Hello is what one side of an SSH connection announced.
type Hello struct {
	Banner string // e.g. "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
	// HasKexInit is false when the captured bytes ended before a complete
	// KEXINIT; only Banner is valid then.
	HasKexInit bool
	Kex        []string
	HostKey    []string
	CipherC2S  []string
	CipherS2C  []string
	MACC2S     []string
	MACS2C     []string
}

// Parse reads the banner and KEXINIT from one direction of an SSH stream.
func Parse(stream []byte) (*Hello, error) {
	if !bytes.HasPrefix(stream, []byte("SSH-")) {
		return nil, ErrNotSSH
	}
	line, rest, ok := bytes.Cut(stream, []byte("\n"))
	if !ok || len(line) > 255 {
		return nil, ErrNotSSH
	}
	h := &Hello{Banner: strings.TrimRight(string(line), "\r")}
	// Binary packet: uint32 packet_length, byte padding_length, payload.
	if len(rest) < 6 {
		return h, nil
	}
	plen := int(binary.BigEndian.Uint32(rest))
	if plen < 2 || plen > 65536 || len(rest) < 4+plen || rest[5] != msgKexInit {
		return h, nil
	}
	p := rest[6 : 4+plen-int(rest[4])]
	if len(p) < 16 {
		return h, nil
	}
	p = p[16:] // cookie
	lists := make([][]string, 6)
	for i := range lists {
		if len(p) < 4 {
			return h, nil
		}
		n := int(binary.BigEndian.Uint32(p))
		if n > len(p)-4 {
			return h, nil
		}
		if n > 0 {
			lists[i] = strings.Split(string(p[4:4+n]), ",")
		}
		p = p[4+n:]
	}
	h.Kex, h.HostKey, h.CipherC2S, h.CipherS2C, h.MACC2S, h.MACS2C =
		lists[0], lists[1], lists[2], lists[3], lists[4], lists[5]
	h.HasKexInit = true
	return h, nil
}

// IsClient reports whether the KEXINIT carries a client-only marker, and
// whether any role marker was present at all.
func (h *Hello) IsClient() (client, known bool) {
	for _, k := range h.Kex {
		switch {
		case k == "ext-info-c" || strings.HasPrefix(k, "kex-strict-c-"):
			return true, true
		case k == "ext-info-s" || strings.HasPrefix(k, "kex-strict-s-"):
			return false, true
		}
	}
	return false, false
}

// Negotiated is the outcome of algorithm negotiation (RFC 4253 section 7.1):
// for each category, the first algorithm on the client's list that the server
// also supports. Empty strings mean no common algorithm was found.
type Negotiated struct {
	Kex, HostKey         string
	CipherC2S, CipherS2C string
	MACC2S, MACS2C       string
}

// Negotiate computes the algorithms a client and server will agree on.
func Negotiate(client, server *Hello) Negotiated {
	n := Negotiated{
		Kex:       first(realKex(client.Kex), server.Kex),
		HostKey:   first(client.HostKey, server.HostKey),
		CipherC2S: first(client.CipherC2S, server.CipherC2S),
		CipherS2C: first(client.CipherS2C, server.CipherS2C),
	}
	n.MACC2S = mac(n.CipherC2S, client.MACC2S, server.MACC2S)
	n.MACS2C = mac(n.CipherS2C, client.MACS2C, server.MACS2C)
	return n
}

// realKex drops pseudo-algorithms that signal extensions rather than a method.
func realKex(l []string) []string {
	return slices.DeleteFunc(slices.Clone(l), func(k string) bool {
		return strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-")
	})
}

func first(client, server []string) string {
	for _, c := range client {
		if slices.Contains(server, c) {
			return c
		}
	}
	return ""
}

// mac returns the negotiated MAC, or "implicit" for AEAD ciphers which
// authenticate by themselves.
func mac(cipher string, client, server []string) string {
	if strings.Contains(cipher, "gcm@") || strings.HasPrefix(cipher, "chacha20-poly1305") {
		return "implicit"
	}
	return first(client, server)
}

// IsPQKex reports whether a key exchange method includes a post-quantum KEM.
func IsPQKex(k string) bool {
	return strings.HasPrefix(k, "mlkem") || strings.HasPrefix(k, "sntrup")
}
