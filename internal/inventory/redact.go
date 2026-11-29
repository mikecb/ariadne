package inventory

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
)

// Peer address handling modes.
const (
	PeersFull   = "full"
	PeersHashed = "hashed"
	PeersNone   = "none"
)

// Redactor rewrites remote addresses according to a privacy mode. Ports are
// kept in every mode: they identify a service, not a party.
type Redactor struct {
	Mode string
	Salt []byte
}

// NewRedactor validates the mode.
func NewRedactor(mode string, salt []byte) (*Redactor, error) {
	switch mode {
	case PeersFull, PeersHashed, PeersNone:
		return &Redactor{mode, salt}, nil
	}
	return nil, fmt.Errorf("unknown peer mode %q (want full, hashed or none)", mode)
}

// Apply rewrites h.Remote in place.
func (r *Redactor) Apply(h *Handshake) {
	host, port, err := net.SplitHostPort(h.Remote)
	if err != nil || r.Mode == PeersFull {
		return
	}
	switch r.Mode {
	case PeersNone:
		h.Remote = ":" + port
	case PeersHashed:
		m := hmac.New(sha256.New, r.Salt)
		m.Write([]byte(host))
		h.Remote = "h-" + hex.EncodeToString(m.Sum(nil))[:12] + ":" + port
	}
}
