package wire

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mikecb/ariadne/internal/decode/ikewire"
	"github.com/mikecb/ariadne/internal/decode/quicwire"
	"github.com/mikecb/ariadne/internal/decode/tlswire"
	"github.com/mikecb/ariadne/internal/inventory"
)

// Datagram protocols: each event is one whole UDP datagram, and one local
// socket can serve many peers, so connections are told apart by peer address
// as well as socket.

type dgramKey struct {
	cookie uint64
	remote netip.AddrPort
}

// A datagram larger than one event arrives as several, in order: the offset
// of each is in Seq, and FlagLast marks the final one.
type partKey struct {
	dgramKey
	dir uint8
}

type part struct {
	data []byte
	wall time.Time
}

// whole returns the datagram e completes, if it completes one.
func (t *Tracker) whole(e Event, now time.Time) (Event, bool) {
	last := e.Flags&FlagLast != 0
	if e.Seq == 0 && last && len(t.parts) == 0 {
		return e, true
	}
	k := partKey{dgramKey{e.Cookie, remoteOf(e)}, e.Dir}
	p := t.parts[k]
	delete(t.parts, k)
	if int(e.Seq) != len(p.data) {
		// An event was lost. What is left is no use unless it is a start.
		if e.Seq != 0 {
			return e, false
		}
		p.data = nil
	}
	if e.Seq == 0 && last {
		return e, true
	}
	p.data, p.wall = append(p.data, e.Data...), now
	if !last {
		if t.parts == nil {
			t.parts = map[partKey]part{}
		}
		t.parts[k] = p
		return e, false
	}
	e.Data, e.Seq = p.data, 0
	return e, true
}

// endpoint is what the QUIC and IKE handlers share.
type endpoint struct {
	local, remote netip.AddrPort
	workload      inventory.Workload
	resolved      bool
	firstWall     time.Time
	lastWall      time.Time
	emitted       bool
}

func (t *Tracker) touch(ep *endpoint, e Event, now time.Time) {
	if ep.firstWall.IsZero() {
		ep.firstWall = now
		if e.Dir == DirEgress {
			ep.local, ep.remote = e.Src, e.Dst
		} else {
			ep.local, ep.remote = e.Dst, e.Src
		}
	}
	ep.lastWall = now
	if !ep.resolved && e.Dir == DirEgress && e.PID > 0 {
		ep.workload, ep.resolved = t.Resolve(e.PID, e.Comm), true
	}
}

func (ep *endpoint) handshake(protocol string) inventory.Handshake {
	return inventory.Handshake{Time: ep.firstWall, Protocol: protocol, Local: ep.local.String(), Remote: ep.remote.String(),
		Workload: ep.workload, KexQuantum: inventory.QuantumUnknown}
}

func remoteOf(e Event) netip.AddrPort {
	if e.Dir == DirEgress {
		return e.Dst
	}
	return e.Src
}

type quicConn struct {
	endpoint
	version uint32
	dcids   [][]byte           // connection IDs the client has used
	streams [2]quicwire.Stream // handshake data from the client, from the server
	firstNS [2]uint64
	// clientLocal says whether this host is the client; known once a client
	// packet has been opened.
	clientLocal, known bool
}

func (t *Tracker) quic(e Event, now time.Time) {
	k := dgramKey{e.Cookie, remoteOf(e)}
	c := t.quics[k]
	if c == nil {
		c = &quicConn{}
		t.quics[k] = c
	}
	t.touch(&c.endpoint, e, now)
	if c.emitted {
		return // retransmitted Initials after the handshake was reported
	}
	for _, p := range quicwire.Parse(e.Data, c.dcids) {
		c.version = p.Version
		side := 1
		if p.FromClient {
			side = 0
			if !c.known {
				c.known, c.clientLocal = true, e.Dir == DirEgress
			}
			if !slices.ContainsFunc(c.dcids, func(x []byte) bool { return bytes.Equal(x, p.DCID) }) && len(c.dcids) < 4 {
				c.dcids = append(c.dcids, bytes.Clone(p.DCID))
			}
		}
		if c.firstNS[side] == 0 {
			c.firstNS[side] = e.MonoNS
		}
		c.streams[side].Add(p.Crypto)
	}
	t.finishQUIC(c, false)
}

// finishQUIC reports the handshake once both hellos are in, or, when forced,
// whatever was recovered.
func (t *Tracker) finishQUIC(c *quicConn, force bool) {
	if c.emitted || !c.known {
		return
	}
	cf := tlswire.ParseHandshake(c.streams[0].Bytes())
	sf := tlswire.ParseHandshake(c.streams[1].Bytes())
	if len(cf.ClientHellos) == 0 || (len(sf.ServerHellos) == 0 && !force) {
		return
	}
	c.emitted = true
	h := c.handshake("quic")
	h.Role = "server"
	if c.clientLocal {
		h.Role = "client"
	}
	var latency float64
	if c.firstNS[1] > c.firstNS[0] {
		latency = float64(c.firstNS[1]-c.firstNS[0]) / 1e6
	}
	fillTLS(&h, cf, sf, latency)
	h.TLS.QUICVersion = quicwire.VersionName(c.version)
	if t.Emit != nil {
		t.Emit(h)
	}
}

type ikeKey struct {
	dgramKey
	spi [8]byte
}

type ikeConn struct {
	endpoint
	req, resp      *ikewire.Message
	initiatorLocal bool
	// retried is set when the responder turned the first request down with
	// a notification, and the initiator is expected to send another.
	retried bool
}

func (t *Tracker) ike(e Event, now time.Time) {
	m, err := ikewire.Parse(e.Data)
	if err != nil {
		return
	}
	k := ikeKey{dgramKey{e.Cookie, remoteOf(e)}, m.InitiatorSPI}
	c := t.ikes[k]
	if c == nil {
		c = &ikeConn{}
		t.ikes[k] = c
	}
	t.touch(&c.endpoint, e, now)
	if c.emitted {
		return
	}
	switch {
	case m.Version == "IKEv1" && len(m.Proposals) == 0:
		// The later messages of main mode: key exchange and identities.
		return
	case m.Response && len(m.Proposals) == 0:
		// IKEv2: no proposal was selected. The responder wants another
		// key-exchange method or a cookie, and the initiator starts again
		// with the same SPI. If it never does, the request is reported
		// when the connection goes idle.
		c.retried = true
		if c.req == nil {
			c.initiatorLocal = e.Dir == DirIngress
		}
		return
	case m.Response:
		c.resp = m
		if c.req == nil {
			c.initiatorLocal = e.Dir == DirIngress
		}
	default:
		c.req, c.initiatorLocal = m, e.Dir == DirEgress
	}
	if c.req != nil && c.resp != nil {
		t.finishIKE(c)
	}
}

func (t *Tracker) finishIKE(c *ikeConn) {
	if c.emitted || (c.req == nil && c.resp == nil) {
		return
	}
	c.emitted = true
	h := c.handshake("ike")
	h.Role = "server"
	if c.initiatorLocal {
		h.Role = "client"
	}
	out := &inventory.IKE{Retried: c.retried}
	h.IKE = out
	if c.req != nil {
		out.Version, out.Mode = c.req.Version, c.req.Mode
		for _, p := range c.req.Proposals {
			for _, g := range p.KE {
				out.OfferedKE = appendUnique(out.OfferedKE, ikewire.KEName(g))
				h.ClientOffersPQ = h.ClientOffersPQ || ikewire.IsPQ(g)
			}
			for _, g := range p.AddKE {
				out.OfferedAddKE = appendUnique(out.OfferedAddKE, ikewire.KEName(g))
				h.ClientOffersPQ = h.ClientOffersPQ || ikewire.IsPQ(g)
			}
		}
	}
	if c.resp == nil {
		h.Partial = append(h.Partial, "no-response")
	} else {
		out.Version, out.Mode = c.resp.Version, c.resp.Mode
	}
	if c.req == nil {
		h.Partial = append(h.Partial, "no-request")
	}
	if c.resp != nil && len(c.resp.Proposals) > 0 {
		p := c.resp.Proposals[0]
		out.Encr, out.PRF, out.Integrity, out.Auth = first(p.Encr), first(p.PRF), first(p.Integ), first(p.Auth)
		if out.Version == "IKEv2" && isAEAD(out.Encr) {
			out.Integrity = ""
		}
		group := c.resp.KEGroup
		if group == 0 && len(p.KE) > 0 {
			group = p.KE[0]
		}
		// Post-quantum alone, or alongside a classical exchange?
		pq, classical := ikewire.IsPQ(group), group != 0 && !ikewire.IsPQ(group)
		if group != 0 {
			out.KE = ikewire.KEName(group)
		}
		for _, g := range p.AddKE {
			out.AddKE = append(out.AddKE, ikewire.KEName(g))
			pq, classical = pq || ikewire.IsPQ(g), classical || !ikewire.IsPQ(g)
		}
		out.PPK = c.resp.UsePPK && (c.req == nil || c.req.UsePPK)
		switch {
		case pq && !classical:
			h.KexQuantum = inventory.QuantumPQ
		case pq:
			h.KexQuantum = inventory.QuantumHybrid
		case out.PPK:
			h.KexQuantum = inventory.QuantumPSK
		case out.KE != "":
			h.KexQuantum = inventory.QuantumVulnerable
		}
	}
	if t.Emit != nil {
		t.Emit(h)
	}
}

// sweepDatagrams reports idle handshakes with what was recovered and forgets
// connections that have gone quiet.
func (t *Tracker) sweepDatagrams(now time.Time, flush bool) {
	for k, p := range t.parts {
		if flush || now.Sub(p.wall) >= t.Idle {
			delete(t.parts, k)
		}
	}
	for k, c := range t.quics {
		if idle := now.Sub(c.lastWall); flush || idle >= t.Idle {
			t.finishQUIC(c, true)
			if flush || idle >= time.Minute || !c.emitted {
				delete(t.quics, k)
			}
		}
	}
	for k, c := range t.ikes {
		if idle := now.Sub(c.lastWall); flush || idle >= t.Idle {
			t.finishIKE(c)
			if flush || idle >= time.Minute {
				delete(t.ikes, k)
			}
		}
	}
}

func isAEAD(encr string) bool {
	return strings.Contains(encr, "gcm") || strings.Contains(encr, "ccm") || strings.HasPrefix(encr, "chacha20")
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func appendUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}
