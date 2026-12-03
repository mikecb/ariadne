package wire

import (
	"slices"
	"strings"

	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"net/netip"
	"sort"
	"time"

	"github.com/mikecb/ariadne/internal/decode/sshwire"
	"github.com/mikecb/ariadne/internal/decode/tlswire"
	"github.com/mikecb/ariadne/internal/inventory"
)

// Directions, protocols and flags mirror bpf/wire.bpf.c.
const (
	DirIngress = 0
	DirEgress  = 1

	ProtoTLS  = 1
	ProtoSSH  = 2
	ProtoQUIC = 6
	ProtoIKE  = 7

	FlagLast     = 1
	FlagGap      = 2
	FlagCapped   = 4
	FlagSplit    = 8
	FlagActive   = 16
	FlagUpgraded = 32
)

// Event is one decoded kernel event: a slice of one direction of one socket.
type Event struct {
	Cookie   uint64
	MonoNS   uint64 // kernel monotonic timestamp
	PID      int    // sender's process, egress only; 0 if unknown
	Comm     string
	Seq      uint32
	Dir      uint8
	Proto    uint8
	Flags    uint8
	Src, Dst netip.AddrPort
	Data     []byte
}

type chunk struct {
	seq  uint32
	data []byte
}

type stream struct {
	chunks  []chunk
	firstNS uint64
	flags   uint8
	seen    bool
}

type sock struct {
	proto         uint8
	local, remote netip.AddrPort
	dirs          [2]stream
	active        bool
	upgraded      bool
	workload      inventory.Workload
	resolved      bool
	firstWall     time.Time
	lastWall      time.Time
}

// Tracker assembles events into handshakes. It is not safe for concurrent use.
type Tracker struct {
	// Resolve turns the sending process into a workload. It is called once
	// per socket, as early as possible, because clients can be short-lived.
	Resolve func(pid int, comm string) inventory.Workload
	// Emit receives each finished handshake.
	Emit func(inventory.Handshake)
	// Idle is how long a socket may stay silent before it is reported with
	// whatever was captured.
	Idle time.Duration

	socks map[uint64]*sock
	done  map[uint64]time.Time // recently finished sockets; late events are dropped
	quics map[dgramKey]*quicConn
	ikes  map[ikeKey]*ikeConn
	parts map[partKey]part // datagrams that arrive as several events
}

// Handle consumes one event.
func (t *Tracker) Handle(e Event, now time.Time) {
	if t.socks == nil {
		t.socks, t.done = map[uint64]*sock{}, map[uint64]time.Time{}
		t.quics, t.ikes = map[dgramKey]*quicConn{}, map[ikeKey]*ikeConn{}
	}
	if e.Proto == ProtoQUIC || e.Proto == ProtoIKE {
		var ok bool
		if e, ok = t.whole(e, now); !ok {
			return
		}
	}
	switch e.Proto {
	case ProtoQUIC:
		t.quic(e, now)
		return
	case ProtoIKE:
		t.ike(e, now)
		return
	}
	if _, ok := t.done[e.Cookie]; ok {
		return
	}
	s := t.socks[e.Cookie]
	if s == nil {
		s = &sock{proto: e.Proto, firstWall: now}
		if e.Dir == DirEgress {
			s.local, s.remote = e.Src, e.Dst
		} else {
			s.local, s.remote = e.Dst, e.Src
		}
		t.socks[e.Cookie] = s
	}
	s.lastWall = now
	s.active = s.active || e.Flags&FlagActive != 0
	s.upgraded = s.upgraded || e.Flags&FlagUpgraded != 0
	if !s.resolved && e.Dir == DirEgress && e.PID > 0 {
		s.workload, s.resolved = t.Resolve(e.PID, e.Comm), true
	}
	d := &s.dirs[e.Dir&1]
	if !d.seen {
		d.seen, d.firstNS = true, e.MonoNS
	}
	d.flags |= e.Flags
	if len(e.Data) > 0 {
		d.chunks = append(d.chunks, chunk{e.Seq, e.Data})
	}
	if s.dirs[0].flags&FlagLast != 0 && s.dirs[1].flags&FlagLast != 0 {
		t.finish(e.Cookie, s, now, false)
	}
}

// Sweep reports sockets that have been idle too long, or all of them when
// flush is set, and forgets old tombstones.
func (t *Tracker) Sweep(now time.Time, flush bool) {
	for c, s := range t.socks {
		if flush || now.Sub(s.lastWall) >= t.Idle {
			t.finish(c, s, now, true)
		}
	}
	for c, at := range t.done {
		if now.Sub(at) > time.Minute {
			delete(t.done, c)
		}
	}
	t.sweepDatagrams(now, flush)
}

func (t *Tracker) finish(cookie uint64, s *sock, now time.Time, timedOut bool) {
	delete(t.socks, cookie)
	t.done[cookie] = now
	h := inventory.Handshake{
		Time:       s.firstWall,
		Local:      s.local.String(),
		Remote:     s.remote.String(),
		Workload:   s.workload,
		KexQuantum: inventory.QuantumUnknown,
	}
	for dir, name := range []string{"ingress", "egress"} {
		f := s.dirs[dir].flags
		switch {
		case f&FlagGap != 0:
			h.Partial = append(h.Partial, name+"-gap")
		case f&FlagSplit != 0:
			h.Partial = append(h.Partial, name+"-split-record")
		case f&FlagLast == 0 && timedOut:
			h.Partial = append(h.Partial, name+"-incomplete")
		}
	}
	eg, in := reassemble(s.dirs[DirEgress].chunks), reassemble(s.dirs[DirIngress].chunks)
	var ok bool
	if s.proto == ProtoSSH {
		ok = buildSSH(&h, s, eg, in)
	} else {
		ok = buildTLS(&h, s, eg, in)
	}
	if ok && t.Emit != nil {
		t.Emit(h)
	}
}

// reassemble orders chunks by TCP sequence number and joins the contiguous
// prefix, dropping retransmitted data.
func reassemble(cs []chunk) []byte {
	if len(cs) == 0 {
		return nil
	}
	sort.SliceStable(cs, func(i, j int) bool { return int32(cs[i].seq-cs[j].seq) < 0 })
	var out []byte
	next := cs[0].seq
	for _, c := range cs {
		skip := int32(next - c.seq)
		if skip < 0 {
			break // gap
		}
		if int(skip) >= len(c.data) {
			continue // fully retransmitted
		}
		out = append(out, c.data[skip:]...)
		next = c.seq + uint32(len(c.data))
	}
	return out
}

func buildTLS(h *inventory.Handshake, s *sock, eg, in []byte) bool {
	h.Protocol = "tls"
	ef, _ := tlswire.Parse(eg)
	inf, _ := tlswire.Parse(in)
	var cf, sf *tlswire.Flight
	var cDir, sDir int
	switch {
	case ef != nil && len(ef.ClientHellos) > 0:
		h.Role, cf, sf, cDir, sDir = "client", ef, inf, DirEgress, DirIngress
	case inf != nil && len(inf.ClientHellos) > 0:
		h.Role, cf, sf, cDir, sDir = "server", inf, ef, DirIngress, DirEgress
	case ef != nil && len(ef.ServerHellos) > 0:
		h.Role, sf, sDir = "server", ef, DirEgress
		h.Partial = append(h.Partial, "no-client-hello")
	case inf != nil && len(inf.ServerHellos) > 0:
		h.Role, sf, sDir = "client", inf, DirIngress
		h.Partial = append(h.Partial, "no-client-hello")
	default:
		return false
	}
	var latency float64
	if cf != nil && sf != nil && s.dirs[sDir].firstNS > s.dirs[cDir].firstNS {
		latency = float64(s.dirs[sDir].firstNS-s.dirs[cDir].firstNS) / 1e6
	}
	fillTLS(h, cf, sf, latency)
	h.TLS.Upgraded = s.upgraded
	return true
}

// fillTLS records what a client flight and a server flight show. Either may
// be nil. latencyMS is the time between the two hellos, or zero if unknown.
func fillTLS(h *inventory.Handshake, cf, sf *tlswire.Flight, latencyMS float64) {
	t := &inventory.TLS{}
	h.TLS = t
	if cf != nil && len(cf.ClientHellos) > 0 {
		ch := cf.ClientHellos[0]
		t.SNI, t.ALPN, t.ClientHelloBytes = ch.ServerName, ch.ALPN, ch.Size
		t.OfferedVersions = names(ch.SupportedVersions, tlswire.VersionName)
		if len(t.OfferedVersions) == 0 {
			t.OfferedVersions = []string{tlswire.VersionName(ch.LegacyVersion)}
		}
		t.OfferedGroups = names(ch.Groups, tlswire.GroupName)
		t.OfferedKeyShares = names(ch.KeyShares, tlswire.GroupName)
		t.OfferedSigAlgs = names(ch.SignatureAlgs, tlswire.SignatureAlgName)
		for _, g := range ch.Groups {
			h.ClientOffersPQ = h.ClientOffersPQ || tlswire.IsPQGroup(g)
		}
	}
	if sf == nil || len(sf.ServerHellos) == 0 {
		h.Partial = append(h.Partial, "no-server-hello")
		return
	}
	// The last ServerHello is the real one; an earlier one is a HelloRetryRequest.
	sh := sf.ServerHellos[len(sf.ServerHellos)-1]
	group := sh.Group
	for _, x := range sf.ServerHellos {
		t.HelloRetry = t.HelloRetry || x.HelloRetryRequest
	}
	if sh.HelloRetryRequest {
		// Only the retry request was captured; it still names the group.
		h.Partial = append(h.Partial, "no-server-hello")
	}
	t.Version = tlswire.VersionName(sh.Version)
	t.CipherSuite = tlswire.CipherSuiteName(sh.CipherSuite)
	t.Resumed = sh.Resumed
	if a := sf.Auth; a != nil {
		if group == 0 {
			group = a.KeyExchGroup
		}
		if a.KeyExchSigAlg != 0 {
			t.KexSigAlg = tlswire.SignatureAlgName(a.KeyExchSigAlg)
		}
		if c := a.Leaf; c != nil {
			cert := &inventory.Cert{KeyAlg: c.PublicKeyAlgorithm.String(), SigAlg: c.SignatureAlgorithm.String(),
				NotAfter: c.NotAfter, ChainLen: a.ChainLen, Bytes: a.CertificateLen}
			switch k := c.PublicKey.(type) {
			case *rsa.PublicKey:
				cert.KeyBits = k.N.BitLen()
			case *ecdsa.PublicKey:
				cert.KeyBits = k.Curve.Params().BitSize
			case ed25519.PublicKey:
				cert.KeyBits = 256
			}
			t.ServerCert = cert
		}
	}
	switch {
	case group != 0:
		t.Group = tlswire.GroupName(group)
		if tlswire.IsPurePQGroup(group) {
			h.KexQuantum = inventory.QuantumPQ
		} else if tlswire.IsPQGroup(group) {
			h.KexQuantum = inventory.QuantumHybrid
		} else {
			h.KexQuantum = inventory.QuantumVulnerable
		}
	case sh.Version < tlswire.VersionTLS13 && sf.Auth != nil:
		// A full pre-1.3 handshake without an ECDHE group: RSA or DHE key
		// exchange, both classical.
		h.KexQuantum = inventory.QuantumVulnerable
	}
	if cf != nil {
		t.HelloLatencyMS = latencyMS
	}
}

func buildSSH(h *inventory.Handshake, s *sock, eg, in []byte) bool {
	h.Protocol = "ssh"
	mine, _ := sshwire.Parse(eg)
	theirs, _ := sshwire.Parse(in)
	if mine == nil && theirs == nil {
		return false
	}
	// Role: the SYN if we saw it, then KEXINIT role markers, then the port
	// numbers (a service port is normally the lower one).
	client, known := s.active, s.active
	for i, x := range []*sshwire.Hello{mine, theirs} {
		if known || x == nil {
			continue
		}
		if c, ok := x.IsClient(); ok {
			client, known = c == (i == 0), true
		}
	}
	if !known {
		client = s.local.Port() > s.remote.Port()
		h.Partial = append(h.Partial, "role-guessed")
	}
	c, sv := mine, theirs
	h.Role = "client"
	if !client {
		c, sv, h.Role = theirs, mine, "server"
	}
	out := &inventory.SSH{}
	h.SSH = out
	if c != nil {
		out.ClientBanner, out.OfferedKex = c.Banner, c.Kex
		for _, k := range c.Kex {
			h.ClientOffersPQ = h.ClientOffersPQ || sshwire.IsPQKex(k)
		}
	}
	if sv != nil {
		out.ServerBanner = sv.Banner
	}
	if c == nil || sv == nil || !c.HasKexInit || !sv.HasKexInit {
		h.Partial = append(h.Partial, "no-kexinit")
		return true
	}
	n := sshwire.Negotiate(c, sv)
	// Both algorithm lists were read in full, which is all this needs. The
	// kernel side keeps copying up to its byte cap, so a connection that
	// closes first looks unfinished to it; that is not a gap in the record.
	h.Partial = slices.DeleteFunc(h.Partial, func(p string) bool { return strings.HasSuffix(p, "-incomplete") })
	out.Kex, out.HostKey = n.Kex, n.HostKey
	out.CipherC2S, out.CipherS2C, out.MACC2S, out.MACS2C = n.CipherC2S, n.CipherS2C, n.MACC2S, n.MACS2C
	switch {
	case n.Kex == "":
	case sshwire.IsPQKex(n.Kex):
		h.KexQuantum = inventory.QuantumHybrid
	default:
		h.KexQuantum = inventory.QuantumVulnerable
	}
	return true
}

func names(vs []uint16, f func(uint16) string) []string {
	var out []string
	for _, v := range vs {
		if !tlswire.IsGREASE(v) {
			out = append(out, f(v))
		}
	}
	return out
}
