package inventory

import (
	"net"
	"sort"
	"time"
)

// Usage is the aggregate of all handshakes that share a workload, role and
// negotiated parameters.
type Usage struct {
	Workload   string `json:"workload"`
	Protocol   string `json:"protocol"`
	Role       string `json:"role"`
	Version    string `json:"version,omitempty"`
	Kex        string `json:"kex,omitempty"`
	KexQuantum string `json:"kex_quantum"`
	Cipher     string `json:"cipher,omitempty"`
	Auth       string `json:"auth,omitempty"`
	// Endpoint is the service side of the connection: the server name or
	// remote address for a client, the local port for a server.
	Endpoint string `json:"endpoint"`

	Count          int       `json:"count"`
	ClientOffersPQ int       `json:"client_offers_pq"` // handshakes whose client offered PQ
	Partial        int       `json:"partial,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

type usageKey struct {
	workload, protocol, role, version, kex, quantum, cipher, auth, endpoint string
}

// Aggregator folds handshakes into usage records. It is not safe for
// concurrent use.
type Aggregator struct {
	m map[usageKey]*Usage
}

// Add folds one handshake in.
func (a *Aggregator) Add(h Handshake) {
	k := usageKey{workload: h.Workload.Name(), protocol: h.Protocol, role: h.Role, quantum: h.KexQuantum}
	k.endpoint = h.Remote
	if h.Role == "server" {
		if _, port, err := net.SplitHostPort(h.Local); err == nil {
			k.endpoint = ":" + port
		}
	}
	switch {
	case h.TLS != nil:
		t := h.TLS
		k.version, k.kex, k.cipher = t.Version, t.Group, t.CipherSuite
		if t.ServerCert != nil {
			k.auth = t.ServerCert.KeyAlg
		}
		if t.Resumed {
			k.auth = "resumed"
		}
		if h.Role == "client" && t.SNI != "" {
			if _, port, err := net.SplitHostPort(h.Remote); err == nil {
				k.endpoint = net.JoinHostPort(t.SNI, port)
			}
		}
	case h.SSH != nil:
		k.version, k.kex, k.cipher, k.auth = "2.0", h.SSH.Kex, h.SSH.CipherC2S, h.SSH.HostKey
	case h.IKE != nil:
		k.version, k.kex, k.cipher, k.auth = h.IKE.Version, h.IKE.Kex(), h.IKE.Encr, h.IKE.Auth
	}
	if a.m == nil {
		a.m = map[usageKey]*Usage{}
	}
	u := a.m[k]
	if u == nil {
		u = &Usage{Workload: k.workload, Protocol: k.protocol, Role: k.role, Version: k.version,
			Kex: k.kex, KexQuantum: k.quantum, Cipher: k.cipher, Auth: k.auth, Endpoint: k.endpoint,
			FirstSeen: h.Time, LastSeen: h.Time}
		a.m[k] = u
	}
	u.Count++
	if h.ClientOffersPQ {
		u.ClientOffersPQ++
	}
	if len(h.Partial) > 0 {
		u.Partial++
	}
	if h.Time.Before(u.FirstSeen) {
		u.FirstSeen = h.Time
	}
	if h.Time.After(u.LastSeen) {
		u.LastSeen = h.Time
	}
}

// Usages returns the records ordered by workload, role, endpoint and count.
func (a *Aggregator) Usages() []Usage {
	out := make([]Usage, 0, len(a.m))
	for _, u := range a.m {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		switch {
		case x.Workload != y.Workload:
			return x.Workload < y.Workload
		case x.Role != y.Role:
			return x.Role < y.Role
		case x.Endpoint != y.Endpoint:
			return x.Endpoint < y.Endpoint
		case x.Count != y.Count:
			return x.Count > y.Count
		}
		return x.Kex < y.Kex
	})
	return out
}
