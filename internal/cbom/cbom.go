// Package cbom renders an inventory as a CycloneDX Cryptographic Bill of
// Materials (specification 1.6, JSON).
//
// The mapping: each workload is an application component; each distinct
// algorithm and protocol is a cryptographic-asset component; dependencies
// connect a workload to the assets it was observed using. What CycloneDX has
// no field for — how often, in which role, against which endpoint, and what
// the capture could not see — goes into properties in the "ariadne:"
// namespace.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Input is everything a CBOM is built from.
type Input struct {
	Meta inventory.Meta
	// Hosts holds each host's latest meta when the inventory covers more than
	// one; Meta is then empty.
	Hosts      []inventory.Meta
	Usages     []inventory.Usage
	Kernel     []inventory.KernelUse
	Libraries  []inventory.Library
	LibraryOps []inventory.LibraryOp
	Window     string
	Gaps       []string
	// Now and Serial are fixed by tests; zero values mean "generate".
	Now    time.Time
	Serial string
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type algorithmProps struct {
	Primitive                string `json:"primitive"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	NistQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type protocolProps struct {
	Type         string        `json:"type"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
}

type cryptoProps struct {
	AssetType           string          `json:"assetType"`
	AlgorithmProperties *algorithmProps `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *protocolProps  `json:"protocolProperties,omitempty"`
}

type component struct {
	Type             string       `json:"type"`
	BOMRef           string       `json:"bom-ref"`
	Name             string       `json:"name"`
	Description      string       `json:"description,omitempty"`
	CryptoProperties *cryptoProps `json:"cryptoProperties,omitempty"`
	Properties       []property   `json:"properties,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type bom struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []component `json:"components"`
		} `json:"tools"`
		Component  component  `json:"component"`
		Properties []property `json:"properties,omitempty"`
	} `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

// builder accumulates components and dependency edges without duplicates.
type builder struct {
	comps map[string]*component
	deps  map[string]map[string]bool
	// suites collects cipher suites per protocol ref.
	suites map[string]map[string][]string
}

func (b *builder) add(c component) string {
	if _, ok := b.comps[c.BOMRef]; !ok {
		b.comps[c.BOMRef] = &c
	}
	return c.BOMRef
}

func (b *builder) depend(from, to string) {
	if to == "" || from == to {
		return
	}
	if b.deps[from] == nil {
		b.deps[from] = map[string]bool{}
	}
	b.deps[from][to] = true
}

func (b *builder) prop(ref, name, value string) {
	if c := b.comps[ref]; c != nil && value != "" {
		c.Properties = append(c.Properties, property{name, value})
	}
}

func (b *builder) algorithm(a alg) string {
	if a.name == "" {
		return ""
	}
	p := &algorithmProps{Primitive: a.primitive, ParameterSetIdentifier: a.paramSet}
	if p.Primitive == "" {
		p.Primitive = "unknown"
	}
	if a.pqLevel >= 0 {
		l := a.pqLevel
		p.NistQuantumSecurityLevel = &l
	}
	return b.add(component{Type: "cryptographic-asset", BOMRef: "crypto:algorithm:" + strings.ToLower(a.name), Name: a.name,
		CryptoProperties: &cryptoProps{AssetType: "algorithm", AlgorithmProperties: p}})
}

func (b *builder) protocol(typ, version string) string {
	ref := "crypto:protocol:" + typ
	name := strings.ToUpper(typ)
	v := strings.TrimPrefix(strings.TrimPrefix(version, "TLSv"), "IKEv")
	// QUIC's handshake is TLS 1.3, but CycloneDX has no protocol type for
	// QUIC itself.
	if typ == "quic" {
		typ = "other"
	}
	if v != "" {
		ref += ":" + v
		name += " " + v
	}
	return b.add(component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
		CryptoProperties: &cryptoProps{AssetType: "protocol", ProtocolProperties: &protocolProps{Type: typ, Version: v}}})
}

func (b *builder) workload(name string) string {
	return b.add(component{Type: "application", BOMRef: "workload:" + name, Name: name})
}

// Write renders the CBOM as indented JSON.
func Write(w io.Writer, in Input) error {
	b := &builder{comps: map[string]*component{}, deps: map[string]map[string]bool{}, suites: map[string]map[string][]string{}}

	for _, u := range in.Usages {
		wl := b.workload(u.Workload)
		proto := b.protocol(u.Protocol, u.Version)
		b.depend(wl, proto)
		var refs []string
		// IKE can run several key exchanges, reported joined with "+".
		for _, kex := range strings.Split(u.Kex, "+") {
			if kex != "" {
				refs = append(refs, b.algorithm(publicKey(kex, "key-agree")))
			}
		}
		if u.Auth != "" && u.Auth != "resumed" {
			refs = append(refs, b.algorithm(publicKey(u.Auth, "signature")))
		}
		var suiteRefs []string
		if u.Protocol == "tls" || u.Protocol == "quic" {
			for _, a := range suiteAlgs(u.Cipher) {
				suiteRefs = append(suiteRefs, b.algorithm(a))
			}
		} else if u.Cipher != "" {
			prim := "block-cipher"
			if strings.Contains(u.Cipher, "gcm") || strings.Contains(u.Cipher, "poly1305") {
				prim = "ae"
			}
			suiteRefs = append(suiteRefs, b.algorithm(alg{name: u.Cipher, primitive: prim, pqLevel: -1}))
		}
		if u.Cipher != "" {
			if b.suites[proto] == nil {
				b.suites[proto] = map[string][]string{}
			}
			b.suites[proto][u.Cipher] = suiteRefs
		}
		for _, r := range append(refs, suiteRefs...) {
			b.depend(wl, r)
			b.depend(proto, r)
		}
		b.prop(wl, "ariadne:observed", fmt.Sprintf(
			"%s %s role=%s endpoint=%s kex=%s kex_quantum=%s cipher=%s auth=%s count=%d client_offers_pq=%d first_seen=%s last_seen=%s",
			u.Protocol, dash(u.Version), u.Role, u.Endpoint, dash(u.Kex), u.KexQuantum, dash(u.Cipher), dash(u.Auth), u.Count,
			u.ClientOffersPQ, u.FirstSeen.UTC().Format(time.RFC3339), u.LastSeen.UTC().Format(time.RFC3339)))
	}

	for _, o := range in.LibraryOps {
		wl := b.workload(o.Workload.Name())
		primitive := opPrimitive(o.Op)
		if u := strings.ToUpper(o.Algorithm); o.Op == "cipher" {
			switch {
			case strings.HasPrefix(u, "RSA"), strings.HasPrefix(u, "ECIES"), strings.HasPrefix(u, "ELGAMAL"):
				primitive = "pke"
			case strings.Contains(u, "GCM"), strings.Contains(u, "CCM"), strings.Contains(u, "POLY1305"), strings.Contains(u, "-OCB"),
				strings.Contains(u, "-EAX"), strings.Contains(u, "-SIV"), strings.HasPrefix(u, "AEGIS"):
				primitive = "ae"
			case strings.HasPrefix(u, "CHACHA"), strings.HasPrefix(u, "RC4"), strings.HasPrefix(u, "ARCFOUR"), strings.HasPrefix(u, "SALSA20"):
				primitive = "stream-cipher"
			}
		}
		if o.Op == "digest" && strings.HasPrefix(strings.ToUpper(o.Algorithm), "SHAKE") {
			primitive = "xof"
		}
		ref := b.algorithm(publicKey(o.Algorithm, primitive))
		b.depend(wl, ref)
		if o.Untimed {
			count := "count"
			if o.Requests {
				count = "requests"
			}
			if o.Sampled {
				count = "sampled_count"
			}
			b.prop(wl, "ariadne:observed", fmt.Sprintf("%s %s op=%s algorithm=%s quantum=%s %s=%d",
				strings.TrimSpace(o.Library+" "+o.Provider), o.Layout, o.Op, o.Algorithm, dash(o.Quantum), count, o.Count))
			continue
		}
		b.prop(wl, "ariadne:observed", fmt.Sprintf("%s %s op=%s algorithm=%s quantum=%s count=%d mean_us=%.1f latency_reliable=%t",
			o.Library, o.Layout, o.Op, o.Algorithm, dash(o.Quantum), o.Count, o.MeanMicros, o.LatencyReliable))
	}

	for _, l := range in.Libraries {
		wl := b.workload(l.Workload.Name())
		for _, name := range l.Libraries {
			ref := b.add(component{Type: "library", BOMRef: "library:" + name, Name: name,
				Description: "Crypto implementation found loaded in a running process. Calls inside it are not observed unless a probe is enabled."})
			b.depend(wl, ref)
		}
	}

	// One kernel, or with many hosts one per host.
	kernels := map[string]inventory.Meta{}
	for _, m := range in.Hosts {
		kernels[m.Host] = m
	}
	for _, k := range in.Kernel {
		if k.Subsystem == "fips-mode" {
			continue
		}
		var kernelRef string
		if len(in.Hosts) == 0 {
			name := "Linux kernel"
			if in.Meta.Kernel != "" {
				name += " " + in.Meta.Kernel
			}
			kernelRef = b.add(component{Type: "operating-system", BOMRef: "kernel", Name: name})
		} else {
			name := "Linux kernel"
			if v := kernels[k.Host].Kernel; v != "" {
				name += " " + v
			}
			kernelRef = b.add(component{Type: "operating-system", BOMRef: "kernel:" + k.Host, Name: name + " on " + k.Host})
			if c := b.comps[kernelRef]; len(c.Properties) == 0 {
				b.prop(kernelRef, "ariadne:host", k.Host)
			}
		}
		owner := kernelRef
		if k.Subsystem == "wireguard" || k.Subsystem == "ipsec" {
			owner = b.protocol(k.Subsystem, "")
			b.depend(kernelRef, owner)
		}
		var names []string
		for _, a := range k.Algorithms {
			prim := kernelPrimitive(a.Use)
			if prim == "" {
				continue
			}
			x := alg{name: a.Name, primitive: prim, pqLevel: -1}
			if a.Quantum != "" {
				x = publicKey(a.Name, prim)
				if x.pqLevel < 0 && a.Quantum == "vulnerable" {
					x.pqLevel = 0
				}
			}
			if a.KeyBits > 0 {
				x.paramSet = fmt.Sprint(a.KeyBits)
				// The same algorithm at another key size is another asset.
				x.name = fmt.Sprintf("%s (%d-bit key)", a.Name, a.KeyBits)
			}
			ref := b.algorithm(x)
			b.depend(owner, ref)
			b.depend(kernelRef, ref)
			names = append(names, a.Use+"="+a.Name)
		}
		b.prop(kernelRef, "ariadne:observed", strings.TrimSpace(fmt.Sprintf("%s object=%s %s users=%d source=%s %s",
			k.Subsystem, dash(k.Object), strings.Join(names, " "), k.Count, k.Source, k.Note)))
	}

	for proto, suites := range b.suites {
		pp := b.comps[proto].CryptoProperties.ProtocolProperties
		for _, name := range sortedKeys(suites) {
			pp.CipherSuites = append(pp.CipherSuites, cipherSuite{Name: name, Algorithms: suites[name]})
		}
	}

	var out bom
	out.BOMFormat, out.SpecVersion, out.Version = "CycloneDX", "1.6", 1
	out.SerialNumber = in.Serial
	if out.SerialNumber == "" {
		out.SerialNumber = "urn:uuid:" + uuid4()
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	out.Metadata.Timestamp = now.UTC().Format(time.RFC3339)
	out.Metadata.Tools.Components = []component{{Type: "application", BOMRef: "tool:ariadne", Name: "ariadne"}}
	host := in.Meta.Host
	if host == "" {
		host = "unknown-host"
	}
	out.Metadata.Component = component{Type: "device", BOMRef: "host", Name: host}
	if len(in.Hosts) > 0 {
		out.Metadata.Component = component{Type: "device", BOMRef: "fleet", Name: fmt.Sprintf("%d hosts", len(in.Hosts))}
		for _, m := range in.Hosts {
			out.Metadata.Component.Properties = append(out.Metadata.Component.Properties, property{"ariadne:host", m.Host})
		}
	}
	out.Metadata.Properties = []property{
		{"ariadne:evidence", "runtime observation; absence of an asset means it was not observed in the window, not that it is unused"},
	}
	if in.Window != "" {
		out.Metadata.Properties = append(out.Metadata.Properties, property{"ariadne:observation-window", in.Window})
	}
	if len(in.Meta.Sources) > 0 {
		out.Metadata.Properties = append(out.Metadata.Properties, property{"ariadne:sources", strings.Join(in.Meta.Sources, ",")})
	}
	for _, k := range in.Kernel {
		if k.Subsystem == "fips-mode" {
			v := k.Object
			if len(in.Hosts) > 0 {
				v = k.Host + ": " + v
			}
			out.Metadata.Properties = append(out.Metadata.Properties, property{"ariadne:kernel-fips-mode", v})
		}
	}
	for _, g := range in.Gaps {
		out.Metadata.Properties = append(out.Metadata.Properties, property{"ariadne:not-covered", g})
	}

	var top []string
	out.Components = []component{}
	for _, ref := range sortedKeys(b.comps) {
		c := b.comps[ref]
		out.Components = append(out.Components, *c)
		if c.Type == "application" || c.Type == "operating-system" {
			top = append(top, ref)
		}
	}
	out.Dependencies = []dependency{{Ref: "host", DependsOn: top}}
	for _, ref := range sortedKeys(b.deps) {
		out.Dependencies = append(out.Dependencies, dependency{Ref: ref, DependsOn: sortedKeys(b.deps[ref])})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func uuid4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
