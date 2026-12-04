package policy

import (
	"net"
	"strconv"
	"strings"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Fact is one observation flattened into named fields, so rules and
// expectations can be written without knowing the record types.
type Fact struct {
	Fields map[string]string
	// Weight is how many real-world events the fact stands for: 1 for a
	// handshake or a kernel object, the operation count for a library record.
	Weight uint64
	// Subject says who and what, for listing under a finding.
	Subject string
}

// FieldDocs documents every fact field, per kind. It is the reference for
// people writing profiles and is printed by `ariadne verify --fields`.
var FieldDocs = map[string][][2]string{
	"handshake": {
		{"protocol", "tls, quic, ssh or ike"},
		{"role", "client or server (this host's side)"},
		{"workload", "Kubernetes workload (k8s:NAMESPACE/KIND/NAME/CONTAINER), container, systemd service or executable"},
		{"namespace", "Kubernetes namespace; empty outside Kubernetes"},
		{"host", "host the handshake was seen on"},
		{"endpoint", "server name or address and port (client), or :port (server)"},
		{"version", "TLSv1.3, TLSv1.2, ...; 2.0 for SSH; IKEv2 or IKEv1"},
		{"kex", "TLS group, SSH key exchange method, or IKE key exchanges joined with +; empty if not observed"},
		{"kex_quantum", "pq, pq-hybrid, pq-psk, vulnerable or unknown"},
		{"cipher", "TLS cipher suite, SSH client-to-server cipher, or IKE encryption transform"},
		{"upgraded", "true if TLS began after other data (STARTTLS, database upgrade, proxy tunnel)"},
		{"prf", "IKE pseudo-random function"},
		{"integrity", "IKE integrity transform; empty with an AEAD cipher"},
		{"ike_mode", "main or aggressive (IKEv1)"},
		{"ike_auth", "IKEv1 authentication method: psk, rsa-sig, xauth-psk, ...; IKEv2 hides it"},
		{"forward_secrecy", "true, false or unknown (TLS)"},
		{"client_offers_pq", "true if the client offered any post-quantum key exchange"},
		{"resumed", "true for a resumed TLS session"},
		{"auth_key", "server certificate key type (TLS 1.2 and earlier): RSA, ECDSA, Ed25519"},
		{"auth_bits", "server certificate key size in bits"},
		{"cert_sig", "server certificate signature algorithm, e.g. SHA256-RSA"},
		{"kex_sig", "signature scheme on the TLS 1.2 key exchange"},
		{"host_key", "SSH host key algorithm"},
		{"mac", "SSH client-to-server MAC"},
	},
	"kernel": {
		{"host", "host the kernel belongs to"},
		{"subsystem", "crypto-api, ipsec, wireguard, dm-crypt, ktls, af-alg"},
		{"object", "interface, mapped device or SA"},
		{"use", "cipher, aead, hash, kdf, key-agreement, signature, ..."},
		{"algorithm", "kernel algorithm name"},
		{"key_bits", "key size in bits, when known"},
		{"quantum", "vulnerable or pq for public-key algorithms"},
		{"format", "LUKS1 or LUKS2 for dm-crypt"},
	},
	"library-op": {
		{"workload", "Kubernetes workload (k8s:NAMESPACE/KIND/NAME/CONTAINER), container, systemd service or executable"},
		{"namespace", "Kubernetes namespace; empty outside Kubernetes"},
		{"library", "openssl, go, java, boringssl, or from Rust programs aws-lc, ring, or a pure-Rust crate (elliptic-curve, ecdsa, rsa, ml-kem, ed25519-dalek, x25519-dalek)"},
		{"provider", "from a JVM, the security provider that supplied the algorithm, e.g. SunEC or BC"},
		{"op", "keygen, key-agreement, encapsulate, decapsulate, sign, verify, encrypt, decrypt, kdf, mac; cipher and digest (a symmetric key's or a digest's setup, from OpenSSL and BoringSSL); from a JVM, where what is seen is a request for an algorithm, also signature, kem, cipher, digest"},
		{"algorithm", "e.g. RSA, EC, X25519, ML-DSA-65, X25519MLKEM768; from Go and Rust programs also ECDSA-P-256, ECDH-P-384, EC-P-256 (a key generated for either), ML-KEM-768"},
		{"quantum", "vulnerable, pq-hybrid or pq; for ciphers and digests from OpenSSL and BoringSSL, symmetric-ok or symmetric-weak"},
		{"sampled", "true where the count is from short sampling windows: the setup of digests, and of ciphers by functions called per record"},
	},
}

// FromHandshake flattens a handshake.
func FromHandshake(h inventory.Handshake) Fact {
	f := map[string]string{
		"kind": "handshake", "protocol": h.Protocol, "role": h.Role, "workload": h.Workload.Name(), "namespace": h.Workload.Namespace, "host": h.Workload.Host,
		"kex_quantum": h.KexQuantum, "client_offers_pq": strconv.FormatBool(h.ClientOffersPQ),
	}
	endpoint := h.Remote
	if h.Role == "server" {
		if _, port, err := net.SplitHostPort(h.Local); err == nil {
			endpoint = ":" + port
		}
	}
	switch {
	case h.TLS != nil:
		t := h.TLS
		f["version"], f["kex"], f["cipher"] = t.Version, t.Group, t.CipherSuite
		f["resumed"] = strconv.FormatBool(t.Resumed)
		f["upgraded"] = strconv.FormatBool(t.Upgraded)
		if h.Role == "client" && t.SNI != "" {
			if _, port, err := net.SplitHostPort(h.Remote); err == nil {
				endpoint = net.JoinHostPort(t.SNI, port)
			}
		}
		if c := t.ServerCert; c != nil {
			f["auth_key"], f["cert_sig"] = c.KeyAlg, c.SigAlg
			if c.KeyBits > 0 {
				f["auth_bits"] = strconv.Itoa(c.KeyBits)
			}
		}
		if t.KexSigAlg != "" {
			f["kex_sig"] = t.KexSigAlg
		}
		f["forward_secrecy"] = forwardSecrecy(t)
	case h.IKE != nil:
		i := h.IKE
		f["version"], f["kex"], f["cipher"], f["prf"], f["integrity"] = i.Version, i.Kex(), i.Encr, i.PRF, i.Integrity
		f["ike_mode"], f["ike_auth"] = i.Mode, i.Auth
	case h.SSH != nil:
		s := h.SSH
		f["version"], f["kex"], f["cipher"], f["host_key"], f["mac"] = "2.0", s.Kex, s.CipherC2S, s.HostKey, s.MACC2S
	}
	f["endpoint"] = endpoint
	return Fact{Fields: f, Weight: 1, Subject: f["workload"] + " " + h.Role + " " + endpoint}
}

func forwardSecrecy(t *inventory.TLS) string {
	switch {
	case t.Version == "":
		return "unknown"
	case t.Version == "TLSv1.3", t.Group != "":
		return "true"
	case strings.Contains(t.CipherSuite, "DHE"):
		return "true"
	case t.ServerCert != nil:
		// A full handshake with no ephemeral exchange: static RSA.
		return "false"
	}
	return "unknown" // resumed, or partially observed
}

// FromKernel flattens a kernel record into one fact per algorithm, or a
// single fact if it lists none.
func FromKernel(k inventory.KernelUse) []Fact {
	base := map[string]string{"kind": "kernel", "subsystem": k.Subsystem, "object": k.Object, "host": k.Host}
	if k.Subsystem == "dm-crypt" && strings.HasPrefix(k.Note, "LUKS") {
		base["format"] = strings.TrimSuffix(strings.Fields(k.Note)[0], ";")
	}
	subject := strings.TrimSpace("kernel " + k.Subsystem + " " + k.Object)
	if k.Host != "" {
		subject += " on " + k.Host
	}
	if len(k.Algorithms) == 0 {
		return []Fact{{Fields: base, Weight: 1, Subject: subject}}
	}
	out := make([]Fact, 0, len(k.Algorithms))
	for _, a := range k.Algorithms {
		f := map[string]string{"use": a.Use, "algorithm": a.Name, "quantum": a.Quantum}
		for key, v := range base {
			f[key] = v
		}
		if a.KeyBits > 0 {
			f["key_bits"] = strconv.Itoa(a.KeyBits)
		}
		out = append(out, Fact{Fields: f, Weight: 1, Subject: subject + " " + a.Use + " " + a.Name})
	}
	return out
}

// FromLibraryOp flattens a library operation record.
func FromLibraryOp(o inventory.LibraryOp) Fact {
	w := o.Workload.Name()
	return Fact{
		Fields: map[string]string{"kind": "library-op", "workload": w, "namespace": o.Workload.Namespace, "library": o.Library, "op": o.Op,
			"algorithm": o.Algorithm, "quantum": o.Quantum, "provider": o.Provider, "sampled": strconv.FormatBool(o.Sampled)},
		Weight:  o.Count,
		Subject: w + " " + o.Library + " " + o.Op + " " + o.Algorithm,
	}
}
