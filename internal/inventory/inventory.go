// Package inventory defines what Ariadne records about observed cryptography
// and how individual observations are aggregated into usage records.
package inventory

import (
	"path/filepath"
	"time"
)

// Quantum status of a key establishment.
const (
	QuantumHybrid     = "pq-hybrid"  // classical + post-quantum KEM
	QuantumVulnerable = "vulnerable" // classical only
	QuantumUnknown    = "unknown"    // the negotiated method was not observed
)

// Workload identifies the process that owns a socket.
type Workload struct {
	PID       int    `json:"pid,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Exe       string `json:"exe,omitempty"`
	UID       *int   `json:"uid,omitempty"`
	Cgroup    string `json:"cgroup,omitempty"`
	Unit      string `json:"unit,omitempty"`
	Container string `json:"container,omitempty"`
}

// Name is the most stable human-readable identity available: container,
// systemd service, executable, then command name. Session scopes are skipped
// because they name a login, not a workload.
func (w Workload) Name() string {
	switch {
	case w.Container != "":
		return "container:" + w.Container[:12]
	case filepath.Ext(w.Unit) == ".service":
		return w.Unit
	case w.Exe != "":
		return w.Exe
	case w.Comm != "":
		return w.Comm
	}
	return "unknown"
}

// Handshake is one observed protocol handshake on one local socket. A
// connection between two local processes yields two Handshakes, one per role.
type Handshake struct {
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"` // "tls" or "ssh"
	Role     string    `json:"role"`     // "client" or "server"
	Local    string    `json:"local"`
	Remote   string    `json:"remote"`
	Workload Workload  `json:"workload"`
	// KexQuantum classifies the negotiated key establishment.
	KexQuantum string `json:"kex_quantum"`
	// ClientOffersPQ reports whether the client side offered any post-quantum
	// key exchange, whatever was finally negotiated.
	ClientOffersPQ bool `json:"client_offers_pq"`
	TLS            *TLS `json:"tls,omitempty"`
	SSH            *SSH `json:"ssh,omitempty"`
	// Partial lists reasons the observation is incomplete.
	Partial []string `json:"partial,omitempty"`
}

// TLS holds TLS handshake parameters.
type TLS struct {
	Version     string   `json:"version,omitempty"`
	CipherSuite string   `json:"cipher_suite,omitempty"`
	Group       string   `json:"group,omitempty"`
	HelloRetry  bool     `json:"hello_retry,omitempty"`
	Resumed     bool     `json:"resumed,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`

	OfferedVersions  []string `json:"offered_versions,omitempty"`
	OfferedGroups    []string `json:"offered_groups,omitempty"`
	OfferedKeyShares []string `json:"offered_key_shares,omitempty"`
	OfferedSigAlgs   []string `json:"offered_sig_algs,omitempty"`

	ClientHelloBytes int `json:"client_hello_bytes,omitempty"`
	// HelloLatencyMS is the time from the first ClientHello byte to the first
	// ServerHello byte as seen at this socket.
	HelloLatencyMS float64 `json:"hello_latency_ms,omitempty"`

	// ServerCert and KexSigAlg are only visible for TLS 1.2 and earlier.
	ServerCert *Cert  `json:"server_cert,omitempty"`
	KexSigAlg  string `json:"kex_sig_alg,omitempty"`
}

// Cert describes a server leaf certificate. Subject names are deliberately
// not recorded.
type Cert struct {
	KeyAlg   string    `json:"key_alg"`
	KeyBits  int       `json:"key_bits,omitempty"`
	SigAlg   string    `json:"sig_alg"`
	NotAfter time.Time `json:"not_after"`
	ChainLen int       `json:"chain_len"`
	Bytes    int       `json:"bytes"`
}

// SSH holds SSH handshake parameters.
type SSH struct {
	ClientBanner string `json:"client_banner,omitempty"`
	ServerBanner string `json:"server_banner,omitempty"`
	Kex          string `json:"kex,omitempty"`
	HostKey      string `json:"host_key,omitempty"`
	CipherC2S    string `json:"cipher_c2s,omitempty"`
	CipherS2C    string `json:"cipher_s2c,omitempty"`
	MACC2S       string `json:"mac_c2s,omitempty"`
	MACS2C       string `json:"mac_s2c,omitempty"`

	OfferedKex []string `json:"offered_kex,omitempty"`
}

// KernelUse is one use of cryptography inside the kernel: a transform
// allocated through the crypto API, or a configured object such as an IPsec
// security association or an encrypted block device.
type KernelUse struct {
	Time      time.Time `json:"time"`
	Subsystem string    `json:"subsystem"` // crypto-api, ipsec, wireguard, dm-crypt, ktls, af-alg
	// Object identifies the configured thing, when there is one: an SA, an
	// interface, a mapped device.
	Object     string      `json:"object,omitempty"`
	Algorithms []KernelAlg `json:"algorithms,omitempty"`
	// Comm is the task that was running when the kernel allocated the
	// transform. It is often the requesting process, but can be a kernel
	// worker.
	Comm   string `json:"comm,omitempty"`
	Count  uint64 `json:"count,omitempty"`
	Source string `json:"source"` // "event" or "snapshot"
	Note   string `json:"note,omitempty"`
}

// KernelAlg is one algorithm in a KernelUse.
type KernelAlg struct {
	Use     string `json:"use"` // cipher, aead, hash, signature, key-agreement, ...
	Name    string `json:"name"`
	KeyBits int    `json:"key_bits,omitempty"`
	// Quantum is "vulnerable" for classical public-key algorithms, "pq" for
	// post-quantum ones, and empty for symmetric algorithms.
	Quantum string `json:"quantum,omitempty"`
}

// Library records that a workload has a cryptographic implementation loaded
// which Ariadne does not observe from the inside. Its protocol handshakes are
// still seen on the wire.
type Library struct {
	Time      time.Time `json:"time"`
	Workload  Workload  `json:"workload"`
	Processes int       `json:"processes"`
	// Libraries are short names: openssl, gnutls, nss, go, jvm, ...
	Libraries []string `json:"libraries"`
}
