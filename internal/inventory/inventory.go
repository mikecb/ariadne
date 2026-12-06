// Package inventory defines what Ariadne records about observed cryptography
// and how individual observations are aggregated into usage records.
package inventory

import (
	"math"
	"path/filepath"
	"time"
)

// Quantum status of a key establishment.
const (
	QuantumPQ         = "pq"         // post-quantum KEM alone
	QuantumHybrid     = "pq-hybrid"  // classical + post-quantum KEM
	QuantumVulnerable = "vulnerable" // classical only
	QuantumPSK        = "pq-psk"     // classical exchange mixed with a pre-shared key (IKE PPK)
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
	// In Kubernetes: the pod's namespace, what runs the pod ("deployment/web",
	// "daemonset/agent", or "pod/NAME" for a pod nothing manages), and the
	// container's name in the pod.
	Namespace     string `json:"namespace,omitempty"`
	Controller    string `json:"controller,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	// Host is the machine the process ran on. Agents leave it out, since a
	// capture's meta record names the host; a reader fills it in, so that
	// records from many hosts can be told apart. It is not part of Name:
	// the same service on many hosts is one workload.
	Host string `json:"host,omitempty"`
}

// Name is the most stable human-readable identity available: Kubernetes
// workload and container, container, systemd service, executable, then
// command name. Replicas of one Kubernetes workload share a name. Session
// scopes are skipped because they name a login, not a workload.
func (w Workload) Name() string {
	switch {
	case w.Namespace != "" && w.Controller != "":
		if w.ContainerName == "" {
			return "k8s:" + w.Namespace + "/" + w.Controller
		}
		return "k8s:" + w.Namespace + "/" + w.Controller + "/" + w.ContainerName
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
	Protocol string    `json:"protocol"` // "tls", "quic", "ssh" or "ike"
	Role     string    `json:"role"`     // "client" or "server"
	Local    string    `json:"local"`
	Remote   string    `json:"remote"`
	Workload Workload  `json:"workload"`
	// KexQuantum classifies the negotiated key establishment.
	KexQuantum string `json:"kex_quantum"`
	// ClientOffersPQ reports whether the client side offered any post-quantum
	// key exchange, whatever was finally negotiated.
	ClientOffersPQ bool `json:"client_offers_pq"`
	// TLS is set for "tls" and for "quic", whose handshake is TLS 1.3.
	TLS *TLS `json:"tls,omitempty"`
	SSH *SSH `json:"ssh,omitempty"`
	IKE *IKE `json:"ike,omitempty"`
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
	// Upgraded reports that TLS began after other data on the connection:
	// STARTTLS, a database's TLS upgrade, or a tunnel through a proxy.
	Upgraded bool `json:"upgraded,omitempty"`
	// QUICVersion is set when the handshake was carried by QUIC.
	QUICVersion string `json:"quic_version,omitempty"`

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

// IKE holds what the first, cleartext exchange of an IKE negotiation shows.
// Authentication happens later, encrypted, and is not visible.
type IKE struct {
	Version   string   `json:"version"` // "IKEv2" or "IKEv1"
	Encr      string   `json:"encr,omitempty"`
	PRF       string   `json:"prf,omitempty"`
	Integrity string   `json:"integrity,omitempty"`
	KE        string   `json:"ke,omitempty"`
	AddKE     []string `json:"additional_ke,omitempty"` // RFC 9370 additional key exchanges
	// PPK reports that both sides signalled a post-quantum pre-shared key.
	PPK          bool     `json:"ppk,omitempty"`
	OfferedKE    []string `json:"offered_ke,omitempty"`
	OfferedAddKE []string `json:"offered_additional_ke,omitempty"`
	// Mode and Auth are IKEv1 only: "main" or "aggressive", and the
	// authentication method, which IKEv1 negotiates in the clear.
	Mode string `json:"mode,omitempty"`
	Auth string `json:"auth,omitempty"`
	// Retried reports that the responder first asked the initiator to start
	// again, with another key-exchange method or a cookie.
	Retried bool `json:"retried,omitempty"`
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
	// Host is filled in by a reader, as for Workload.
	Host string `json:"host,omitempty"`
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

// LibraryOp aggregates one kind of public-key operation performed inside a
// crypto library by an opted-in workload.
type LibraryOp struct {
	Time     time.Time `json:"time"`
	Workload Workload  `json:"workload"`
	Library  string    `json:"library"` // "openssl", "go", "java", "aws-lc", "ring", "boringssl", "nettle", "nss", ...
	// Layout is the struct layout family the probes used for OpenSSL ("1.1",
	// "3" or "4"), the Go version for a Go program, the JDK version for a
	// JVM, and for a Rust program the version of the crate that built the
	// library (aws-lc-sys or ring), libhogweed's for Nettle, and
	// leancrypto's and NSS's own.
	Layout string `json:"layout"`
	// Provider is the Java security provider that supplied the algorithm,
	// e.g. "SunEC" or "BC".
	Provider string `json:"provider,omitempty"`
	// Op is keygen, key-agreement, encapsulate, decapsulate, sign, verify,
	// encrypt, decrypt, kdf or mac. From a JVM, where what is seen is a
	// request for an algorithm and not its use, it can also be signature,
	// kem, cipher or digest.
	Op        string `json:"op"`
	Algorithm string `json:"algorithm"`
	// Quantum is "vulnerable", "pq-hybrid" or "pq" for public-key
	// algorithms and empty for KDFs and MACs.
	Quantum string `json:"quantum,omitempty"`
	Count   uint64 `json:"count"`
	// Latencies include probe overhead. When LatencyReliable is false the
	// overhead is of the same order as the operation itself and the numbers
	// are only good for spotting large changes.
	MeanMicros float64 `json:"mean_us"`
	P50Micros  float64 `json:"p50_us"` // upper bound of the bucket holding the median
	P99Micros  float64 `json:"p99_us"`
	// ProbeOverheadMicros estimates the probe time inside each measured
	// operation. It is larger for operations that make nested probed calls,
	// such as hybrid KEMs.
	ProbeOverheadMicros float64 `json:"probe_overhead_us"`
	LatencyReliable     bool    `json:"latency_reliable"`
	// Untimed is true where operations can only be counted (Go programs):
	// the latency fields are then empty, not zero measurements.
	Untimed bool `json:"untimed,omitempty"`
	// Requests is true where Count is how often the algorithm was asked
	// for (JVMs), which is at most once per operation and often less.
	Requests bool `json:"requests,omitempty"`
	// Sampled is true where Count is what was seen in short sampling
	// windows (the setup of digests, and of ciphers by functions a record
	// layer calls per record): a lower bound, telling which algorithms are
	// in use rather than how often.
	Sampled bool `json:"sampled,omitempty"`
	// Log2NS[i] counts operations that took [2^i, 2^(i+1)) nanoseconds.
	Log2NS []uint64 `json:"log2_ns,omitempty"`
}

// Key identifies what a LibraryOp counts, within one host and run.
func (o LibraryOp) Key() string {
	k := o.Workload.Name() + "\x00" + o.Library + "\x00" + o.Layout + "\x00" + o.Op + "\x00" + o.Algorithm + "\x00" + o.Provider
	if o.Sampled {
		k += "\x00sampled"
	}
	return k
}

// Meta describes the capture a file came from. It is written once at the
// start of every capture.
type Meta struct {
	Time time.Time `json:"time"`
	// Run identifies one run of the agent. Cumulative records (library
	// operations) restart from zero in each run, so readers total them per
	// run before adding runs together.
	Run    string `json:"run,omitempty"`
	Host   string `json:"host"`
	Kernel string `json:"kernel,omitempty"`
	// Sources lists what was switched on, so a reader knows what an absence
	// means: wire, kernel, ipsec, libraries, openssl-probes, java, kernel-events.
	Sources []string `json:"sources,omitempty"`
}

// Log2Quantile returns the upper bound, in microseconds, of the log2
// nanosecond bucket that contains the q-th quantile of total observations.
func Log2Quantile(hist []uint64, total uint64, q float64) float64 {
	want := uint64(math.Ceil(q * float64(total)))
	var cum uint64
	for i, n := range hist {
		cum += n
		if cum >= want && n > 0 {
			return math.Round(math.Ldexp(1, i+1)/1e3*10) / 10
		}
	}
	return 0
}

// Merge adds another record for the same workload, operation and algorithm,
// for example from an earlier run of the agent.
func (o LibraryOp) Merge(p LibraryOp) LibraryOp {
	total := o.Count + p.Count
	if total == 0 {
		return o
	}
	wo, wp := float64(o.Count)/float64(total), float64(p.Count)/float64(total)
	o.MeanMicros = math.Round((o.MeanMicros*wo+p.MeanMicros*wp)*10) / 10
	o.ProbeOverheadMicros = math.Round((o.ProbeOverheadMicros*wo+p.ProbeOverheadMicros*wp)*10) / 10
	hist := make([]uint64, max(len(o.Log2NS), len(p.Log2NS)))
	for i := range hist {
		if i < len(o.Log2NS) {
			hist[i] += o.Log2NS[i]
		}
		if i < len(p.Log2NS) {
			hist[i] += p.Log2NS[i]
		}
	}
	o.Log2NS, o.Count = hist, total
	o.P50Micros, o.P99Micros = Log2Quantile(hist, total, 0.50), Log2Quantile(hist, total, 0.99)
	o.LatencyReliable = o.MeanMicros >= 5*o.ProbeOverheadMicros
	if !p.Time.IsZero() && (o.Time.IsZero() || p.Time.Before(o.Time)) {
		o.Time = p.Time
	}
	return o
}

// Kex joins the key exchange and any additional exchanges, e.g.
// "curve25519+ml-kem-768".
func (i *IKE) Kex() string {
	out := i.KE
	for _, a := range i.AddKE {
		out += "+" + a
	}
	return out
}
