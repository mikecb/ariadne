// Command ariadne observes the cryptography actually used on a Linux host.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mikecb/ariadne/internal/attribution"
	"github.com/mikecb/ariadne/internal/cbom"
	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/jvm"
	"github.com/mikecb/ariadne/internal/kcrypto"
	"github.com/mikecb/ariadne/internal/kube"
	"github.com/mikecb/ariadne/internal/libscan"
	"github.com/mikecb/ariadne/internal/metrics"
	"github.com/mikecb/ariadne/internal/ossl"
	"github.com/mikecb/ariadne/internal/otlp"
	"github.com/mikecb/ariadne/internal/policy"
	"github.com/mikecb/ariadne/internal/store"
	"github.com/mikecb/ariadne/internal/wire"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ariadne observes the cryptography actually used on this host.

Usage:
  ariadne run [flags] [-- command [args...]]   capture until interrupted, for a duration,
                                               or while a command runs
  ariadne report [flags] CAPTURE               summarise a capture as a table or a CycloneDX CBOM
  ariadne verify [flags] CAPTURE               check a capture against policy profiles and
                                               expectations; exits 1 if it does not pass
  ariadne aggregate [flags]                    receive records from many agents (run --otlp)
                                               and keep them as a fleet store
  ariadne doctor                               check what this host supports and what probes cost
  ariadne version

CAPTURE is a file written by "run --jsonl", a directory written by "run --store",
or a fleet store written by "aggregate".

Run "ariadne run -h" for flags. Capturing needs root (or CAP_BPF, CAP_PERFMON
and CAP_NET_ADMIN) and a cgroup v2 mount.
`

// Things no source can see, stated on every report so the inventory is not
// mistaken for complete.
var coverageGaps = []string{
	"TLS 1.3 certificate and signature algorithms (encrypted on the wire)",
	"connections established before the capture started, and TLS that begins later in a connection than --tls-upgrade-packets looks",
	"IKEv2 authentication methods (encrypted), WireGuard pre-shared keys, fscrypt, and plain (non-LUKS) dm-crypt ciphers",
}

// sourceGaps lists what a capture could not see, given which sources it had
// on: has reports whether a source (as named in inventory.Meta.Sources) was
// on throughout, and whether it was on for part of the capture only (some
// runs or hosts of a stored capture). interval is the poll interval when it
// is known.
func sourceGaps(has func(source string) (all, some bool), interval string) []string {
	poll := "poll interval"
	if interval != "" {
		poll = interval + " " + poll
	}
	var gaps []string
	// off adds what is missed without a source, on what is missed even with it.
	off := func(source, gap string) {
		if all, some := has(source); some {
			gaps = append(gaps, "in the runs or on the hosts without it: "+gap)
		} else if !all {
			gaps = append(gaps, gap)
		}
	}
	on := func(source, gap string) {
		if all, some := has(source); all || some {
			gaps = append(gaps, gap)
		}
	}
	kernel, kernelSome := has("kernel")
	if kernel || kernelSome {
		off("kernel-events", "kernel transforms that live for less than the "+poll+", and which process uses a kernel algorithm")
	}
	on("java", "in JVMs: how often an algorithm is used (the count is how often it was asked for, and an object asked for once can be used many times), key sizes and curves, anything a JVM did before its recording started or after its last collection, and JDK 8")
	off("java", "which algorithms JVMs use outside handshakes (off by default; enable per workload with --java)")
	on("openssl-probes", "OpenSSL, Go, Rust, BoringSSL, GnuTLS, NSS, libgcrypt, libsodium, Mbed TLS and wolfSSL operations in processes that started and exited within one "+poll+"; GnuTLS's GOST algorithms; in NSS, the curve of a signing key; in libgcrypt, the curve of a key that does not name it first; in wolfSSL, the parameter set of an ML-DSA call with a context; Rust programs and programs with BoringSSL linked in that are stripped; Rust programs that use other crypto crates; in pure-Rust crates, operations the compiler inlined, and curves in programs built with the older symbol mangling; in Go programs, the mode of an AES key, x/crypto's ChaCha20-Poly1305 outside crypto/tls, and single DES where it was inlined; RustCrypto's block ciphers other than AES and DES, and its CFB8 and PCBC modes; GnuTLS's own AES code (used where the CPU has AES instructions), and Mbed TLS's PSA interface, how often a digest or a per-record cipher setup runs (seen only in sampling windows), and in OpenSSL, TLS record keys outside those windows; key sizes; in Go programs, how long operations take, and operations the compiler inlined")
	on("openssl-probes", "calls inside userspace crypto libraries in processes that carry no probes, and inside libraries the probes do not know")
	// Without the probes, a library's calls are only seen in a recorded JVM.
	calls := "calls inside userspace crypto libraries"
	if all, some := has("java"); all || some {
		calls += ", other than in the recorded JVMs"
	}
	calls += ", including all crypto that is not a TLS or SSH handshake"
	if all, some := has("libraries"); all || some {
		calls += " (the libraries loaded are listed above)"
	}
	off("openssl-probes", calls)
	off("libraries", "which crypto libraries processes have loaded (disabled with --libraries=false)")
	if kernel || kernelSome {
		off("ipsec", "IPsec security associations (off by default; enable with --ipsec)")
	}
	off("kernel", "kernel crypto (disabled with --kernel=false)")
	return append(gaps, coverageGaps...)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "aggregate":
		err = cmdAggregate(os.Args[2:])
	case "verify":
		passed, verr := cmdVerify(os.Args[2:])
		if verr != nil {
			fmt.Fprintln(os.Stderr, "ariadne:", verr)
			os.Exit(2) // could not check, as opposed to checked and failed
		}
		if !passed {
			os.Exit(1)
		}
	case "doctor":
		if !cmdDoctor(os.Args[2:]) {
			os.Exit(1)
		}
	case "version", "--version":
		fmt.Println("ariadne", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ariadne:", err)
		os.Exit(1)
	}
}

// collector merges observations from all sources. Sources run on their own
// goroutines, so every method locks.
type collector struct {
	mu       sync.Mutex
	red      *inventory.Redactor
	out      *export.JSONL
	writeErr error

	agg     inventory.Aggregator
	kernel  map[string]inventory.KernelUse
	libs    map[string]inventory.Library
	libOps  map[string]inventory.LibraryOp
	probes  bool
	meta    inventory.Meta
	notices map[string]bool // problems worth stating on the report, deduplicated

	mHandshakes, mLatency, mHelloBytes, mKernel, mLibs, mOps, mOpSeconds *metrics.Metric
}

func newCollector(red *inventory.Redactor, out *export.JSONL, reg *metrics.Registry) *collector {
	return &collector{
		red: red, out: out,
		kernel: map[string]inventory.KernelUse{}, libs: map[string]inventory.Library{}, notices: map[string]bool{},
		libOps: map[string]inventory.LibraryOp{},
		mOps: reg.Counter("ariadne_library_ops_total", "Public-key operations inside a probed crypto library.",
			"workload", "library", "op", "algorithm", "quantum"),
		mOpSeconds: reg.Counter("ariadne_library_op_seconds_total", "Time spent in those operations, including probe overhead.",
			"workload", "library", "op", "algorithm", "quantum"),
		mHandshakes: reg.Counter("ariadne_handshakes_total", "TLS and SSH handshakes observed on the wire.",
			"workload", "protocol", "role", "version", "kex", "kex_quantum", "cipher"),
		mLatency: reg.Histogram("ariadne_tls_hello_latency_seconds", "Time from first ClientHello byte to first ServerHello byte.",
			[]float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5}, "workload", "role", "kex"),
		mHelloBytes: reg.Histogram("ariadne_tls_client_hello_bytes", "ClientHello message size.",
			[]float64{256, 512, 768, 1024, 1536, 2048, 4096, 8192}, "role", "client_offers_pq"),
		mKernel: reg.Gauge("ariadne_kernel_crypto_users", "Live users of an algorithm or object inside the kernel at the last poll.",
			"subsystem", "object", "use", "algorithm"),
		mLibs: reg.Gauge("ariadne_crypto_library_processes", "Processes of a workload with a crypto library loaded at the last scan.",
			"workload", "library"),
	}
}

func (c *collector) write(err error) {
	if err != nil && c.writeErr == nil {
		c.writeErr = err
	}
}

// reemit writes everything a reader needs to interpret a capture file on its
// own: the capture description and the current cumulative records. It is
// called, with the lock held, when the store starts a new day's file.
func (c *collector) reemit() {
	if c.out != nil {
		c.reemitTo(c.out)
	}
}

func (c *collector) reemitTo(out *export.JSONL) {
	c.write(out.Meta(c.meta))
	for _, k := range c.kernel {
		c.write(out.Kernel(k))
	}
	for _, l := range c.libs {
		c.write(out.Library(l))
	}
	for _, o := range c.libOps {
		c.write(out.LibraryOp(o))
	}
}

func (c *collector) notice(format string, a ...any) {
	c.mu.Lock()
	c.notices[fmt.Sprintf(format, a...)] = true
	c.mu.Unlock()
}

func (c *collector) handshake(h inventory.Handshake) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.red.Apply(&h)
	c.agg.Add(h)
	if c.out != nil {
		c.write(c.out.Handshake(h))
	}
	w := h.Workload.Name()
	switch {
	case h.TLS != nil:
		t := h.TLS
		c.mHandshakes.Add(1, w, h.Protocol, h.Role, t.Version, t.Group, h.KexQuantum, t.CipherSuite)
		if t.HelloLatencyMS > 0 {
			c.mLatency.Observe(t.HelloLatencyMS/1000, w, h.Role, t.Group)
		}
		if t.ClientHelloBytes > 0 {
			c.mHelloBytes.Observe(float64(t.ClientHelloBytes), h.Role, fmt.Sprint(h.ClientOffersPQ))
		}
	case h.SSH != nil:
		c.mHandshakes.Add(1, w, h.Protocol, h.Role, "2.0", h.SSH.Kex, h.KexQuantum, h.SSH.CipherC2S)
	}
}

// kernelPoll takes one complete view of kernel crypto. A record is written
// when it is new or has more users than ever seen before, so the capture file
// keeps the high-water mark without repeating itself.
func (c *collector) kernelPoll(uses []inventory.KernelUse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mKernel.Reset()
	for _, u := range uses {
		k := kcrypto.Key(u)
		prev, seen := c.kernel[k]
		if !seen || u.Count > prev.Count {
			if seen {
				u.Time = prev.Time // keep first-seen
			}
			c.kernel[k] = u
			if c.out != nil {
				c.write(c.out.Kernel(u))
			}
		}
		if u.Subsystem == "fips-mode" {
			continue
		}
		users := float64(max(u.Count, 1))
		if len(u.Algorithms) == 0 {
			c.mKernel.Set(users, u.Subsystem, u.Object, "", "")
		}
		for _, a := range u.Algorithms {
			c.mKernel.Set(users, u.Subsystem, u.Object, a.Use, a.Name)
		}
	}
}

// libraries merges library records. A full scan (fullScan) also replaces the
// gauge; single-process records seen in between only add to the inventory.
func (c *collector) libraries(libs []inventory.Library, fullScan bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fullScan {
		c.mLibs.Reset()
	}
	for _, l := range libs {
		name := l.Workload.Name()
		for _, lib := range l.Libraries {
			if fullScan {
				c.mLibs.Set(float64(l.Processes), name, lib)
			}
		}
		key := l.Workload.Host + "\x00" + name
		prev, seen := c.libs[key]
		merged := l
		if seen {
			set := map[string]bool{}
			for _, x := range append(prev.Libraries, l.Libraries...) {
				set[x] = true
			}
			merged.Libraries = merged.Libraries[:0:0]
			for x := range set {
				merged.Libraries = append(merged.Libraries, x)
			}
			sort.Strings(merged.Libraries)
			merged.Processes, merged.Time = max(prev.Processes, l.Processes), prev.Time
		}
		if !seen || len(merged.Libraries) > len(prev.Libraries) {
			if c.out != nil {
				c.write(c.out.Library(merged))
			}
		}
		c.libs[key] = merged
	}
}

// libraryOps takes cumulative operation records. A record is written when
// its count has grown, so the last line for a key in a capture is its total.
func (c *collector) libraryOps(ops []inventory.LibraryOp) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range ops {
		k := o.Key()
		prev, seen := c.libOps[k]
		if seen && o.Count <= prev.Count {
			continue
		}
		if seen {
			o.Time = prev.Time
		}
		c.libOps[k] = o
		if c.out != nil {
			c.write(c.out.LibraryOp(o))
		}
		name := o.Workload.Name()
		c.mOps.Set(float64(o.Count), name, o.Library, o.Op, o.Algorithm, o.Quantum)
		c.mOpSeconds.Set(o.MeanMicros*float64(o.Count)/1e6, name, o.Library, o.Op, o.Algorithm, o.Quantum)
	}
}

func (c *collector) report(window string, gaps []string) export.Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := export.Report{Usages: c.agg.Usages(), Window: window, ProbesOn: c.probes}
	for _, o := range c.libOps {
		r.LibraryOps = append(r.LibraryOps, o)
	}
	sort.Slice(r.LibraryOps, func(i, j int) bool { return r.LibraryOps[i].Key() < r.LibraryOps[j].Key() })
	for _, k := range c.kernel {
		r.Kernel = append(r.Kernel, k)
	}
	sort.Slice(r.Kernel, func(i, j int) bool { return kernelKey(r.Kernel[i]) < kernelKey(r.Kernel[j]) })
	for _, l := range c.libs {
		r.Libraries = append(r.Libraries, l)
	}
	sort.Slice(r.Libraries, func(i, j int) bool {
		a, b := r.Libraries[i], r.Libraries[j]
		if a.Workload.Host != b.Workload.Host {
			return a.Workload.Host < b.Workload.Host
		}
		return a.Workload.Name() < b.Workload.Name()
	})
	for n := range c.notices {
		r.Gaps = append(r.Gaps, n)
	}
	sort.Strings(r.Gaps)
	r.Gaps = append(r.Gaps, gaps...)
	return r
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	duration := fs.Duration("duration", 0, "stop after this long (default: until interrupted or the command exits)")
	jsonl := fs.String("jsonl", "", "write one JSON object per observation to this file (\"-\" for stdout)")
	storeDir := fs.String("store", "", "keep captures in this directory, one file per day, deleting old ones (for running as a service)")
	retention := fs.Duration("retention", 7*24*time.Hour, "with --store, delete capture files older than this (0 keeps everything)")
	peers := fs.String("peers", inventory.PeersHashed, "remote addresses: full, hashed or none")
	stateDir := fs.String("state-dir", "/var/lib/ariadne", "directory for the address-hashing salt")
	cgroup := fs.String("cgroup", "", "cgroup v2 directory to attach to (default: the cgroup v2 mount)")
	idle := fs.Duration("idle", 3*time.Second, "how long to wait for the rest of a handshake")
	upgradePackets := fs.Int("tls-upgrade-packets", 64, "how many packets of a connection that began as another protocol are checked for TLS starting late, as after STARTTLS (-1: all of them)")
	quiet := fs.Bool("quiet", false, "do not print the report")
	kernel := fs.Bool("kernel", true, "inventory kernel crypto (crypto API users, WireGuard, dm-crypt)")
	ipsec := fs.Bool("ipsec", false, "also list IPsec security associations; the kernel returns their keys with the listing, which Ariadne discards but does briefly hold in memory")
	kernelEvents := fs.Bool("kernel-events", false, "also hook kernel crypto allocation functions (experimental; not available on every host, see \"ariadne doctor\")")
	libs := fs.Bool("libraries", true, "list crypto libraries loaded by running processes")
	interval := fs.Duration("interval", 15*time.Second, "how often to poll kernel crypto and rescan libraries")
	var selectors, excluded []ossl.Selector
	probeMode := "auto"
	fs.Func("openssl-probe", "probe public-key operations inside OpenSSL, Go programs and Rust programs: auto (the default: every workload, but only where a probe hit is cheap on this host), all, none, or workloads as unit:NAME, exe:PATH, comm:NAME, container:ID, namespace:NAME, pid:N (repeatable)", func(v string) error {
		switch v {
		case "auto", "none":
			probeMode, selectors = v, nil
			return nil
		}
		s, err := ossl.ParseSelector(v)
		probeMode, selectors = "explicit", append(selectors, s)
		return err
	})
	fs.Func("openssl-probe-exclude", "never probe matching workloads; same forms as --openssl-probe (repeatable)", func(v string) error {
		s, err := ossl.ParseSelector(v)
		excluded = append(excluded, s)
		return err
	})
	var javaSel []ossl.Selector
	fs.Func("java", "record which algorithms matching JVMs ask for, by attaching to each and starting a flight recording in it (off by default; see the README for what that does to the JVM): all, or workloads in the forms --openssl-probe takes (repeatable)", func(v string) error {
		s, err := ossl.ParseSelector(v)
		javaSel = append(javaSel, s)
		return err
	})
	javaInterval := fs.Duration("java-interval", time.Minute, "how often a recorded JVM is asked for what it has recorded")
	goProbes := fs.Bool("go-probes", true, "where probes are on, also count public-key operations, and cipher and digest setup, in Go programs' own crypto")
	rustProbes := fs.Bool("rust-probes", true, "where probes are on, also probe public-key operations in Rust programs: aws-lc-rs, ring, and the pure-Rust crates")
	boringProbes := fs.Bool("boringssl-probes", true, "where probes are on, also probe public-key operations in BoringSSL linked into a program")
	gnutlsProbes := fs.Bool("gnutls-probes", true, "where probes are on, also probe public-key operations in the libraries GnuTLS does them with: Nettle, and leancrypto for ML-KEM and ML-DSA")
	nssProbes := fs.Bool("nss-probes", true, "where probes are on, also probe public-key operations in NSS")
	gcryptProbes := fs.Bool("gcrypt-probes", true, "where probes are on, also probe public-key operations in libgcrypt (GnuPG, libssh, cryptsetup)")
	sodiumProbes := fs.Bool("sodium-probes", true, "where probes are on, also probe public-key operations in libsodium")
	mbedtlsProbes := fs.Bool("mbedtls-probes", true, "where probes are on, also probe public-key operations in Mbed TLS")
	wolfsslProbes := fs.Bool("wolfssl-probes", true, "where probes are on, also probe public-key operations in wolfSSL")
	probeMaxCost := fs.Duration("probe-max-cost", 5*time.Microsecond, "in auto mode, leave OpenSSL probes off if one probe hit costs more than this on this host")
	probeMaxProcs := fs.Int("probe-max-processes", 256, "probe at most this many processes at once")
	symProbes := fs.Bool("symmetric-probes", true, "where probes are on, also probe the setup of symmetric ciphers and digests (OpenSSL, BoringSSL, Nettle, libgcrypt, NSS, Mbed TLS, wolfSSL, libsodium, Go programs, aws-lc-rs, ring and RustCrypto)")
	sampleEvery := fs.Duration("probe-sample-every", 10*time.Minute, "least time between sampling windows in a process, in which digest setup and per-record cipher setup are probed; 0 for none")
	budget := fs.Float64("probe-budget", 0.5, "remove OpenSSL probes from a process once they cost more than this percentage of one CPU")
	metricsAddr := fs.String("metrics-addr", "", "serve Prometheus metrics on this address, e.g. 127.0.0.1:9477 (default: off); they name workloads and their algorithms and are served without authentication, so bind an address only the scraper can reach")
	kubernetes := fs.String("kubernetes", "auto", "name Kubernetes pods' workloads by namespace, controller and container: auto (when running in a pod), on, or off")
	otlpURL := fs.String("otlp", "", "also send records as OpenTelemetry logs over OTLP/HTTP (JSON) to this URL: an \"ariadne aggregate\" or an OpenTelemetry Collector, e.g. http://aggregator:4318 (default: OTEL_EXPORTER_OTLP_LOGS_ENDPOINT or OTEL_EXPORTER_OTLP_ENDPOINT if set; OTEL_EXPORTER_OTLP_HEADERS is honoured)")
	otlpToken := fs.String("otlp-token-file", "", "with --otlp, send the token in this file as a bearer token; it is reread for each request")
	otlpCA := fs.String("otlp-ca", "", "with --otlp, verify an https endpoint with the certificates in this file (default: OTEL_EXPORTER_OTLP_CERTIFICATE, or the system's)")
	fs.Parse(args)

	red, err := inventory.NewRedactor(*peers, nil)
	if err != nil {
		return err
	}
	if red.Mode == inventory.PeersHashed {
		red.Salt = loadSalt(*stateDir)
	}

	// Records go to any of: a file, a store, an OTLP endpoint.
	var sinks []io.Writer
	var st *store.Store
	table := io.Writer(os.Stdout)
	if *storeDir != "" && *jsonl != "" {
		return errors.New("use either --jsonl or --store, not both")
	}
	var exp *otlp.Exporter
	if endpoint := otlp.Endpoint(*otlpURL); endpoint != "" {
		ca := *otlpCA
		if ca == "" {
			ca = otlp.EnvCAFile()
		}
		exp, err = otlp.New(otlp.Config{Endpoint: endpoint, Headers: otlp.EnvHeaders(), TokenFile: *otlpToken, CAFile: ca, Version: version,
			Errorf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, "ariadne: "+format+"\n", a...) }})
		if err != nil {
			return err
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := exp.Close(ctx); err != nil {
				fmt.Fprintln(os.Stderr, "ariadne:", err)
			}
		}()
		// First, since it never fails: a failing file must not stop it.
		sinks = append(sinks, exp)
	} else if *otlpToken != "" || *otlpCA != "" {
		return errors.New("--otlp-token-file and --otlp-ca need --otlp")
	}
	if *storeDir != "" {
		st, err = store.Open(*storeDir, *retention)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		defer st.Close()
		sinks = append(sinks, st)
	}
	switch *jsonl {
	case "":
	case "-":
		sinks, table = append(sinks, os.Stdout), os.Stderr
	default:
		f, err := os.OpenFile(*jsonl, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		sinks = append(sinks, f)
	}
	var out *export.JSONL
	if len(sinks) > 0 {
		out = export.NewJSONL(io.MultiWriter(sinks...))
	}

	var reg metrics.Registry
	col := newCollector(red, out, &reg)
	if st != nil {
		st.OnRotate = col.reemit // runs inside a write, so the collector lock is already held
	}
	if exp != nil {
		// After records were lost on the way, send the current state again;
		// only to the endpoint, since the file has it.
		resync := export.NewJSONL(exp)
		exp.SetResync(func() {
			col.mu.Lock()
			col.reemitTo(resync)
			col.mu.Unlock()
		})
		sent := reg.Counter("ariadne_otlp_records_total", "Records for the OTLP endpoint, by outcome: sent, dropped (queue full or refused), rejected (by the endpoint).", "result")
		reg.OnScrape(func() {
			s := exp.Stats()
			sent.Set(float64(s.Sent), "sent")
			sent.Set(float64(s.Dropped), "dropped")
			sent.Set(float64(s.Rejected), "rejected")
		})
	}
	var res attribution.Resolver
	if !attribution.HostPIDs() {
		fmt.Fprintln(os.Stderr, "ariadne: warning: "+attribution.HostPIDsWarning)
	}
	if pods, err := openKubernetes(*kubernetes); err != nil {
		return err
	} else if pods != nil {
		res.Pods = pods
	}
	scanner := libscan.Scanner{Resolve: res.Lookup}
	// A process is inspected the moment its first handshake bytes are seen:
	// clients are often gone before the next periodic scan.
	resolve := func(pid int, comm string) inventory.Workload {
		w := res.Lookup(pid, comm)
		if *libs {
			if l, ok := scanner.Process(pid, w, time.Now()); ok {
				col.libraries([]inventory.Library{l}, false)
			}
		}
		return w
	}
	src, err := wire.Open(wire.Options{CgroupPath: *cgroup, Idle: *idle, Resolve: resolve, UpgradePackets: *upgradePackets})
	if err != nil {
		return err
	}
	defer src.Close()
	switch src.Attribution {
	case wire.AttributionClientOnly:
		col.notice("the process behind accepted (server-side) connections: this kernel only allows attributing outgoing connections")
	case wire.AttributionNone:
		col.notice("the process behind any connection: this kernel allows no attribution method, so handshakes are listed without a workload")
	}
	if !src.UDPAttribution {
		col.notice("the process behind QUIC and IKE handshakes on unconnected UDP sockets")
	}
	wireStat := reg.Counter("ariadne_wire_kernel_total", "Kernel-side counters of the wire source.", "counter")
	reg.OnScrape(func() {
		if st, err := src.Stats(); err == nil {
			wireStat.Set(float64(st.Packets), "tcp_packets_seen")
			wireStat.Set(float64(st.TrackedFlows), "flow_directions_tracked")
			wireStat.Set(float64(st.Events), "events_sent")
			wireStat.Set(float64(st.Drops), "events_dropped")
		}
	})

	var events *kcrypto.Events
	if *kernel && *kernelEvents {
		events, err = kcrypto.OpenEvents()
		if err != nil {
			col.notice("kernel crypto allocation events: %v", err)
		} else {
			defer events.Close()
		}
	}

	// OpenSSL probes are on by default where they are cheap. "auto" measures
	// what a probe hit costs here before deciding; naming workloads, or
	// "all", is an explicit request and is honoured whatever the cost.
	// How many processes carry probes and how many JVMs a recording, as of
	// the last poll: the managers belong to the poller, so a scrape reads
	// these and never waits on one.
	var probedN, recordedN atomic.Int64
	var probes *ossl.Manager
	if probeMode != "none" {
		sel := selectors
		if probeMode == "auto" {
			all, _ := ossl.ParseSelector("all")
			sel = []ossl.Selector{all}
		}
		m, err := ossl.Open(ossl.Options{Selectors: sel, Exclude: excluded, Budget: *budget / 100,
			MaxProcesses: *probeMaxProcs, Resolve: res.Lookup, NoGo: !*goProbes, NoRust: !*rustProbes, NoBoringSSL: !*boringProbes,
			NoGnuTLS: !*gnutlsProbes, NoNSS: !*nssProbes, NoGcrypt: !*gcryptProbes,
			NoSodium: !*sodiumProbes, NoMbedTLS: !*mbedtlsProbes, NoWolfSSL: !*wolfsslProbes, NoSymmetric: !*symProbes,
			SampleEvery: sampleEveryOption(*sampleEvery)})
		switch {
		case err != nil && probeMode == "explicit":
			return fmt.Errorf("OpenSSL probes: %w", err)
		case err != nil:
			col.notice("operations inside OpenSSL: probes could not be loaded (%v)", err)
		case !m.Calibrated && ossl.IsPermission(m.CalibrationErr):
			m.Close()
			col.notice("operations inside OpenSSL: not permitted to attach probes (CAP_SYS_ADMIN is needed)")
		case probeMode == "auto" && !m.Calibrated:
			m.Close()
			col.notice("operations inside OpenSSL: probes are off because their cost could not be measured here (%v); --openssl-probe all turns them on regardless", m.CalibrationErr)
		case probeMode == "auto" && m.HitCost > *probeMaxCost:
			m.Close()
			col.notice("operations inside OpenSSL: probes are off because one probe hit costs about %s on this host, above the %s limit for turning them on unasked; select workloads with --openssl-probe, or raise --probe-max-cost",
				m.HitCost.Round(time.Microsecond), *probeMaxCost)
		default:
			probes = m
		}
	}
	if probes != nil {
		defer probes.Close()
		col.probes = true
		if !probes.LayoutsChecked {
			col.notice("OpenSSL probe results on this architecture: the struct layouts the probes rely on have only been checked on amd64 and arm64")
		}
		if probes.AggEntriesCapped {
			col.notice("library operations beyond %d at once (an operation with an algorithm, in a process): with this many CPUs the table of them is kept that small to bound its memory, and the least recently seen are dropped", probes.AggEntries)
		}
		if !probes.Calibrated {
			col.notice("the cost of a probe hit could not be measured here (%v); the probe budget assumes %s per hit", probes.CalibrationErr, probes.HitCost)
		}
		fmt.Fprintf(os.Stderr, "ariadne: OpenSSL, Go and Rust probes on (%s); one probe hit costs about %s on this host\n", probeMode, probes.HitCost.Round(100*time.Nanosecond))
		hitCost := reg.Gauge("ariadne_probe_hit_cost_seconds", "Measured cost of one uprobe hit on this host.")
		probed := reg.Gauge("ariadne_probed_processes", "Processes currently carrying library probes.")
		hitCost.Set(probes.HitCost.Seconds())
		reg.OnScrape(func() { probed.Set(float64(probedN.Load())) })
	}

	// Java is only ever asked for: recording means signalling the JVM and
	// having it run a flight recording.
	var java *jvm.Manager
	if len(javaSel) > 0 {
		java = jvm.Open(jvm.Options{Resolve: res.Lookup, Interval: *javaInterval, Match: func(w inventory.Workload) bool {
			for _, s := range excluded {
				if s.Match(w) {
					return false
				}
			}
			for _, s := range javaSel {
				if s.Match(w) {
					return true
				}
			}
			return false
		}})
		// The last poll stops the recordings; this is for the ways out
		// that do not reach it. Stopping twice does nothing.
		defer func() { java.Close(time.Now()) }()
		col.probes = true
		fmt.Fprintln(os.Stderr, "ariadne: Java flight recordings on for the selected workloads")
		recorded := reg.Gauge("ariadne_recorded_jvms", "JVMs currently carrying Ariadne's flight recording.")
		reg.OnScrape(func() { recorded.Set(float64(recordedN.Load())) })
	}

	// The capture description comes last in setup, once it is known which
	// sources are really on, and first in the file.
	{
		meta := inventory.Meta{Time: time.Now(), Sources: []string{"wire"}}
		runID := make([]byte, 8)
		rand.Read(runID)
		meta.Run = hex.EncodeToString(runID)
		meta.Host, _ = os.Hostname()
		if n := os.Getenv("NODE_NAME"); n != "" && res.Pods != nil {
			meta.Host = n // a pod's hostname is the pod's name
		}
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			meta.Kernel = strings.TrimSpace(string(b))
		}
		for name, on := range map[string]bool{"kernel": *kernel, "ipsec": *kernel && *ipsec, "kernel-events": events != nil,
			"libraries": *libs, "openssl-probes": probes != nil, "java": java != nil} {
			if on {
				meta.Sources = append(meta.Sources, name)
			}
		}
		sort.Strings(meta.Sources)
		col.meta = meta
		if exp != nil {
			exp.SetResource(otlp.ResourceFromMeta(meta, version))
		}
		if out != nil {
			col.write(out.Meta(meta))
		}
	}

	if *metricsAddr != "" {
		ln, err := net.Listen("tcp", *metricsAddr)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", &reg)
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go srv.Serve(ln)
		defer srv.Close()
		fmt.Fprintf(os.Stderr, "ariadne: metrics on http://%s/metrics\n", ln.Addr())
		if tcp, ok := ln.Addr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() {
			// Nothing here asks who is reading.
			fmt.Fprintln(os.Stderr, "ariadne: the metrics name this host's workloads and the algorithms they use, and are served to anyone who can reach that address; limit who can (a firewall, a NetworkPolicy), or use a loopback address")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	var cmdErr error
	if fs.NArg() > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		cmd := exec.CommandContext(ctx, fs.Arg(0), fs.Args()[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
		go func() {
			cmdErr = cmd.Run()
			// Give the kernel a moment to deliver the last handshake.
			time.Sleep(300 * time.Millisecond)
			cancel()
		}()
	}

	// Kernel and library state is polled: once now, on every tick, and once
	// more at the end so short captures still see what changed.
	var snap kcrypto.Snapshotter
	if *ipsec {
		snap.IPsec = kcrypto.IPsecNetlink
	}
	poll := func() {
		now := time.Now()
		if *kernel {
			uses, errs := snap.Snapshot(now)
			for _, e := range errs {
				col.notice("kernel %v", e)
			}
			if events != nil {
				if ev, err := events.Read(now); err == nil {
					uses = append(uses, ev...)
				} else {
					col.notice("kernel crypto allocation events: %v", err)
				}
			}
			col.kernelPoll(uses)
		}
		if *libs {
			col.libraries(scanner.Scan(now), true)
		}
		// Neither of these holds the collector's lock while it works: a probe
		// poll sleeps through its sampling windows, and a Java poll waits on
		// each JVM, which can be slow or wedged. Handshakes are recorded
		// under that lock, and would back up in the kernel's buffer and be
		// dropped. The lock is only taken to merge what a poll returns.
		if probes != nil {
			ops, notices := probes.Poll(now)
			probedN.Store(int64(probes.Probed()))
			for _, n := range notices {
				col.notice("%s", n)
			}
			col.libraryOps(ops)
		}
		if java != nil {
			var ops []inventory.LibraryOp
			var notices []string
			if ctx.Err() != nil {
				// The last poll: collect, and take the recordings out.
				ops, notices = java.Close(now)
			} else {
				ops, notices = java.Poll(now)
			}
			recordedN.Store(int64(java.Recorded()))
			for _, n := range notices {
				col.notice("%s", n)
			}
			col.libraryOps(ops)
		}
	}
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		t := time.NewTicker(*interval)
		defer t.Stop()
		poll()
		for {
			select {
			case <-ctx.Done():
				poll()
				return
			case <-t.C:
				poll()
			}
		}
	}()

	start := time.Now()
	fmt.Fprintf(os.Stderr, "ariadne: capturing TLS, QUIC, SSH and IKE handshakes (cgroup %s)\n", src.Cgroup)
	err = src.Run(ctx, col.handshake)
	if err != nil {
		stop() // the poller's last round, which also ends the Java recordings
	}
	<-pollDone
	if err != nil {
		return err
	}
	if col.writeErr != nil {
		return fmt.Errorf("write capture: %w", col.writeErr)
	}
	if !*quiet {
		if st, err := src.Stats(); err == nil && st.Drops > 0 {
			col.notice("%d kernel events were dropped (ring buffer full); some handshakes are missing or partial", st.Drops)
		}
		gaps := sourceGaps(func(source string) (bool, bool) {
			return slices.Contains(col.meta.Sources, source), false
		}, interval.String())
		window := fmt.Sprintf("%s starting %s", time.Since(start).Round(time.Second), start.Format(time.RFC3339))
		if err := export.Table(table, col.report(window, gaps)); err != nil {
			return err
		}
	}
	var exit *exec.ExitError
	if cmdErr != nil && !errors.As(cmdErr, &exit) && ctx.Err() == nil {
		return fmt.Errorf("command: %w", cmdErr)
	}
	return nil
}

// capture is a JSONL file read back into memory.
type capture struct {
	col        *collector
	meta       inventory.Meta
	hosts      map[string]inventory.Meta // the latest meta of each host
	handshakes []inventory.Handshake
	window     string
	gaps       []string
}

// kernelKey identifies a kernel record: per host, since the same device or
// interface name on two hosts is two things.
func kernelKey(k inventory.KernelUse) string { return k.Host + "\x00" + kcrypto.Key(k) }

// loadCapture reads a capture file, every day file of a store directory, or
// every host's of a fleet store, that can hold records at or after since
// (zero means everything).
func loadCapture(path string, since time.Time) (*capture, error) {
	streams, err := store.Streams(path, since)
	if err != nil {
		return nil, err
	}
	red, _ := inventory.NewRedactor(inventory.PeersFull, nil) // captures are already redacted
	var reg metrics.Registry
	c := &capture{col: newCollector(red, nil, &reg), hosts: map[string]inventory.Meta{}}
	var first, last time.Time
	span := func(t time.Time) {
		if first.IsZero() || t.Before(first) {
			first = t
		}
		if t.After(last) {
			last = t
		}
	}
	// Library operation counts are cumulative within one run of the agent and
	// are rewritten as they grow: keep the largest per run, then add runs.
	opsByRun := map[string]map[string]inventory.LibraryOp{}
	skipped := 0
	// Which sources the capture had on, counted over its descriptions: a
	// store holds many runs, and a fleet store many hosts, and they need
	// not have had the same ones.
	metas, sources := 0, map[string]int{}
	for _, s := range streams {
		// Each stream is one agent's records in order: a meta record says
		// which host and run the records after it belong to. That, and not
		// anything in a record, is what a record's host is.
		run, host := "", s.Name
		for _, file := range s.Files {
			f, err := os.Open(file)
			if err != nil {
				return nil, err
			}
			n, err := export.ReadJSONL(f, export.Handlers{
				Meta: func(m inventory.Meta) {
					if m.Host == "" {
						m.Host = s.Name
					}
					metas++
					for _, source := range m.Sources {
						sources[source]++
					}
					c.meta, run, host = m, m.Run, m.Host
					if prev, ok := c.hosts[host]; !ok || !m.Time.Before(prev.Time) {
						c.hosts[host] = m
					}
				},
				Handshake: func(h inventory.Handshake) {
					if h.Time.Before(since) {
						return
					}
					h.Workload.Host = host
					span(h.Time)
					c.handshakes = append(c.handshakes, h)
					c.col.handshake(h)
				},
				// Kernel and library records describe state, which is rewritten
				// as it changes; the collector keeps the fullest of each.
				Kernel: func(k inventory.KernelUse) {
					k.Host = host
					span(k.Time)
					if prev, ok := c.col.kernel[kernelKey(k)]; !ok || k.Count >= prev.Count {
						c.col.kernel[kernelKey(k)] = k
					}
				},
				Library: func(l inventory.Library) {
					l.Workload.Host = host
					span(l.Time)
					c.col.libraries([]inventory.Library{l}, false)
				},
				LibraryOp: func(o inventory.LibraryOp) {
					o.Workload.Host = host
					span(o.Time)
					r := host + "\x00" + run
					if opsByRun[r] == nil {
						opsByRun[r] = map[string]inventory.LibraryOp{}
					}
					if prev, ok := opsByRun[r][o.Key()]; !ok || o.Count >= prev.Count {
						opsByRun[r][o.Key()] = o
					}
				},
			})
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			skipped += n
		}
	}
	for _, ops := range opsByRun {
		for k, o := range ops {
			c.col.probes = true
			if prev, ok := c.col.libOps[k]; ok {
				many := prev.Workload.Host != o.Workload.Host
				o = prev.Merge(o)
				if many {
					o.Workload.Host = "" // a total over hosts
				}
			}
			c.col.libOps[k] = o
		}
	}
	delete(c.hosts, "")
	if len(c.hosts) > 1 {
		c.meta = inventory.Meta{} // many hosts: no one host describes the capture
	}
	if !first.IsZero() {
		c.window = fmt.Sprintf("%s to %s", first.Format(time.RFC3339), last.Format(time.RFC3339))
	}
	if sources["openssl-probes"] > 0 || sources["java"] > 0 {
		c.col.probes = true // on, even if nothing was recorded
	}
	if metas == 0 {
		// A capture that does not say what was on: an absence in it means
		// nothing, so nothing is said to have been off.
		c.gaps = append([]string{"calls inside userspace crypto libraries, including all crypto that is not a TLS or SSH handshake, unless listed above"}, coverageGaps...)
	} else {
		c.gaps = sourceGaps(func(source string) (all, some bool) {
			n := sources[source]
			return n == metas, n > 0 && n < metas
		}, "")
	}
	if len(opsByRun) > 0 && !since.IsZero() {
		c.gaps = append([]string{"library operation counts are totals since each agent start, not just since the requested time"}, c.gaps...)
	}
	if skipped > 0 {
		c.gaps = append([]string{fmt.Sprintf("%d unreadable lines in %s were skipped", skipped, path)}, c.gaps...)
	}
	return c, nil
}

// cbomInput is what a CBOM of the capture is built from.
func (c *capture) cbomInput(r export.Report) cbom.Input {
	in := cbom.Input{Meta: c.meta, Usages: r.Usages, Kernel: r.Kernel, Libraries: r.Libraries,
		LibraryOps: r.LibraryOps, Window: c.window, Gaps: c.gaps}
	for _, h := range r.Hosts {
		in.Hosts = append(in.Hosts, c.hosts[h])
	}
	return in
}

// report is the capture's report, naming its hosts when there are several.
func (c *capture) report() export.Report {
	r := c.col.report(c.window, c.gaps)
	if len(c.hosts) > 1 {
		for h := range c.hosts {
			r.Hosts = append(r.Hosts, h)
		}
		sort.Strings(r.Hosts)
	}
	return r
}

// sinceFlag turns "--since 24h" into a point in time; zero means no limit.
func sinceFlag(d time.Duration) time.Time {
	if d <= 0 {
		return time.Time{}
	}
	return time.Now().Add(-d)
}

// evaluate runs every observation in the capture through the profiles.
func (c *capture) evaluate(profiles []*policy.Profile) *policy.Evaluator {
	e := policy.NewEvaluator(profiles...)
	for _, h := range c.handshakes {
		e.Add(policy.FromHandshake(h))
	}
	r := c.col.report("", nil)
	for _, k := range r.Kernel {
		for _, f := range policy.FromKernel(k) {
			e.Add(f)
		}
	}
	for _, o := range r.LibraryOps {
		e.Add(policy.FromLibraryOp(o))
	}
	return e
}

func loadProfiles(names []string) ([]*policy.Profile, error) {
	var out []*policy.Profile
	for _, n := range names {
		p, err := policy.Load(n)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	format := fs.String("format", "table", "output format: table or cbom (CycloneDX 1.6 JSON)")
	since := fs.Duration("since", 0, "only handshakes from the last DURATION, e.g. 24h (default: everything)")
	var policies listFlag
	fs.Var(&policies, "policy", "also list findings for this profile: "+strings.Join(policy.Shipped(), ", ")+", or a file (repeatable)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: ariadne report [--format table|cbom] [--policy NAME] [--since DURATION] CAPTURE")
	}
	profiles, err := loadProfiles(policies)
	if err != nil {
		return err
	}
	c, err := loadCapture(fs.Arg(0), sinceFlag(*since))
	if err != nil {
		return err
	}
	r := c.report()
	switch *format {
	case "cbom":
		return cbom.Write(os.Stdout, c.cbomInput(r))
	case "table":
		if err := export.Table(os.Stdout, r); err != nil {
			return err
		}
		if len(profiles) > 0 {
			fmt.Println("\nPOLICY FINDINGS")
			export.Findings(os.Stdout, c.evaluate(profiles).Findings())
		}
		return nil
	}
	return fmt.Errorf("unknown format %q (want table or cbom)", *format)
}

// cmdVerify reports whether the capture passes. An error means it could not
// be checked at all.
func cmdVerify(args []string) (passed bool, err error) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var policies, expects listFlag
	fs.Var(&policies, "policy", "profile to evaluate: "+strings.Join(policy.Shipped(), ", ")+", or a file (repeatable)")
	fs.Var(&expects, "expect", "expectation, e.g. 'kex_quantum=pq-hybrid >= 99% where kind=handshake,workload=nginx.service' (repeatable)")
	failOn := fs.String("fail-on", "high", "fail when a finding has this severity or worse: info, low, medium, high, critical")
	since := fs.Duration("since", 0, "only handshakes from the last DURATION, e.g. 24h (default: everything)")
	fields := fs.Bool("fields", false, "list the fields rules and expectations can use, then exit")
	fs.Parse(args)
	if *fields {
		for _, kind := range []string{"handshake", "kernel", "library-op"} {
			fmt.Printf("kind=%s\n", kind)
			for _, f := range policy.FieldDocs[kind] {
				fmt.Printf("  %-18s %s\n", f[0], f[1])
			}
		}
		return true, nil
	}
	if fs.NArg() != 1 || len(policies)+len(expects) == 0 {
		return false, errors.New("usage: ariadne verify [--policy NAME]... [--expect EXPR]... [--fail-on SEVERITY] [--since DURATION] CAPTURE (at least one --policy or --expect)")
	}
	threshold := policy.SeverityRank(*failOn)
	if threshold < 0 {
		return false, fmt.Errorf("unknown severity %q", *failOn)
	}
	profiles, err := loadProfiles(policies)
	if err != nil {
		return false, err
	}
	var exps []*policy.Expectation
	for _, s := range expects {
		e, err := policy.ParseExpectation(s)
		if err != nil {
			return false, err
		}
		exps = append(exps, e)
	}
	c, err := loadCapture(fs.Arg(0), sinceFlag(*since))
	if err != nil {
		return false, err
	}
	ev := c.evaluate(profiles)
	passed = true

	if len(profiles) > 0 {
		findings := ev.Findings()
		export.Findings(os.Stdout, findings)
		failing := 0
		for _, f := range findings {
			if policy.SeverityRank(f.Rule.Severity) >= threshold {
				failing++
			}
		}
		if failing > 0 {
			passed = false
			fmt.Printf("FAIL  %d finding(s) at severity %s or above\n", failing, *failOn)
		} else {
			fmt.Printf("PASS  no findings at severity %s or above\n", *failOn)
		}
	}
	for _, e := range exps {
		o := e.Check(ev.Facts())
		switch {
		case o.Selected == 0:
			passed = false
			fmt.Printf("FAIL  %s\n      nothing in the capture matches the where clause, so this could not be checked\n", e.Source)
		case o.OK:
			fmt.Printf("PASS  %s\n      %.2f%% (%d of %d)\n", e.Source, o.Percent, o.Meeting, o.Selected)
		default:
			passed = false
			fmt.Printf("FAIL  %s\n      %.2f%% (%d of %d)\n", e.Source, o.Percent, o.Meeting, o.Selected)
		}
		if !o.OK || o.Meeting < o.Selected {
			for i, s := range o.Residual {
				if i == 10 {
					fmt.Printf("      ... and %d more\n", len(o.Residual)-10)
					break
				}
				fmt.Printf("      %6d  %s\n", s.Count, s.Name)
			}
		}
	}
	if c.window != "" {
		fmt.Printf("Observation window: %s. A pass covers only what was observed in it.\n", c.window)
	}
	return passed, nil
}

// loadSalt returns a persistent random salt so hashed addresses stay
// comparable across runs. If the state directory is not writable the salt
// lasts for this run only.
func loadSalt(dir string) []byte {
	path := filepath.Join(dir, "salt")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 16 {
		return b
	}
	salt := make([]byte, 32)
	rand.Read(salt)
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(path, salt, 0o600) != nil {
		fmt.Fprintf(os.Stderr, "ariadne: cannot store salt in %s; hashed addresses will not match other runs\n", dir)
	}
	return salt
}

// openKubernetes starts reading this node's pods, per the --kubernetes mode.
func openKubernetes(mode string) (*kube.Pods, error) {
	switch mode {
	case "off":
		return nil, nil
	case "auto", "on":
	default:
		return nil, fmt.Errorf("--kubernetes: %q is not auto, on or off", mode)
	}
	cfg, ok := kube.InCluster()
	if !ok {
		if mode == "on" {
			return nil, errors.New("--kubernetes on: not running in a pod (no KUBERNETES_SERVICE_HOST or service account token)")
		}
		return nil, nil
	}
	pods, err := kube.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w (run with --kubernetes off to name workloads by container ID instead)", err)
	}
	fmt.Fprintf(os.Stderr, "ariadne: naming workloads by Kubernetes pod; %d pods on node %s\n", pods.Count(), cfg.Node)
	return pods, nil
}

// sampleEveryOption turns the flag into ossl.Options.SampleEvery, where 0
// means the default and a negative value no windows.
func sampleEveryOption(d time.Duration) time.Duration {
	if d <= 0 {
		return -1
	}
	return d
}
