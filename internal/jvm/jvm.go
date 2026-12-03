package jvm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// What this does to a JVM, all of it only for workloads named on the command
// line: asks it to open its attach socket (a file and SIGQUIT, as jcmd does),
// starts a flight recording named "ariadne" that is kept in memory and
// enables one event type, and every interval has it written to a file in the
// JVM's temporary directory, which is read and removed. On the way out the
// recording is stopped. No code is loaded into the JVM.
//
// The event is jdk.SecurityProviderService: one for every algorithm a program
// asks a security provider for (Signature.getInstance and the like). It is in
// JDK 20 and later and was added to updates of 17, 11 and 8. So what is
// counted is requests for an algorithm, not operations performed with it.

const (
	recording = "ariadne"
	eventType = "jdk.SecurityProviderService"
	settings  = `<?xml version="1.0" encoding="UTF-8"?>
<configuration version="2.0">
  <event name="jdk.SecurityProviderService">
    <setting name="enabled">true</setting>
    <setting name="stackTrace">true</setting>
  </event>
</configuration>
`
	maxDump = 64 << 20
)

// Options configures a Manager.
type Options struct {
	// Match selects the JVMs to record. Required.
	Match func(inventory.Workload) bool
	// Resolve maps a process to a workload.
	Resolve func(pid int, comm string) inventory.Workload
	// Interval is how often each JVM's recording is collected. Default 1m.
	Interval time.Duration
	// MaxProcesses bounds how many JVMs are recorded at once. Default 64.
	MaxProcesses int
	Proc         string // default /proc
}

type jvmProc struct {
	t        *target
	workload inventory.Workload
	version  string
	last     time.Time // the newest event already counted
	polled   time.Time
}

type opKey struct{ workload, version, provider, op, alg string }

type opVal struct {
	w       inventory.Workload
	quantum string
	count   uint64
}

// Manager records the JVMs that match.
type Manager struct {
	opts    Options
	procs   map[int]*jvmProc
	skipped map[int]time.Time
	counts  map[opKey]*opVal
	capped  bool
	said    map[string]bool // notices already given
	// unsupported holds JVMs found to have no such event.
	unsupported map[int]bool
}

// Open prepares a Manager; JVMs are attached to by Poll.
func Open(opts Options) *Manager {
	if opts.Interval <= 0 {
		opts.Interval = time.Minute
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = 64
	}
	if opts.Proc == "" {
		opts.Proc = "/proc"
	}
	if opts.Resolve == nil {
		opts.Resolve = func(pid int, comm string) inventory.Workload { return inventory.Workload{PID: pid, Comm: comm} }
	}
	return &Manager{opts: opts, procs: map[int]*jvmProc{}, skipped: map[int]time.Time{}, counts: map[opKey]*opVal{}, said: map[string]bool{}, unsupported: map[int]bool{}}
}

// Recorded returns how many JVMs are being recorded.
func (m *Manager) Recorded() int { return len(m.procs) }

func (t *target) file(ext string) (inJVM, here string) {
	name := ".ariadne-" + t.nspid + ext
	return "/tmp/" + name, filepath.Join(t.tmp, name)
}

var errNoEvent = errors.New("the JVM has no " + eventType + " event")

var versionRe = regexp.MustCompile(`(?m)^JDK (\S+)`)

// start begins the recording in one JVM.
func (m *Manager) start(pid int, w inventory.Workload) (*jvmProc, error) {
	t, err := reach(m.opts.Proc, pid)
	if err != nil {
		return nil, err
	}
	p := &jvmProc{t: t, workload: w}
	out, err := t.jcmd("VM.version")
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		// JDK 8 answers only its own user, where later ones answer root
		// too. It has nothing to record in any case.
		return nil, errNoEvent
	}
	if v := versionRe.FindStringSubmatch(out); err == nil && v != nil {
		p.version = v[1]
	}
	// One left behind by an agent that was killed.
	t.jcmd("JFR.stop name=" + recording)
	inJVM, here := t.file(".jfc")
	os.Remove(here)
	if err := t.create(here, []byte(settings)); err != nil {
		return nil, fmt.Errorf("write recording settings: %w", err)
	}
	defer os.Remove(here)
	if _, err := t.jcmd("JFR.start name=" + recording + " disk=false settings=" + inJVM); err != nil {
		return nil, err
	}
	return p, nil
}

// collect has one JVM write out its recording and counts what is new in it.
func (m *Manager) collect(p *jvmProc) error {
	inJVM, here := p.t.file(".jfr")
	os.Remove(here)
	if _, err := p.t.jcmd("JFR.dump name=" + recording + " filename=" + inJVM); err != nil {
		return err
	}
	data, err := p.t.read(here, maxDump)
	if err != nil {
		return err
	}
	events, declared, err := Parse(data, eventType)
	if err != nil {
		return err
	}
	if !declared {
		return errNoEvent
	}
	newest := p.last
	for _, e := range events {
		if !e.Time.After(p.last) {
			continue // counted from an earlier dump
		}
		if e.Time.After(newest) {
			newest = e.Time
		}
		op, quantum, ok := classify(e.Fields["type"], e.Fields["algorithm"])
		if !ok || availabilityCheck(e.Stack) {
			continue
		}
		k := opKey{p.workload.Name(), p.version, e.Fields["provider"], op, e.Fields["algorithm"]}
		v := m.counts[k]
		if v == nil {
			w := p.workload
			w.PID = 0
			v = &opVal{w: w, quantum: quantum}
			m.counts[k] = v
		}
		v.count++
	}
	p.last = newest
	return nil
}

// availabilityCheck reports whether an algorithm was requested only to find
// out whether it exists. A TLS stack does this for every cipher, group and
// signature scheme it knows when it is first loaded, which would otherwise
// make every JVM appear to use RC4 and DES.
func availabilityCheck(stack []string) bool {
	for _, frame := range stack {
		class, method, _ := strings.Cut(frame, ".")
		tls := strings.HasPrefix(class, "sun/security/ssl/") || strings.HasPrefix(class, "org/bouncycastle/jsse/") ||
			strings.HasPrefix(class, "org/conscrypt/")
		if tls && (method == "<clinit>" || (strings.HasPrefix(method, "is") && strings.HasSuffix(method, "Available"))) {
			return true
		}
	}
	return false
}

// classify maps a provider service type to an operation label, and says
// whether the algorithm is public-key and so affected by quantum computers.
// Service types that are not cryptographic primitives (key stores,
// certificate factories, random number generators) are left out.
func classify(service, algorithm string) (op, quantum string, ok bool) {
	u := strings.ToUpper(algorithm)
	pq := strings.Contains(u, "ML-KEM") || strings.Contains(u, "ML-DSA") || strings.Contains(u, "SLH-DSA") ||
		strings.Contains(u, "KYBER") || strings.Contains(u, "DILITHIUM") || strings.Contains(u, "SPHINCS") ||
		strings.Contains(u, "FALCON") || strings.Contains(u, "XMSS") || strings.Contains(u, "LMS") || strings.Contains(u, "HSS")
	public := func() string {
		if pq {
			return inventory.QuantumPQ
		}
		return inventory.QuantumVulnerable
	}
	switch service {
	case "KeyPairGenerator":
		return "keygen", public(), true
	case "KeyAgreement":
		return "key-agreement", public(), true
	case "KEM":
		return "kem", public(), true
	case "Signature":
		return "signature", public(), true
	case "Cipher":
		// RSA and ECIES are the public-key ciphers; the rest are symmetric.
		if strings.HasPrefix(u, "RSA") || strings.HasPrefix(u, "ECIES") || strings.HasPrefix(u, "ELGAMAL") {
			return "cipher", public(), true
		}
		return "cipher", "", true
	case "Mac":
		return "mac", "", true
	case "MessageDigest":
		return "digest", "", true
	case "KeyGenerator":
		return "keygen", "", true
	case "SecretKeyFactory", "KDF":
		return "kdf", "", true
	}
	return "", "", false
}

func isJVM(proc string, pid int) bool {
	raw, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "maps"))
	return err == nil && strings.Contains(string(raw), "/libjvm.so")
}

// Poll starts recording JVMs that newly match, collects those that are due,
// and returns cumulative records plus anything the operator should be told.
func (m *Manager) Poll(now time.Time) (ops []inventory.LibraryOp, notices []string) {
	notices = m.poll(now, false)
	return m.records(now), notices
}

func (m *Manager) poll(now time.Time, final bool) (notices []string) {
	alive := map[int]bool{}
	ents, _ := os.ReadDir(m.opts.Proc)
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		alive[pid] = true
		if final || m.procs[pid] != nil || m.unsupported[pid] {
			continue
		}
		if at, ok := m.skipped[pid]; ok && now.Sub(at) < 10*time.Minute {
			continue
		}
		comm := strings.TrimSpace(readFile(filepath.Join(m.opts.Proc, e.Name(), "comm")))
		w := m.opts.Resolve(pid, comm)
		w.PID = pid
		if !m.opts.Match(w) || !isJVM(m.opts.Proc, pid) {
			m.skipped[pid] = now
			continue
		}
		if len(m.procs) >= m.opts.MaxProcesses {
			if !m.capped {
				m.capped = true
				notices = append(notices, fmt.Sprintf("Java recording is on in %d JVMs, the limit; other matching JVMs are not recorded", len(m.procs)))
			}
			continue
		}
		p, err := m.start(pid, w)
		if errors.Is(err, errNoEvent) {
			m.unsupported[pid] = true
			if msg := m.tooOld("8", w); msg != "" {
				notices = append(notices, msg)
			}
			continue
		}
		if err != nil {
			m.skipped[pid] = now
			if !errors.Is(err, errNotHotSpot) {
				notices = append(notices, fmt.Sprintf("Java recording not started in pid %d (%s): %v", pid, w.Name(), err))
			}
			continue
		}
		p.polled = now
		m.procs[pid] = p
	}
	for pid, p := range m.procs {
		if !alive[pid] {
			// What it did since the last collection is lost.
			delete(m.procs, pid)
			continue
		}
		if !final && now.Sub(p.polled) < m.opts.Interval {
			continue
		}
		p.polled = now
		err := m.collect(p)
		if errors.Is(err, errNoEvent) {
			// An older JDK. There is nothing to wait for.
			p.t.jcmd("JFR.stop name=" + recording)
			delete(m.procs, pid)
			m.unsupported[pid] = true
			if msg := m.tooOld(p.version, p.workload); msg != "" {
				notices = append(notices, msg)
			}
			continue
		}
		if err != nil {
			if msg := fmt.Sprintf("Java recording could not be collected from %s: %v", p.workload.Name(), err); !m.said[msg] {
				m.said[msg] = true
				notices = append(notices, msg)
			}
		}
	}
	for pid := range m.skipped {
		if !alive[pid] {
			delete(m.skipped, pid)
		}
	}
	for pid := range m.unsupported {
		if !alive[pid] {
			delete(m.unsupported, pid)
		}
	}
	return notices
}

func (m *Manager) records(now time.Time) []inventory.LibraryOp {
	out := make([]inventory.LibraryOp, 0, len(m.counts))
	for k, v := range m.counts {
		out = append(out, inventory.LibraryOp{Time: now, Workload: v.w, Library: "java", Layout: k.version, Provider: k.provider,
			Op: k.op, Algorithm: k.alg, Quantum: v.quantum, Count: v.count, Untimed: true, Requests: true})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Workload.Name() != y.Workload.Name() {
			return x.Workload.Name() < y.Workload.Name()
		}
		if x.Op != y.Op {
			return x.Op < y.Op
		}
		if x.Algorithm != y.Algorithm {
			return x.Algorithm < y.Algorithm
		}
		return x.Provider < y.Provider
	})
	return out
}

// Close collects once more, then stops the recordings.
func (m *Manager) Close(now time.Time) (ops []inventory.LibraryOp, notices []string) {
	notices = m.poll(now, true)
	for pid, p := range m.procs {
		p.t.jcmd("JFR.stop name=" + recording)
		delete(m.procs, pid)
	}
	return m.records(now), notices
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// tooOld is the notice for a JVM without the event, or "" if it was given.
func (m *Manager) tooOld(version string, w inventory.Workload) string {
	msg := fmt.Sprintf("JDK %s (%s) cannot report which algorithms it uses: that needs JDK 11.0.20, 17.0.8, 20 or later", version, w.Name())
	if m.said[msg] {
		return ""
	}
	m.said[msg] = true
	return msg
}

// Running counts the HotSpot JVMs among the processes under proc ("" for
// /proc), without touching any of them.
func Running(proc string) int {
	if proc == "" {
		proc = "/proc"
	}
	n := 0
	ents, _ := os.ReadDir(proc)
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil && isJVM(proc, pid) {
			n++
		}
	}
	return n
}
