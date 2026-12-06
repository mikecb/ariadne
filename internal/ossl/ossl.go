// Package ossl is the opt-in OpenSSL source. It attaches uprobes to
// public-key entry points of libcrypto in selected processes only, counts and
// times the outermost operation, and removes itself from a process that it is
// slowing down too much.
package ossl

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/kver"
)

// Selector chooses workloads to probe.
type Selector struct{ kind, value string }

// ParseSelector accepts unit:NAME, exe:PATH, comm:NAME, container:ID-PREFIX,
// namespace:NAME (Kubernetes), pid:N, or "all".
func ParseSelector(s string) (Selector, error) {
	if s == "all" {
		return Selector{"all", ""}, nil
	}
	kind, value, ok := strings.Cut(s, ":")
	switch kind {
	case "unit", "exe", "comm", "container", "namespace", "pid":
		if ok && value != "" {
			return Selector{kind, value}, nil
		}
	}
	return Selector{}, fmt.Errorf("bad selector %q: want unit:NAME, exe:PATH, comm:NAME, container:ID, namespace:NAME, pid:N or all", s)
}

// Match reports whether a workload is selected.
func (s Selector) Match(w inventory.Workload) bool {
	switch s.kind {
	case "all":
		return true
	case "unit":
		return w.Unit == s.value
	case "exe":
		return w.Exe == s.value
	case "comm":
		return w.Comm == s.value
	case "container":
		return w.Container != "" && strings.HasPrefix(w.Container, s.value)
	case "namespace":
		return w.Namespace == s.value
	case "pid":
		return strconv.Itoa(w.PID) == s.value
	}
	return false
}

// Options configures a Manager.
type Options struct {
	Selectors []Selector
	// Exclude removes workloads that Selectors would otherwise pick.
	Exclude []Selector
	// MaxProcesses bounds how many processes carry probes at once. Each one
	// costs about two dozen perf events and file descriptors. Default 256.
	MaxProcesses int
	// Budget is the share of one CPU a single process may lose to probes
	// before they are removed from it. Default 0.005 (0.5%).
	Budget float64
	// Resolve maps a process to a workload.
	Resolve func(pid int, comm string) inventory.Workload
	Proc    string // default /proc
	// NoGo leaves Go programs' own crypto unprobed.
	NoGo bool
	// NoRust leaves the crypto libraries in Rust programs unprobed.
	NoRust bool
	// NoBoringSSL leaves BoringSSL linked into programs unprobed.
	NoBoringSSL bool
	// NoGnuTLS leaves GnuTLS's public-key libraries unprobed: Nettle, and
	// leancrypto for its post-quantum algorithms.
	NoGnuTLS bool
	// NoNSS leaves NSS unprobed.
	NoNSS bool
	// NoGcrypt leaves libgcrypt unprobed.
	NoGcrypt bool
	// NoSodium, NoMbedTLS and NoWolfSSL leave those libraries unprobed.
	NoSodium, NoMbedTLS, NoWolfSSL bool
	// NoSymmetric leaves the setup of symmetric ciphers and digests
	// unprobed (symmetric.go, symlibs.go).
	NoSymmetric bool
	// SampleEvery is the least time between two sampling windows in one
	// process, in which digest setup and the cipher setup functions that a
	// record layer calls per record are probed. Default 10 minutes; a
	// window that cost more waits longer, so that windows take at most
	// half the budget. Negative: no windows.
	SampleEvery time.Duration
	// SampleWindow is how long a window lasts, at most. Default 1 second.
	// Poll waits for the windows it opens.
	SampleWindow time.Duration
}

// assumedHitCost is used when calibration is impossible. It is the cost
// measured on a cloud VM in the M0 spike, i.e. the pessimistic end.
const assumedHitCost = 30 * time.Microsecond

// Manager owns the probes.
type Manager struct {
	opts Options
	objs osslObjects
	// HitCost is the measured cost of one probe hit on this host.
	HitCost time.Duration
	// Calibrated is false when HitCost is an assumption; CalibrationErr
	// then says why.
	Calibrated     bool
	CalibrationErr error
	// LayoutsChecked is false on architectures where the struct offsets the
	// probes rely on have never been tested: anything but amd64 and arm64.
	LayoutsChecked bool

	procs    map[int]*proc
	known    map[int]inventory.Workload // every pid ever probed, for records that outlive it
	goVer    map[int]string             // and, for Go programs, the Go version
	namedVer map[int]map[string]string  // and, for Rust programs, each crypto library's
	skipped  map[int]time.Time          // examined and not probed; re-examined later
	over     map[int]bool               // removed for exceeding the budget
	lastHits map[int]uint64
	lastPoll time.Time
	// libs caches what was learned about a library by file identity: with
	// many processes selected, almost all of them map the same few files.
	libs map[fileID]library
	// multi is true where one link can carry every probe of a process
	// (multi-uprobe links, Linux 6.6). Otherwise each probed function
	// costs a perf event and a link, four file descriptors with its return.
	multi bool
	// fdLimited is true when the open-file limit, not MaxProcesses, set
	// how many processes can be probed.
	fdLimited bool
	// AggEntries is how many aggregates (an operation with an algorithm, in
	// a process) are kept at once, and AggEntriesCapped whether that was
	// lowered to bound the memory of a machine with many CPUs. Past it,
	// the least recently used are dropped.
	AggEntries       int
	AggEntriesCapped bool
	capped           bool // the process limit has been reported
	// refused holds the libcrypto paths already reported as unsupported.
	refused map[string]bool
}

type fileID struct {
	dev, ino uint64
	size     int64
}

// raiseFileLimit lifts the open-file soft limit to the hard limit. Probing
// many processes needs far more descriptors than the usual default of 1024.
// It returns the limit now in force.
func raiseFileLimit() int {
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) != nil {
		return 1024
	}
	if lim.Cur < lim.Max {
		raised := lim
		raised.Cur = lim.Max
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &raised) == nil {
			lim = raised
		}
	}
	return int(min(lim.Cur, 1<<30))
}

// descriptorsPerProcess is how many open files probing one process costs.
func (m *Manager) descriptorsPerProcess() int {
	if m.multi {
		// Entry and return links, for public-key, symmetric and sampled
		// probes; a set of probes has one entry link for each kind of
		// target in it, which is one, or two where a library's symmetric
		// setups are probed in more than one way.
		return 9
	}
	// A perf event and a link, for entry and return.
	return 4 * (len(targets) + len(osslSym))
}

// Multi reports whether one link per process carries all of its probes.
func (m *Manager) Multi() bool { return m.multi }

// library is detect with a cache.
func (m *Manager) library(path string) library {
	st, err := os.Stat(path)
	if err != nil {
		return library{}
	}
	id := fileID{size: st.Size()}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		id.dev, id.ino = uint64(sys.Dev), sys.Ino
	}
	if l, ok := m.libs[id]; ok {
		return l
	}
	l := detect(path)
	if l.flavor == flavorGo && m.opts.NoGo {
		l = library{}
	}
	if l.flavor == flavorNSS && m.opts.NoNSS || l.flavor == flavorGcrypt && m.opts.NoGcrypt {
		l = library{}
	}
	if l.flavor == flavorNamed && (m.opts.NoRust || m.opts.NoBoringSSL || m.opts.NoGnuTLS || m.opts.NoSodium || m.opts.NoMbedTLS || m.opts.NoWolfSSL || m.opts.NoSymmetric) {
		l = l.filter(func(library string) bool {
			switch library {
			case "boringssl":
				return m.opts.NoBoringSSL
			case "nettle", "leancrypto":
				return m.opts.NoGnuTLS
			case "libsodium":
				return m.opts.NoSodium
			case "mbedtls":
				return m.opts.NoMbedTLS
			case "wolfssl":
				return m.opts.NoWolfSSL
			}
			return m.opts.NoRust
		}, m.opts.NoSymmetric)
	}
	if m.libs == nil {
		m.libs = map[fileID]library{}
	}
	m.libs[id] = l
	return l
}

type proc struct {
	workload inventory.Workload
	library  string // the first probed file
	links    []link.Link
	groups   []osslGroupKey // what was put in the groups map for it
	// symLinks are the continuous symmetric probes, removed on their own
	// when the process goes over budget.
	symLinks []link.Link
	// windows are the files with probes for sampling windows, and
	// nextWindow when the next may open.
	windows    []window
	nextWindow time.Time
}

type window struct {
	path string
	lib  library
}

// Open loads the programs and measures what a probe hit costs here.
func Open(opts Options) (*Manager, error) {
	if opts.Budget <= 0 {
		opts.Budget = 0.005
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = 256
	}
	if opts.SampleEvery == 0 {
		opts.SampleEvery = 10 * time.Minute
	}
	if opts.SampleWindow <= 0 {
		opts.SampleWindow = time.Second
	}
	if opts.Proc == "" {
		opts.Proc = "/proc"
	}
	if opts.Resolve == nil {
		opts.Resolve = func(pid int, comm string) inventory.Workload { return inventory.Workload{PID: pid, Comm: comm} }
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}
	m := &Manager{opts: opts, LayoutsChecked: runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64", procs: map[int]*proc{}, refused: map[string]bool{}, known: map[int]inventory.Workload{},
		skipped: map[int]time.Time{}, over: map[int]bool{}, lastHits: map[int]uint64{}, goVer: map[int]string{}, namedVer: map[int]map[string]string{}}
	m.multi = true
	spec, err := loadOssl()
	if err != nil {
		return nil, fmt.Errorf("load BPF programs: %w", err)
	}
	m.AggEntries, m.AggEntriesCapped = capAggs(spec)
	if err := spec.LoadAndAssign(&m.objs, nil); err != nil {
		// Perhaps only the multi-uprobe programs are refused.
		m.multi = false
		var base struct {
			osslMaps
			Ossl   *ebpf.Program `ebpf:"ossl_entry"`
			Go     *ebpf.Program `ebpf:"go_entry"`
			Named  *ebpf.Program `ebpf:"named_entry"`
			NSS    *ebpf.Program `ebpf:"nss_entry"`
			Gcrypt *ebpf.Program `ebpf:"gcrypt_entry"`
			Sym    *ebpf.Program `ebpf:"sym_entry"`
			Return *ebpf.Program `ebpf:"ossl_return"`
		}
		spec, serr := loadOssl()
		if serr == nil {
			capAggs(spec)
			for name := range spec.Programs {
				if strings.HasSuffix(name, "_multi") {
					delete(spec.Programs, name)
				}
			}
			serr = spec.LoadAndAssign(&base, nil)
		}
		if serr != nil {
			// The probes tell their targets apart by attach cookie, new in 5.15.
			return nil, kver.Explain(fmt.Errorf("load BPF programs: %w", err), "OpenSSL probes", 5, 15)
		}
		m.objs.osslMaps = base.osslMaps
		m.objs.OsslEntry, m.objs.GoEntry, m.objs.NamedEntry, m.objs.NssEntry = base.Ossl, base.Go, base.Named, base.NSS
		m.objs.GcryptEntry, m.objs.SymEntry, m.objs.OsslReturn = base.Gcrypt, base.Sym, base.Return
	}
	if cost, err := m.calibrate(); err == nil {
		m.HitCost, m.Calibrated = cost, true
	} else {
		m.HitCost, m.CalibrationErr = assumedHitCost, err
	}
	// Leave descriptors for everything else the agent opens.
	if most := (raiseFileLimit() - 512) / m.descriptorsPerProcess(); most < m.opts.MaxProcesses {
		m.opts.MaxProcesses, m.fdLimited = max(most, 1), true
	}
	return m, nil
}

// aggsMemory is the most memory the aggregates map may take. Its values are
// per CPU and allocated when the map is made.
const aggsMemory = 64 << 20

// capAggs lowers the number of aggregates the map holds, on a machine with
// so many CPUs that the full number would take more than aggsMemory. It
// returns the number, and whether that is fewer than the programs ask for.
func capAggs(spec *ebpf.CollectionSpec) (entries int, capped bool) {
	aggs := spec.Maps["aggs"]
	cpus, err := ebpf.PossibleCPU()
	if aggs == nil || err != nil {
		return 0, false
	}
	return aggEntries(aggs, cpus)
}

func aggEntries(aggs *ebpf.MapSpec, cpus int) (entries int, capped bool) {
	// Each CPU's value is rounded up to 8 bytes.
	perEntry := uint64(cpus) * uint64((aggs.ValueSize+7)&^7)
	if most := uint32(max(aggsMemory/perEntry, 256)); most < aggs.MaxEntries {
		aggs.MaxEntries, capped = most, true
	}
	return int(aggs.MaxEntries), capped
}

// Close removes every probe.
func (m *Manager) Close() {
	pids := make([]int, 0, len(m.procs))
	for pid := range m.procs {
		pids = append(pids, pid)
	}
	m.detach(pids...)
	m.objs.Close()
}

// detach removes the probes from processes, all at once: see closeAll.
func (m *Manager) detach(pids ...int) {
	var links []link.Link
	for _, pid := range pids {
		if p := m.procs[pid]; p != nil {
			links = append(links, p.links...)
			links = append(links, p.symLinks...)
			for _, k := range p.groups {
				m.objs.Groups.Delete(k)
			}
			delete(m.procs, pid)
		}
		delete(m.lastHits, pid)
	}
	closeAll(links)
}

// Probed returns how many processes currently carry probes.
func (m *Manager) Probed() int { return len(m.procs) }

//go:noinline
func calibTarget(x int) int { return x + 1 }

// calibrate measures the cost of one uprobe hit by probing a function in this
// process. Return probes are not measured this way (they are unsafe on Go
// stacks); the budget charges them at the same rate.
func (m *Manager) calibrate() (time.Duration, error) {
	ex, err := link.OpenExecutable("/proc/self/exe")
	if err != nil {
		return 0, err
	}
	run := func(n int) time.Duration {
		acc := 0
		start := time.Now()
		for i := 0; i < n; i++ {
			acc = calibTarget(acc)
		}
		_ = acc
		return time.Since(start) / time.Duration(n)
	}
	base := run(100000)
	// Located by address rather than by name, so stripped builds work too.
	off, err := selfFileOffset(reflect.ValueOf(calibTarget).Pointer())
	if err != nil {
		return 0, err
	}
	var l link.Link
	if m.multi {
		// Also the test of whether this kernel has multi-uprobe links:
		// one that lacks them can still accept the programs.
		l, err = ex.UprobeMulti(nil, m.objs.OsslEntryMulti,
			&link.UprobeMultiOptions{PID: uint32(os.Getpid()), Cookies: []uint64{255}, Addresses: []uint64{off}})
		m.multi = err == nil
	}
	if !m.multi {
		l, err = ex.Uprobe("calibTarget", m.objs.OsslEntry,
			&link.UprobeOptions{PID: os.Getpid(), Cookie: 255, Address: off})
	}
	if err != nil {
		return 0, err
	}
	probed := run(300)
	l.Close()
	if probed <= base {
		return 0, errors.New("probe did not fire during calibration")
	}
	return probed - base, nil
}

// selfFileOffset converts an address in this process's text to an offset in
// its executable file, using the mapping that contains it.
func selfFileOffset(addr uintptr) (uint64, error) {
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// start-end perms offset dev inode path
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		lo, hi, ok := strings.Cut(fields[0], "-")
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		offset, err3 := strconv.ParseUint(fields[2], 16, 64)
		if !ok || err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if uint64(addr) >= start && uint64(addr) < end {
			return uint64(addr) - start + offset, nil
		}
	}
	return 0, errors.New("own text mapping not found")
}

// Poll attaches to newly matching processes, forgets dead ones, enforces the
// budget, and returns cumulative operation records plus anything the operator
// should be told.
func (m *Manager) Poll(now time.Time) (ops []inventory.LibraryOp, notices []string) {
	notices = append(notices, m.rescan(now)...)
	notices = append(notices, m.enforceBudget(now)...)
	notices = append(notices, m.sample(now)...)
	ops, err := m.read(now)
	if err != nil {
		notices = append(notices, fmt.Sprintf("OpenSSL probe results could not be read: %v", err))
	}
	return ops, notices
}

func (m *Manager) rescan(now time.Time) (notices []string) {
	ents, err := os.ReadDir(m.opts.Proc)
	if err != nil {
		return []string{fmt.Sprintf("OpenSSL probes: %v", err)}
	}
	alive := map[int]bool{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		alive[pid] = true
		if m.procs[pid] != nil || m.over[pid] {
			continue
		}
		if at, ok := m.skipped[pid]; ok && now.Sub(at) < time.Minute {
			continue
		}
		comm := strings.TrimSpace(readFile(filepath.Join(m.opts.Proc, e.Name(), "comm")))
		w := m.opts.Resolve(pid, comm)
		w.PID = pid
		matched := false
		for _, s := range m.opts.Selectors {
			matched = matched || s.Match(w)
		}
		for _, s := range m.opts.Exclude {
			matched = matched && !s.Match(w)
		}
		if !matched {
			m.skipped[pid] = now
			continue
		}
		if len(m.procs) >= m.opts.MaxProcesses {
			// Not marked as skipped: it is picked up when a slot frees.
			if !m.capped {
				m.capped = true
				why := "the limit (--probe-max-processes)"
				if m.fdLimited {
					why = fmt.Sprintf("as many as this process's open-file limit allows at %d descriptors each (this kernel has no multi-uprobe links, new in Linux 6.6)", m.descriptorsPerProcess())
				}
				notices = append(notices, fmt.Sprintf(
					"OpenSSL probes are attached to %d processes, %s; operations in other matching processes are not observed", len(m.procs), why))
			}
			continue
		}
		p, err := m.attach(pid, w)
		if err != nil {
			// A selected process without OpenSSL is not a problem to
			// report; a failed attach is.
			var unsup unsupportedError
			if errors.As(err, &unsup) {
				// Said once per library, not once per process using it.
				if !m.refused[unsup.library] {
					m.refused[unsup.library] = true
					notices = append(notices, fmt.Sprintf(
						"OpenSSL probes: %s (first seen in pid %d, %s); operations in processes using it are not observed", err, pid, w.Name()))
				}
			} else if !errors.Is(err, errNoOpenSSL) {
				notices = append(notices, fmt.Sprintf("OpenSSL probes not attached to pid %d (%s): %v", pid, w.Name(), err))
			}
			m.skipped[pid] = now
			continue
		}
		m.procs[pid], m.known[pid] = p, w
	}
	var gone []int
	for pid := range m.procs {
		if !alive[pid] {
			gone = append(gone, pid)
		}
	}
	m.detach(gone...)
	for pid := range m.skipped {
		if !alive[pid] {
			delete(m.skipped, pid)
		}
	}
	return notices
}

var errNoOpenSSL = errors.New("no OpenSSL libcrypto found")

// unsupportedError is returned for a process that maps a libcrypto the probes
// refuse: a newer OpenSSL than any checked, BoringSSL, AWS-LC or LibreSSL.
type unsupportedError struct{ library string }

func (e unsupportedError) Error() string {
	return e.library + " is not an OpenSSL version the probes support"
}

// attach finds libcrypto in a process and probes it for that process only.
func (m *Manager) attach(pid int, w inventory.Workload) (*proc, error) {
	root := filepath.Join(m.opts.Proc, strconv.Itoa(pid))
	// Candidates: mapped libcrypto, the other shared libraries probed by
	// their exports (Nettle's libhogweed and libnettle, leancrypto, NSS's libnss3,
	// libgcrypt, libsodium, libmbedcrypto, libwolfssl), then the executable
	// itself (static link).
	type candidate struct{ path, mapped string }
	var candidates []candidate
	mapped := ""
	if f, err := os.Open(filepath.Join(root, "maps")); err == nil {
		seen := map[string]bool{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 6 || seen[fields[5]] {
				continue
			}
			base := filepath.Base(fields[5])
			crypto := strings.HasPrefix(base, "libcrypto.so")
			if crypto && mapped != "" {
				continue // one libcrypto
			}
			if crypto || strings.HasPrefix(base, "libhogweed.so") || strings.HasPrefix(base, "libnettle.so") || strings.HasPrefix(base, "libleancrypto") || strings.HasPrefix(base, "libnss3.so") || strings.HasPrefix(base, "libgcrypt.so") ||
				strings.HasPrefix(base, "libsodium.so") || strings.HasPrefix(base, "libmbedcrypto.so") || strings.HasPrefix(base, "libwolfssl.so") {
				seen[fields[5]] = true
				// Through the process's own root, so container copies resolve.
				candidates = append(candidates, candidate{filepath.Join(root, "root", fields[5]), fields[5]})
				if crypto {
					mapped = fields[5]
				}
			}
		}
		f.Close()
	}
	candidates = append(candidates, candidate{path: filepath.Join(root, "exe")})
	// A process can have several: a Go program that also loads libcrypto,
	// or a program using GnuTLS whose libraries load OpenSSL too.
	p := &proc{workload: w}
	for _, c := range candidates {
		path := c.path
		lib := m.library(path)
		if lib.flavor == 0 || len(lib.offsets) == 0 && (m.opts.NoSymmetric || len(lib.symOffsets)+len(lib.winOffsets) == 0) {
			continue
		}
		links, err := m.probe(pid, path, lib)
		if err != nil {
			closeAll(p.links)
			return nil, err
		}
		if p.library == "" {
			p.library = path
		}
		p.links = append(p.links, links...)
		if !m.opts.NoSymmetric && len(lib.symOffsets) > 0 {
			ex, err := link.OpenExecutable(path)
			if err == nil {
				var sym []link.Link
				sym, err = m.probeSet(ex, pid, lib.symSymbols, lib.symOffsets, lib.symCookies, lib.flavor != flavorGo)
				p.symLinks = append(p.symLinks, sym...)
			}
			if err != nil {
				closeAll(p.links)
				closeAll(p.symLinks)
				return nil, fmt.Errorf("symmetric probes: %w", err)
			}
		}
		if !m.opts.NoSymmetric && m.opts.SampleEvery > 0 && len(lib.winOffsets) > 0 {
			p.windows = append(p.windows, window{path, lib})
		}
		if lib.flavor == flavorGo {
			m.goVer[pid] = lib.version
		}
		if lib.flavor == flavorNamed || lib.flavor == flavorNSS || lib.flavor == flavorGcrypt {
			if m.namedVer[pid] == nil {
				m.namedVer[pid] = map[string]string{}
			}
			for l, v := range lib.versions {
				m.namedVer[pid][l] = v
			}
		}
		if lib.flavor == flavorNamed {
			// Without these the curve of a key is not known, and its
			// operations are reported without one.
			bias, ok := uint64(0), false
			if lib.shared {
				bias, ok = sharedBias(m.opts.Proc, pid, c.mapped, lib.base)
			} else {
				bias, ok = loadBias(m.opts.Proc, pid, lib.entry)
			}
			if ok {
				for addr, mark := range lib.objects {
					k := osslGroupKey{Tgid: uint32(pid), Addr: addr + bias}
					if m.objs.Groups.Put(k, mark) == nil {
						p.groups = append(p.groups, k)
					}
				}
			}
		}
	}
	if len(p.links)+len(p.symLinks)+len(p.windows) > 0 {
		// The first window opens at the next poll.
		p.nextWindow = time.Now()
		return p, nil
	}
	if mapped != "" {
		return nil, unsupportedError{mapped}
	}
	return nil, errNoOpenSSL
}

// closeAll removes probes. On recent kernels each link freed waits for a
// grace period, close to 100 ms, so one after another a few hundred processes
// take minutes. Closed together they share the wait, which measured six
// times faster; what remains is the kernel's own work, and it grows with the
// number of live processes that map the same library (about a minute to
// leave 400 of them at once).
// probe attaches one library's probes in one process. Go functions get no
// return probe: see gobin.go.
func (m *Manager) probe(pid int, path string, lib library) (links []link.Link, err error) {
	// Offsets are passed in, so the file's symbols are read once per
	// library and not once per process.
	if len(lib.offsets) == 0 {
		return nil, nil // only symmetric probes (libnettle)
	}
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, err
	}
	links, err = m.probeSet(ex, pid, lib.symbols, lib.offsets, lib.cookies, lib.flavor != flavorGo)
	if err != nil || len(lib.markOffsets) == 0 {
		return links, err
	}
	marks, err := m.probeSet(ex, pid, lib.markSymbols, lib.markOffsets, lib.markCookies, false)
	if err != nil {
		closeAll(links)
		return nil, err
	}
	return append(links, marks...), nil
}

// entryProgram is the program for a target's entry probe: each kind of
// target (the flavor in its cookie) has its own. See bpf/ossl.bpf.c.
func (m *Manager) entryProgram(cookie uint64) *ebpf.Program {
	o := &m.objs.osslPrograms
	switch (cookie >> 16) & 0xff {
	case flavorGo:
		return pick(m.multi, o.GoEntryMulti, o.GoEntry)
	case flavorNamed:
		return pick(m.multi, o.NamedEntryMulti, o.NamedEntry)
	case flavorNSS:
		return pick(m.multi, o.NssEntryMulti, o.NssEntry)
	case flavorGcrypt:
		return pick(m.multi, o.GcryptEntryMulti, o.GcryptEntry)
	case flavorSym:
		return pick(m.multi, o.SymEntryMulti, o.SymEntry)
	}
	return pick(m.multi, o.OsslEntryMulti, o.OsslEntry)
}

func pick(multi bool, a, b *ebpf.Program) *ebpf.Program {
	if multi {
		return a
	}
	return b
}

func (m *Manager) probeSet(ex *link.Executable, pid int, symbols []string, offsets, cookies []uint64, returns bool) (links []link.Link, err error) {
	// Return probes go first, and entry probes after: a call made between
	// the two would otherwise be entered and never left, and every call
	// after it on that thread taken for a nested one. A return seen without
	// its entry is ignored.
	if m.multi {
		if returns {
			// Entry and return must both attach, or nesting depth goes wrong.
			ret, err := ex.UretprobeMulti(nil, m.objs.OsslReturnMulti, &link.UprobeMultiOptions{PID: uint32(pid), Addresses: offsets, Cookies: cookies})
			if err != nil {
				return nil, fmt.Errorf("return probes: %w", err)
			}
			links = append(links, returnLink{ret})
		}
		// One link for each entry program the set needs: nearly always one.
		var progs []*ebpf.Program
		sets := map[*ebpf.Program]*link.UprobeMultiOptions{}
		for i, off := range offsets {
			prog := m.entryProgram(cookies[i])
			opts := sets[prog]
			if opts == nil {
				opts = &link.UprobeMultiOptions{PID: uint32(pid)}
				sets[prog], progs = opts, append(progs, prog)
			}
			opts.Addresses, opts.Cookies = append(opts.Addresses, off), append(opts.Cookies, cookies[i])
		}
		for _, prog := range progs {
			entry, err := ex.UprobeMulti(nil, prog, sets[prog])
			if err != nil {
				closeAll(links)
				return nil, err
			}
			links = append(links, entry)
		}
		return links, nil
	}
	if returns {
		for i, off := range offsets {
			opts := &link.UprobeOptions{PID: pid, Cookie: cookies[i], Address: off}
			ret, err := ex.Uretprobe(symbols[i], m.objs.OsslReturn, opts)
			if err != nil {
				closeAll(links)
				return nil, fmt.Errorf("%s return: %w", symbols[i], err)
			}
			links = append(links, returnLink{ret})
		}
	}
	for i, off := range offsets {
		opts := &link.UprobeOptions{PID: pid, Cookie: cookies[i], Address: off}
		entry, err := ex.Uprobe(symbols[i], m.entryProgram(cookies[i]), opts)
		if err != nil {
			closeAll(links)
			return nil, fmt.Errorf("%s: %w", symbols[i], err)
		}
		links = append(links, entry)
	}
	return links, nil
}

// Entry probes are closed before return probes: the other way round, a
// call made in between would be entered and never left, and every call
// after it on that thread taken for a nested one.
func closeAll(ls []link.Link) {
	var entries, returns []link.Link
	for _, l := range ls {
		if _, ok := l.(returnLink); ok {
			returns = append(returns, l)
		} else {
			entries = append(entries, l)
		}
	}
	closeTogether(entries)
	closeTogether(returns)
}

// returnLink marks a return probe's link for closeAll.
type returnLink struct{ link.Link }

func closeTogether(ls []link.Link) {
	const atOnce = 64
	var wg sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, l := range ls {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			l.Close()
			<-slots
		}()
	}
	wg.Wait()
}

// Layout names the struct layout family the probes would use for a libcrypto
// file ("1.1", "3" or "4"), or "" if the file is not an OpenSSL they support.
func Layout(path string) string { return layouts[detectFlavor(path)].name }

// library is what attaching to a libcrypto file needs: which layout family
// it is, and where in the file each function to probe begins.
type library struct {
	flavor  int      // as detectFlavor, or flavorGo
	version string   // Go executables: the Go version that built it
	symbols []string // the targets this file has
	offsets []uint64 // their file offsets
	cookies []uint64 // and attach cookies
	// Rust executables: the version of each crypto library in it, and the
	// marker functions, which are probed at entry only (see rustbin.go).
	versions                 map[string]string
	markSymbols              []string
	markOffsets, markCookies []uint64
	// and the variables that stand for a marker, by address in the file,
	// with the file's entry point to tell where a process has loaded it.
	objects map[uint64]uint32
	entry   uint64
	// shared: the file is a shared library, and where a process has loaded
	// it is told by its first mapping, which holds the address base.
	shared bool
	base   uint64
	// The setup of symmetric ciphers and digests (symmetric.go): what is
	// probed continuously, and what only in sampling windows.
	symSymbols, winSymbols []string
	symOffsets, symCookies []uint64
	winOffsets, winCookies []uint64
}

func detectFlavor(path string) int {
	if f := detect(path).flavor; f != flavorGo && f != flavorNamed && f != flavorNSS && f != flavorGcrypt {
		return f
	}
	return 0
}

// detectFlavor reports 4 for an OpenSSL 4 libcrypto, 3 for OpenSSL 3, 1 for
// 1.1, and 0 otherwise.
// BoringSSL and AWS-LC share function names but not struct layouts, so they
// are refused.
func detect(path string) (lib library) {
	f, err := elf.Open(path)
	if err != nil {
		return lib
	}
	defer f.Close()
	lib.flavor = flavorOf(f, func(name string, value uint64) {
		// Address to file offset, through the segment that holds it.
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && value >= p.Vaddr && value < p.Vaddr+p.Memsz {
				lib.symbols, lib.offsets = append(lib.symbols, name), append(lib.offsets, value-p.Vaddr+p.Off)
				return
			}
		}
	})
	if lib.flavor == 0 {
		offset := func(addr uint64) (uint64, bool) {
			for _, p := range f.Progs {
				if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && addr >= p.Vaddr && addr < p.Vaddr+p.Memsz {
					return addr - p.Vaddr + p.Off, true
				}
			}
			return 0, false
		}
		if lib = detectShared(f, path, offset); lib.flavor != 0 {
			return lib
		}
		if lib = detectGo(path, f, offset); lib.flavor == 0 {
			lib = detectNamed(f, offset)
		}
		return lib
	}
	for _, name := range lib.symbols {
		lib.cookies = append(lib.cookies, cookie(targetIndex[name], lib.flavor))
	}
	offs := funcOffsets(f, osslSymNames)
	lib.addSym(osslSym, symOpenSSL, uint64(lib.flavor), func(name string) (uint64, bool) {
		off, ok := offs[name]
		return off, ok
	})
	return lib
}

// targetIndex maps a probed function's name to its place in targets.
var targetIndex = func() map[string]int {
	m := map[string]int{}
	for i, t := range targets {
		m[t.symbol] = i
	}
	return m
}()

// flavorOf is detectFlavor on an open file. It calls found with the address
// of each function the probes attach to.
func flavorOf(f *elf.File, found func(name string, value uint64)) int {
	defined := map[string]bool{}
	dyn, _ := f.DynamicSymbols()
	syms, _ := f.Symbols()
	for _, group := range [][]elf.Symbol{dyn, syms} {
		for _, s := range group {
			if s.Section != elf.SHN_UNDEF {
				if _, ok := targetIndex[s.Name]; ok && !defined[s.Name] && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
					found(s.Name, s.Value)
				}
				defined[s.Name] = true
			}
		}
	}
	if !defined["EVP_PKEY_derive"] || defined["BORINGSSL_self_test"] || defined["AWSLC_version_string"] || defined["awslc_version_string"] {
		return 0
	}
	// A shared library says which ABI it is. Only the families whose layouts
	// were checked are accepted; a future libcrypto.so.5 is refused rather
	// than assumed to look like 4.
	if sonames, _ := f.DynString(elf.DT_SONAME); len(sonames) > 0 {
		switch sonames[0] {
		case "libcrypto.so.4":
			return 4
		case "libcrypto.so.3":
			return 3
		case "libcrypto.so.1.1":
			return 1
		}
		return 0
	}
	// No soname: OpenSSL linked into an executable. Go by its symbols.
	switch {
	case defined["EVP_PKEY_CTX_new_from_name"]:
		// OpenSSL 4 has this too, with a different layout, and no statically
		// linked 4 has been checked. EVP_MD_meth_new exists in every 3.x and
		// was removed in 4.0, so its absence means "not known to be 3".
		if !defined["EVP_MD_meth_new"] {
			return 0
		}
		return 3
	case defined["OPENSSL_init_crypto"]:
		return 1
	}
	return 0
}

// hitCount is a process's probe hits so far. The kernel side counts them on
// whichever CPU a probe fired on; the total is what the budget is charged.
func hitCount(hits *ebpf.Map, pid int) (uint64, error) {
	var perCPU []uint64
	if err := hits.Lookup(uint32(pid), &perCPU); err != nil {
		return 0, err
	}
	var n uint64
	for _, v := range perCPU {
		n += v
	}
	return n, nil
}

// enforceBudget removes probes from any process whose probe hits, at the
// measured cost per hit, exceed the allowed share of a CPU.
func (m *Manager) enforceBudget(now time.Time) (notices []string) {
	elapsed := now.Sub(m.lastPoll)
	first := m.lastPoll.IsZero()
	m.lastPoll = now
	for pid, p := range m.procs {
		n, err := hitCount(m.objs.Hits, pid)
		if err != nil {
			continue
		}
		prev, seen := m.lastHits[pid]
		m.lastHits[pid] = n
		if first || !seen || elapsed <= 0 || n < prev {
			continue
		}
		share := float64(n-prev) * float64(m.HitCost) / float64(elapsed)
		if share > m.opts.Budget && len(p.symLinks) > 0 {
			// The symmetric probes go first: what they find is the lesser
			// part of the inventory.
			closeAll(p.symLinks)
			p.symLinks = nil
			notices = append(notices, fmt.Sprintf(
				"symmetric cipher probes removed from pid %d (%s): the library probes were costing about %.2f%% of a CPU, above the %.2f%% budget; its public-key operations are still observed",
				pid, p.workload.Name(), share*100, m.opts.Budget*100))
			continue
		}
		if share > m.opts.Budget {
			m.detach(pid)
			m.over[pid] = true
			notices = append(notices, fmt.Sprintf(
				"library probes removed from pid %d (%s): they were costing about %.2f%% of a CPU, above the %.2f%% budget; its operations are no longer observed",
				pid, p.workload.Name(), share*100, m.opts.Budget*100))
		}
	}
	return notices
}

// read turns the kernel aggregates into records, merged per workload.
func (m *Manager) read(now time.Time) ([]inventory.LibraryOp, error) {
	type key struct {
		workload, library, layout, op, alg string
		sampled                            bool
	}
	type acc struct {
		w       inventory.Workload
		quantum string
		count   uint64
		totalNS uint64
		nested  uint64
		hist    [32]uint64
		untimed bool // a contributor was counted, not timed
	}
	merged := map[key]*acc{}
	var k osslAggKey
	var perCPU []osslAggVal
	it := m.objs.Aggs.Iterate()
	for it.Next(&k, &perCPU) {
		// Each CPU counted the operations that ended on it.
		var v osslAggVal
		for _, c := range perCPU {
			v.Count += c.Count
			v.TotalNs += c.TotalNs
			v.Nested += c.Nested
			for i, n := range c.Hist {
				v.Hist[i] += n
			}
		}
		w, ok := m.known[int(k.Tgid)]
		if !ok {
			continue
		}
		var mk key
		var quantum string
		var untimed bool
		if k.Flavor == flavorNamed {
			library, alg, nop, u, ok := namedAlgorithm(k.Nid)
			untimed = u
			if !ok {
				continue
			}
			if nop == opCipher || nop == opDigest {
				// Timed for the nesting check, but a setup's time says
				// nothing.
				sampled := namedTargets[k.Nid&0xffff].sampled
				mk, quantum, untimed = key{w.Name(), library, m.namedVer[int(k.Tgid)][library], opNames[nop], alg, sampled}, symQuantum(alg), true
			} else {
				op, q := classify(nop, alg)
				mk, quantum = key{w.Name(), library, m.namedVer[int(k.Tgid)][library], op, alg, false}, q
			}
		} else if k.Flavor == flavorSym && byte(k.Name[0]) > symBoringSSL {
			library, alg := libSymAlgorithm(byte(k.Name[0]), byte(k.Name[1]), k.Nid)
			if alg == "" {
				continue
			}
			mk, quantum, untimed = key{w.Name(), library, m.namedVer[int(k.Tgid)][library], opNames[k.Op], alg, k.Name[2] != 0}, symQuantum(alg), true
		} else if k.Flavor == flavorSym {
			library, layout := "openssl", layouts[int(k.Name[1])].name
			if k.Name[0] == symBoringSSL {
				library = "boringssl"
				if k.Name[1] == symLayoutAWSLC {
					library = "aws-lc"
				}
				layout = m.namedVer[int(k.Tgid)][library]
			}
			alg := symAlgorithm(byte(k.Name[0]), k.Nid)
			mk, quantum, untimed = key{w.Name(), library, layout, opNames[k.Op], alg, k.Name[2] != 0}, symQuantum(alg), true
		} else if k.Flavor == flavorGcrypt {
			gop, alg := gcryptAlgorithm(k.Op, k.Nid, k.Name)
			op, q := classify(gop, alg)
			mk, quantum = key{w.Name(), "libgcrypt", m.namedVer[int(k.Tgid)]["libgcrypt"], op, alg, false}, q
		} else if k.Flavor == flavorNSS {
			alg := nssAlgorithm(k.Op, uint32(k.Nid), k.Name)
			op, q := classify(k.Op, alg)
			mk, quantum = key{w.Name(), "nss", m.namedVer[int(k.Tgid)]["nss"], op, alg, false}, q
		} else if k.Flavor == flavorGo {
			target := int(k.Nid & 0xffff)
			if target >= len(goTargets) {
				continue
			}
			t := goTargets[target]
			if t.symmetric() {
				alg := t.algorithmOf(uint32(k.Nid) >> 16)
				if alg == "" {
					continue
				}
				mk, quantum = key{w.Name(), "go", m.goVer[int(k.Tgid)], opNames[k.Op], alg, t.sampled}, symQuantum(alg)
			} else {
				op, q := classify(k.Op, t.algorithm)
				mk, quantum = key{w.Name(), "go", m.goVer[int(k.Tgid)], op, t.algorithm, false}, q
			}
		} else {
			alg := algorithm(k.Flavor, k.Nid, cstr(k.Name[:]))
			op, q := classify(k.Op, alg)
			mk, quantum = key{w.Name(), "openssl", layouts[int(k.Flavor)].name, op, alg, false}, q
		}
		a := merged[mk]
		if a == nil {
			w.PID = 0
			a = &acc{w: w, quantum: quantum}
			merged[mk] = a
		}
		a.untimed = a.untimed || untimed
		a.count += v.Count
		a.totalNS += v.TotalNs
		a.nested += v.Nested
		for i, n := range v.Hist {
			a.hist[i] += n
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	out := make([]inventory.LibraryOp, 0, len(merged))
	for mk, a := range merged {
		if a.count == 0 {
			continue
		}
		if mk.library == "go" || a.untimed {
			// Counted at entry only, at least in part, or only to be
			// counted: no durations.
			out = append(out, inventory.LibraryOp{Time: now, Workload: a.w, Library: mk.library, Layout: mk.layout,
				Op: mk.op, Algorithm: mk.alg, Quantum: a.quantum, Count: a.count, Untimed: true, Sampled: mk.sampled})
			continue
		}
		mean := float64(a.totalNS) / float64(a.count) / 1e3
		// Inside the timed window: roughly one hit's worth for the outer
		// entry and return, plus two hits for every nested probed call.
		overhead := float64(m.HitCost) / 1e3 * (1 + 2*float64(a.nested)/float64(a.count))
		out = append(out, inventory.LibraryOp{
			Time: now, Workload: a.w, Library: mk.library, Layout: mk.layout, Op: mk.op, Algorithm: mk.alg,
			Quantum: a.quantum, Count: a.count, MeanMicros: round(mean),
			P50Micros: inventory.Log2Quantile(a.hist[:], a.count, 0.50), P99Micros: inventory.Log2Quantile(a.hist[:], a.count, 0.99),
			ProbeOverheadMicros: round(overhead), LatencyReliable: mean >= 5*overhead,
			Log2NS: trim(a.hist[:]),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Workload.Name() != y.Workload.Name() {
			return x.Workload.Name() < y.Workload.Name()
		}
		if x.Library != y.Library {
			return x.Library < y.Library
		}
		if x.Op != y.Op {
			return x.Op < y.Op
		}
		if x.Algorithm != y.Algorithm {
			return x.Algorithm < y.Algorithm
		}
		return !x.Sampled && y.Sampled
	})
	return out, nil
}

func trim(h []uint64) []uint64 {
	end := len(h)
	for end > 0 && h[end-1] == 0 {
		end--
	}
	return append([]uint64(nil), h[:end]...)
}

func round(v float64) float64 { return math.Round(v*10) / 10 }

func cstr(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// IsPermission reports whether err means this environment does not allow
// uprobes at all.
func IsPermission(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}
