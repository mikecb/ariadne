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
// pid:N, or "all".
func ParseSelector(s string) (Selector, error) {
	if s == "all" {
		return Selector{"all", ""}, nil
	}
	kind, value, ok := strings.Cut(s, ":")
	switch kind {
	case "unit", "exe", "comm", "container", "pid":
		if ok && value != "" {
			return Selector{kind, value}, nil
		}
	}
	return Selector{}, fmt.Errorf("bad selector %q: want unit:NAME, exe:PATH, comm:NAME, container:ID, pid:N or all", s)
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
	skipped  map[int]time.Time          // examined and not probed; re-examined later
	over     map[int]bool               // removed for exceeding the budget
	lastHits map[int]uint64
	lastPoll time.Time
	// flavors caches library recognition by file identity: with many
	// processes selected, almost all of them map the same few files.
	flavors map[fileID]int
	capped  bool // the process limit has been reported
	// refused holds the libcrypto paths already reported as unsupported.
	refused map[string]bool
}

type fileID struct {
	dev, ino uint64
	size     int64
}

// raiseFileLimit lifts the open-file soft limit to the hard limit. Probing
// many processes needs far more descriptors than the usual default of 1024.
func raiseFileLimit() {
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil && lim.Cur < lim.Max {
		lim.Cur = lim.Max
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
}

// flavor is detectFlavor with a cache.
func (m *Manager) flavor(path string) int {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	id := fileID{size: st.Size()}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		id.dev, id.ino = uint64(sys.Dev), sys.Ino
	}
	if f, ok := m.flavors[id]; ok {
		return f
	}
	f := detectFlavor(path)
	if m.flavors == nil {
		m.flavors = map[fileID]int{}
	}
	m.flavors[id] = f
	return f
}

type proc struct {
	workload inventory.Workload
	layout   layout
	library  string
	links    []link.Link
}

// Open loads the programs and measures what a probe hit costs here.
func Open(opts Options) (*Manager, error) {
	if opts.Budget <= 0 {
		opts.Budget = 0.005
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = 256
	}
	raiseFileLimit()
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
		skipped: map[int]time.Time{}, over: map[int]bool{}, lastHits: map[int]uint64{}}
	if err := loadOsslObjects(&m.objs, nil); err != nil {
		// The probes tell their targets apart by attach cookie, new in 5.15.
		return nil, kver.Explain(fmt.Errorf("load BPF programs: %w", err), "OpenSSL probes", 5, 15)
	}
	if cost, err := m.calibrate(); err == nil {
		m.HitCost, m.Calibrated = cost, true
	} else {
		m.HitCost, m.CalibrationErr = assumedHitCost, err
	}
	return m, nil
}

// Close removes every probe.
func (m *Manager) Close() {
	for pid := range m.procs {
		m.detach(pid)
	}
	m.objs.Close()
}

func (m *Manager) detach(pid int) {
	if p := m.procs[pid]; p != nil {
		for _, l := range p.links {
			l.Close()
		}
		delete(m.procs, pid)
	}
	delete(m.lastHits, pid)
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
	l, err := ex.Uprobe("calibTarget", m.objs.OsslEntry,
		&link.UprobeOptions{PID: os.Getpid(), Cookie: 255, Address: off})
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
				notices = append(notices, fmt.Sprintf(
					"OpenSSL probes are attached to %d processes, the limit; operations in other matching processes are not observed", m.opts.MaxProcesses))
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
	for pid := range m.procs {
		if !alive[pid] {
			m.detach(pid)
		}
	}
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
	// Candidates: mapped libcrypto, then the executable itself (static link).
	var candidates []string
	mapped := ""
	if f, err := os.Open(filepath.Join(root, "maps")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 6 && strings.HasPrefix(filepath.Base(fields[5]), "libcrypto.so") {
				// Through the process's own root, so container copies resolve.
				candidates = append(candidates, filepath.Join(root, "root", fields[5]))
				mapped = fields[5]
				break
			}
		}
		f.Close()
	}
	candidates = append(candidates, filepath.Join(root, "exe"))
	for _, path := range candidates {
		flavor := m.flavor(path)
		if flavor == 0 {
			continue
		}
		lay := layouts[flavor]
		ex, err := link.OpenExecutable(path)
		if err != nil {
			return nil, err
		}
		p := &proc{workload: w, layout: lay, library: path}
		for i, t := range targets {
			opts := &link.UprobeOptions{PID: pid, Cookie: cookie(i, flavor)}
			entry, err := ex.Uprobe(t.symbol, m.objs.OsslEntry, opts)
			if err != nil {
				if errors.Is(err, link.ErrNoSymbol) || errors.Is(err, ebpf.ErrNotSupported) {
					continue // not in this version
				}
				closeAll(p.links)
				return nil, fmt.Errorf("%s: %w", t.symbol, err)
			}
			// Entry and return must both attach, or nesting depth goes wrong.
			ret, err := ex.Uretprobe(t.symbol, m.objs.OsslReturn, opts)
			if err != nil {
				entry.Close()
				closeAll(p.links)
				return nil, fmt.Errorf("%s return: %w", t.symbol, err)
			}
			p.links = append(p.links, entry, ret)
		}
		if len(p.links) == 0 {
			return nil, errNoOpenSSL
		}
		return p, nil
	}
	if mapped != "" {
		return nil, unsupportedError{mapped}
	}
	return nil, errNoOpenSSL
}

func closeAll(ls []link.Link) {
	for _, l := range ls {
		l.Close()
	}
}

// Layout names the struct layout family the probes would use for a libcrypto
// file ("1.1", "3" or "4"), or "" if the file is not an OpenSSL they support.
func Layout(path string) string { return layouts[detectFlavor(path)].name }

// detectFlavor reports 4 for an OpenSSL 4 libcrypto, 3 for OpenSSL 3, 1 for
// 1.1, and 0 otherwise.
// BoringSSL and AWS-LC share function names but not struct layouts, so they
// are refused.
func detectFlavor(path string) int {
	f, err := elf.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	defined := map[string]bool{}
	dyn, _ := f.DynamicSymbols()
	syms, _ := f.Symbols()
	for _, group := range [][]elf.Symbol{dyn, syms} {
		for _, s := range group {
			if s.Section != elf.SHN_UNDEF {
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

// enforceBudget removes probes from any process whose probe hits, at the
// measured cost per hit, exceed the allowed share of a CPU.
func (m *Manager) enforceBudget(now time.Time) (notices []string) {
	elapsed := now.Sub(m.lastPoll)
	first := m.lastPoll.IsZero()
	m.lastPoll = now
	for pid, p := range m.procs {
		var n uint64
		if err := m.objs.Hits.Lookup(uint32(pid), &n); err != nil {
			continue
		}
		prev, seen := m.lastHits[pid]
		m.lastHits[pid] = n
		if first || !seen || elapsed <= 0 || n < prev {
			continue
		}
		share := float64(n-prev) * float64(m.HitCost) / float64(elapsed)
		if share > m.opts.Budget {
			m.detach(pid)
			m.over[pid] = true
			notices = append(notices, fmt.Sprintf(
				"OpenSSL probes removed from pid %d (%s): they were costing about %.2f%% of a CPU, above the %.2f%% budget; its operations are no longer observed",
				pid, p.workload.Name(), share*100, m.opts.Budget*100))
		}
	}
	return notices
}

// read turns the kernel aggregates into records, merged per workload.
func (m *Manager) read(now time.Time) ([]inventory.LibraryOp, error) {
	type key struct{ workload, layout, op, alg string }
	type acc struct {
		w       inventory.Workload
		quantum string
		count   uint64
		totalNS uint64
		nested  uint64
		hist    [32]uint64
	}
	merged := map[key]*acc{}
	var k osslAggKey
	var v osslAggVal
	it := m.objs.Aggs.Iterate()
	for it.Next(&k, &v) {
		w, ok := m.known[int(k.Tgid)]
		if !ok {
			continue
		}
		alg := algorithm(k.Flavor, k.Nid, cstr(k.Name[:]))
		op, quantum := classify(k.Op, alg)
		mk := key{w.Name(), layouts[int(k.Flavor)].name, op, alg}
		a := merged[mk]
		if a == nil {
			w.PID = 0
			a = &acc{w: w, quantum: quantum}
			merged[mk] = a
		}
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
		mean := float64(a.totalNS) / float64(a.count) / 1e3
		// Inside the timed window: roughly one hit's worth for the outer
		// entry and return, plus two hits for every nested probed call.
		overhead := float64(m.HitCost) / 1e3 * (1 + 2*float64(a.nested)/float64(a.count))
		out = append(out, inventory.LibraryOp{
			Time: now, Workload: a.w, Library: "openssl", Layout: mk.layout, Op: mk.op, Algorithm: mk.alg,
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
		if x.Op != y.Op {
			return x.Op < y.Op
		}
		return x.Algorithm < y.Algorithm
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
