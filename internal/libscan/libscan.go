// Package libscan finds cryptographic implementations loaded by running
// processes. Ariadne does not observe calls inside them (unless a library
// probe is enabled), so this is how the inventory states its blind spots.
package libscan

import (
	"bufio"
	"debug/buildinfo"
	"debug/elf"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// sharedLibs maps a shared-object name prefix to a short library name.
var sharedLibs = []struct{ prefix, name string }{
	{"libssl.so", "openssl"}, {"libcrypto.so", "openssl"},
	{"libgnutls.so", "gnutls"},
	{"libnss3.so", "nss"}, {"libfreebl", "nss"},
	{"libgcrypt.so", "libgcrypt"},
	{"libsodium.so", "libsodium"},
	{"libwolfssl.so", "wolfssl"},
	{"libmbedtls.so", "mbedtls"}, {"libmbedcrypto.so", "mbedtls"},
	{"libnettle.so", "nettle"},
	{"libleancrypto", "leancrypto"},
	{"libbotan", "botan"},
	{"libs2n.so", "s2n"},
	{"libjvm.so", "jvm"},
}

// staticSymbols identifies a TLS library linked into an executable.
// BoringSSL and AWS-LC export OpenSSL's names too, so they are checked first.
var staticSymbols = []struct{ symbol, name string }{
	{"BORINGSSL_self_test", "boringssl-static"},
	{"AWSLC_version_string", "aws-lc-static"},
	{"awslc_version_string", "aws-lc-static"},
	{"OPENSSL_init_ssl", "openssl-static"},
	{"gnutls_global_init", "gnutls-static"},
	{"wolfSSL_Init", "wolfssl-static"},
}

// Scanner scans a proc filesystem. Executable inspection is cached by file
// identity, because many processes share few executables.
type Scanner struct {
	Proc string // default /proc
	// Resolve maps a process to its workload.
	Resolve func(pid int, comm string) inventory.Workload

	mu       sync.Mutex
	exeCache map[exeID][]string
}

type exeID struct {
	path  string
	size  int64
	mtime time.Time
}

// Scan returns one record per workload that has at least one cryptographic
// implementation loaded, ordered by workload name. Processes that exit during
// the scan are skipped.
func (s *Scanner) Scan(now time.Time) []inventory.Library {
	proc := s.Proc
	if proc == "" {
		proc = "/proc"
	}
	ents, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	type group struct {
		w     inventory.Workload
		procs int
		libs  map[string]bool
	}
	groups := map[string]*group{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(proc, e.Name())
		libs := s.processLibs(dir)
		if len(libs) == 0 {
			continue
		}
		comm := strings.TrimSpace(readFile(filepath.Join(dir, "comm")))
		w := inventory.Workload{PID: pid, Comm: comm}
		if s.Resolve != nil {
			w = s.Resolve(pid, comm)
		}
		g := groups[w.Name()]
		if g == nil {
			w.PID = 0 // the record describes a workload, not one process
			g = &group{w: w, libs: map[string]bool{}}
			groups[w.Name()] = g
		}
		g.procs++
		for _, l := range libs {
			g.libs[l] = true
		}
	}
	out := make([]inventory.Library, 0, len(groups))
	for _, g := range groups {
		l := inventory.Library{Time: now, Workload: g.w, Processes: g.procs}
		for name := range g.libs {
			l.Libraries = append(l.Libraries, name)
		}
		sort.Strings(l.Libraries)
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Workload.Name() < out[j].Workload.Name() })
	return out
}

// Process returns the record for a single process, or false if it has no
// cryptographic implementation loaded or has already exited. It lets a caller
// inspect a short-lived process the moment it is first seen.
func (s *Scanner) Process(pid int, w inventory.Workload, now time.Time) (inventory.Library, bool) {
	proc := s.Proc
	if proc == "" {
		proc = "/proc"
	}
	libs := s.processLibs(filepath.Join(proc, strconv.Itoa(pid)))
	if len(libs) == 0 {
		return inventory.Library{}, false
	}
	sort.Strings(libs)
	w.PID = 0
	return inventory.Library{Time: now, Workload: w, Processes: 1, Libraries: libs}, true
}

func (s *Scanner) processLibs(dir string) []string {
	f, err := os.Open(filepath.Join(dir, "maps"))
	if err != nil {
		return nil
	}
	defer f.Close()
	found := map[string]bool{}
	mapped := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		mapped = true
		// address perms offset dev inode pathname
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		base := filepath.Base(fields[5])
		for _, l := range sharedLibs {
			if strings.HasPrefix(base, l.prefix) {
				found[l.name] = true
			}
		}
	}
	if !mapped {
		return nil // kernel thread, or not readable
	}
	for _, l := range s.exeLibs(filepath.Join(dir, "exe")) {
		found[l] = true
	}
	out := make([]string, 0, len(found))
	for l := range found {
		out = append(out, l)
	}
	return out
}

// exeLibs inspects the executable itself: Go binaries carry their own crypto
// implementation, and some programs link a TLS library statically.
func (s *Scanner) exeLibs(link string) []string {
	st, err := os.Stat(link)
	if err != nil {
		return nil
	}
	target, _ := os.Readlink(link)
	id := exeID{target, st.Size(), st.ModTime()}
	s.mu.Lock()
	libs, ok := s.exeCache[id]
	s.mu.Unlock()
	if ok {
		return libs
	}
	if _, err := buildinfo.ReadFile(link); err == nil {
		libs = append(libs, "go")
	}
	if f, err := elf.Open(link); err == nil {
		syms, _ := f.Symbols()
		dyn, _ := f.DynamicSymbols()
		defer f.Close()
		names := make(map[string]bool, len(syms)+len(dyn))
		for _, group := range [][]elf.Symbol{syms, dyn} {
			for _, sym := range group {
				// Imports are not a statically linked copy.
				if sym.Section != elf.SHN_UNDEF {
					names[sym.Name] = true
				}
			}
		}
		for _, c := range staticSymbols {
			if names[c.symbol] {
				libs = append(libs, c.name)
				break
			}
		}
		if len(libs) == 0 || libs[0] != "go" {
			libs = append(libs, rustLibs(f, names)...)
		}
	}
	s.mu.Lock()
	if s.exeCache == nil {
		s.exeCache = map[exeID][]string{}
	}
	s.exeCache[id] = libs
	s.mu.Unlock()
	return libs
}

// Executable names the crypto compiled into an executable file: "go", a
// statically linked TLS library, Rust crates.
func (s *Scanner) Executable(path string) []string { return s.exeLibs(path) }

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}
