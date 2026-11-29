// Package attribution turns a process ID into a workload identity.
package attribution

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Resolver looks up workload identity under a proc filesystem root. Results
// are cached briefly because one process usually makes many connections.
type Resolver struct {
	Proc string // default "/proc"

	mu    sync.Mutex
	cache map[int]cached
}

type cached struct {
	w  inventory.Workload
	at time.Time
}

const cacheTTL = 5 * time.Second

// Lookup resolves a process. comm is the name observed in the kernel and is
// used when the process has already exited. It never fails: fields that cannot
// be read are left empty.
func (r *Resolver) Lookup(pid int, comm string) inventory.Workload {
	w := inventory.Workload{PID: pid, Comm: comm}
	if pid <= 0 {
		return w
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.cache[pid]; ok && time.Since(c.at) < cacheTTL && (comm == "" || c.w.Comm == comm) {
		return c.w
	}
	proc := r.Proc
	if proc == "" {
		proc = "/proc"
	}
	dir := fmt.Sprintf("%s/%d", proc, pid)
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		w.Exe = strings.TrimSuffix(exe, " (deleted)")
	}
	if b, err := os.ReadFile(dir + "/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "Uid:" {
				if uid, err := strconv.Atoi(f[1]); err == nil {
					w.UID = &uid
				}
			}
		}
	}
	if b, err := os.ReadFile(dir + "/cgroup"); err == nil {
		w.Cgroup = cgroupPath(string(b))
		w.Unit, w.Container = ParseCgroup(w.Cgroup)
	}
	if r.cache == nil || len(r.cache) > 4096 {
		r.cache = map[int]cached{}
	}
	r.cache[pid] = cached{w, time.Now()}
	return w
}

// cgroupPath picks the cgroup v2 path ("0::/path") from /proc/<pid>/cgroup,
// falling back to the systemd named hierarchy on v1 hosts.
func cgroupPath(content string) string {
	var fallback string
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			return parts[2]
		}
		if parts[1] == "name=systemd" {
			fallback = parts[2]
		}
	}
	return fallback
}

var (
	unitRe      = regexp.MustCompile(`([^/]+\.(?:service|scope|socket))$`)
	containerRe = regexp.MustCompile(`([0-9a-f]{64})`)
)

// ParseCgroup extracts a systemd unit name and a container ID from a cgroup
// path, when present.
func ParseCgroup(path string) (unit, container string) {
	if m := containerRe.FindStringSubmatch(path); m != nil {
		container = m[1]
	}
	// Walk up from the leaf: the innermost systemd unit names the workload.
	for p := path; p != "" && p != "/"; p = p[:strings.LastIndex(p, "/")] {
		if m := unitRe.FindStringSubmatch(p); m != nil {
			// A container's own scope is not a useful unit name.
			if container == "" || !strings.Contains(m[1], container) {
				return m[1], container
			}
		}
	}
	return "", container
}
