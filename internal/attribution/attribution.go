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
	// Pods, if set, names the Kubernetes pod and container a process runs
	// in, from the IDs its cgroup carries.
	Pods Pods

	mu    sync.Mutex
	cache map[int]cached
}

type cached struct {
	w  inventory.Workload
	at time.Time
}

const cacheTTL = 5 * time.Second

// Pods describes Kubernetes pods.
type Pods interface {
	// Pod returns the namespace, controller and container name for a pod's
	// UID and a container's ID, or false if they are not known.
	Pod(uid, container string) (namespace, controller, name string, ok bool)
}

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
		if uid := PodUID(w.Cgroup); uid != "" && r.Pods != nil {
			if ns, ctl, name, ok := r.Pods.Pod(uid, w.Container); ok {
				w.Namespace, w.Controller, w.ContainerName = ns, ctl, name
			}
		}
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
	// A pod's cgroup: "pod<uid>" with the cgroupfs driver, and
	// "...-pod<uid with _ for ->.slice" with the systemd one.
	podRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})(?:\.slice)?(?:/|$)`)
)

// ParseCgroup extracts a systemd unit name and a container ID from a cgroup
// path, when present. The container is the innermost one: on a node that is
// itself a container, as in kind, the path names both.
func ParseCgroup(path string) (unit, container string) {
	if m := containerRe.FindAllString(path, -1); m != nil {
		container = m[len(m)-1]
	}
	// Walk up from the leaf: the innermost systemd unit names the workload.
	for p := path; p != "" && p != "/"; p = p[:strings.LastIndex(p, "/")] {
		if m := unitRe.FindStringSubmatch(p); m != nil {
			// A container's own scope is not a useful unit name, nor is the
			// scope of a node that is itself a container.
			if !containerRe.MatchString(m[1]) {
				return m[1], container
			}
		}
	}
	return "", container
}

// PodUID returns the UID of the Kubernetes pod a cgroup path is in, or "".
func PodUID(path string) string {
	m := podRe.FindAllStringSubmatch(path, -1)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[len(m)-1][1], "_", "-")
}

// initialPIDNamespace is the inode of the kernel's first PID namespace, which
// is fixed (PROC_PID_INIT_INO).
const initialPIDNamespace = "pid:[4026531836]"

// HostPIDs reports whether this process is in the kernel's initial PID
// namespace. The eBPF programs report process IDs as that namespace numbers
// them, so outside it they name no process here, or the wrong one. That is
// the case in a container without the host's PID namespace, and on a node
// that is itself a container, as in kind, even with it.
func HostPIDs() bool {
	ns, err := os.Readlink("/proc/self/ns/pid")
	return err != nil || ns == initialPIDNamespace
}

// HostPIDsWarning explains what HostPIDs being false means.
const HostPIDsWarning = "not in the host's PID namespace, so handshakes and probed operations cannot be tied to processes: run in the host's (hostPID in Kubernetes, --pid host in Docker); a node that is itself a container, as in kind, does not have it"
