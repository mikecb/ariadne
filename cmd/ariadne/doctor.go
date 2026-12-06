package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mikecb/ariadne/internal/attribution"
	"github.com/mikecb/ariadne/internal/jvm"
	"github.com/mikecb/ariadne/internal/kcrypto"
	"github.com/mikecb/ariadne/internal/ossl"
	"github.com/mikecb/ariadne/internal/wire"
)

// cmdDoctor checks what this host supports. It returns false only if the
// wire source, which everything else builds on, cannot run.
func cmdDoctor(args []string) bool {
	state := "/var/lib/ariadne"
	if len(args) == 2 && args[0] == "--state-dir" {
		state = args[1]
	}
	ok := true
	line := func(status, what, detail string) {
		fmt.Printf("%-5s %-28s %s\n", status, what, detail)
	}

	kernel := "unknown"
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(b))
	}
	line("info", "system", fmt.Sprintf("ariadne %s, Linux %s, %s", version, kernel, runtime.GOARCH))

	// Capabilities: being root is not enough if they have been dropped.
	var eff uint64
	for _, l := range strings.Split(readText("/proc/self/status"), "\n") {
		if v, found := strings.CutPrefix(l, "CapEff:"); found {
			eff, _ = strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		}
	}
	var memlock syscall.Rlimit
	unlimited := syscall.Getrlimit(rlimitMemlock, &memlock) == nil && memlock.Cur == rlimInfinity
	for _, c := range capabilityChecks(eff, kernel, unlimited) {
		line(c.status, "privileges", c.detail)
	}

	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		line("ok", "kernel type information", "/sys/kernel/btf/vmlinux present")
	} else {
		line("warn", "kernel type information", "no /sys/kernel/btf/vmlinux; kernel allocation events cannot work")
	}

	if cg, err := wire.FindCgroup2(); err != nil {
		line("FAIL", "cgroup v2", err.Error())
		ok = false
	} else if src, err := wire.Open(wire.Options{CgroupPath: cg}); err != nil {
		line("FAIL", "TLS/SSH handshake capture", err.Error())
		ok = false
	} else {
		how := src.Attribution
		src.Close()
		line("ok", "TLS/SSH handshake capture", "programs load and attach at "+cg)
		switch how {
		case wire.AttributionPacket:
			line("ok", "process attribution", "direct (kernel lets the capture program see the sending task)")
		case wire.AttributionHooks:
			line("ok", "process attribution", "through connect and accept hooks (older kernel)")
		case wire.AttributionClientOnly:
			line("warn", "process attribution", "outgoing connections only; accepted connections will have no process")
		default:
			line("warn", "process attribution", "unavailable; handshakes will be listed without a process")
		}
		if !attribution.HostPIDs() {
			line("warn", "process IDs", attribution.HostPIDsWarning)
		}
		if src.Attribution != wire.AttributionPacket {
			// The direct method covers every socket; the hooks need a
			// separate one for datagrams sent without connect().
			if src.UDPAttribution {
				line("ok", "QUIC and IKE attribution", "unconnected UDP sockets through sendmsg hooks")
			} else {
				line("warn", "QUIC and IKE attribution", "connected UDP sockets only; QUIC servers and IKE daemons will have no process")
			}
		}
	}

	var snap kcrypto.Snapshotter
	if _, errs := snap.Snapshot(time.Now()); len(errs) == 0 {
		line("ok", "kernel crypto (polled)", "/proc/crypto, sysfs readable")
	} else {
		line("warn", "kernel crypto (polled)", fmt.Sprint(errs[0]))
	}
	if ev, err := kcrypto.OpenEvents(); err != nil {
		line("warn", "kernel crypto events", "unavailable: "+err.Error()+" (--kernel-events will not work; polling still does)")
	} else {
		n := len(ev.Attached)
		ev.Close()
		line("ok", "kernel crypto events", fmt.Sprintf("%d hooks attach (this path is experimental)", n))
	}

	// OpenSSL probes: can they load, what does a hit cost, and which
	// libcrypto builds on this host do the probes recognise?
	if m, err := ossl.Open(ossl.Options{}); err != nil {
		line("warn", "OpenSSL probes", "unavailable: "+err.Error())
	} else {
		cost := m.HitCost
		calibrated := m.Calibrated
		m.Close()
		detail := fmt.Sprintf("one probe hit costs about %s here; a TLS handshake has roughly 7 to 30, so about %s to %s each",
			cost.Round(100*time.Nanosecond), (7 * cost).Round(time.Microsecond), (30 * cost).Round(time.Microsecond))
		switch {
		case !calibrated && ossl.IsPermission(m.CalibrationErr):
			line("warn", "OpenSSL probes", "not permitted to attach uprobes (CAP_SYS_ADMIN is needed); they will stay off")
		case !calibrated:
			line("warn", "OpenSSL probes", "load, but the cost of a hit could not be measured ("+fmt.Sprint(m.CalibrationErr)+")")
		case cost > 5*time.Microsecond:
			line("warn", "OpenSSL probes", detail+"; too costly to be on by default here, so they stay off unless you select workloads with --openssl-probe")
		default:
			line("ok", "OpenSSL probes", detail+"; on by default")
		}
		if !m.LayoutsChecked {
			line("info", "OpenSSL struct layouts", "no OpenSSL build has been checked on "+runtime.GOARCH+"; probe results may be wrong here")
		}
	}
	if n := jvm.Running(""); n > 0 {
		line("info", "Java", fmt.Sprintf("%d JVMs running; which algorithms they ask for is recorded only in workloads selected with --java, as it means attaching to each (JDK 11.0.20, 17.0.8, 20 or later)", n))
	} else {
		line("info", "Java", "no JVM running")
	}
	seen := map[string]bool{}
	for _, pattern := range []string{"/usr/lib/libcrypto.so*", "/usr/lib64/libcrypto.so*", "/usr/lib/*/libcrypto.so*", "/lib/*/libcrypto.so*", "/usr/local/lib*/libcrypto.so*"} {
		paths, _ := filepath.Glob(pattern)
		for _, p := range paths {
			real, err := filepath.EvalSymlinks(p)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			if l := ossl.Layout(real); l != "" {
				line("ok", "libcrypto", fmt.Sprintf("%s: OpenSSL %s layout, probes supported", real, l))
			} else {
				line("warn", "libcrypto", real+": not a recognised OpenSSL; probes will refuse it")
			}
		}
	}
	if len(seen) == 0 {
		line("info", "libcrypto", "no system libcrypto found in the usual places")
	}

	probe := filepath.Join(state, ".doctor")
	if err := os.MkdirAll(state, 0o700); err != nil {
		line("warn", "state directory", err.Error())
	} else if err := os.WriteFile(probe, nil, 0o600); err != nil {
		line("warn", "state directory", err.Error())
	} else {
		os.Remove(probe)
		line("ok", "state directory", state+" is writable")
	}
	return ok
}

// The capabilities by number, as in linux/capability.h.
const (
	capDacReadSearch = 2
	capNetAdmin      = 12
	capSysPtrace     = 19
	capSysResource   = 24
	capPerfmon       = 38
	capBPF           = 39

	rlimitMemlock = 8 // RLIMIT_MEMLOCK, which package syscall does not name
	rlimInfinity  = ^uint64(0)
)

type capCheck struct{ status, detail string }

// capabilityChecks says what the effective capability set eff allows:
// whether the capture can run at all, and what else will be missing. These
// are the capabilities the systemd unit and the Kubernetes manifest grant,
// other than CAP_SYS_ADMIN, which is checked by attaching a probe.
func capabilityChecks(eff uint64, kernel string, memlockUnlimited bool) (out []capCheck) {
	has := func(bit int) bool { return eff&(1<<bit) != 0 }
	var have, missing []string
	for _, c := range []struct {
		name string
		bit  int
	}{{"CAP_BPF", capBPF}, {"CAP_PERFMON", capPerfmon}, {"CAP_NET_ADMIN", capNetAdmin}, {"CAP_SYS_PTRACE", capSysPtrace}} {
		if has(c.bit) {
			have = append(have, c.name)
		} else {
			missing = append(missing, c.name)
		}
	}
	if len(missing) == 0 {
		out = append(out, capCheck{"ok", "has " + strings.Join(have, ", ")})
	} else {
		out = append(out, capCheck{"FAIL", "missing " + strings.Join(missing, ", ") + "; run as root or grant them"})
	}
	if has(capDacReadSearch) {
		out = append(out, capCheck{"ok", "has CAP_DAC_READ_SEARCH (other users' processes can be read)"})
	} else {
		out = append(out, capCheck{"warn", "missing CAP_DAC_READ_SEARCH; processes of other users cannot be read under /proc, so their connections will lack an executable and a workload, and their libraries will not be listed or probed"})
	}
	// Before 5.11 the kernel charges BPF maps to the locked-memory limit,
	// and lifting that limit takes CAP_SYS_RESOURCE.
	var major, minor int
	if n, _ := fmt.Sscanf(kernel, "%d.%d", &major, &minor); n == 2 && (major < 5 || major == 5 && minor < 11) && !memlockUnlimited {
		if has(capSysResource) {
			out = append(out, capCheck{"ok", "has CAP_SYS_RESOURCE (this kernel counts BPF maps against the locked-memory limit, which can be lifted)"})
		} else {
			out = append(out, capCheck{"warn", "missing CAP_SYS_RESOURCE; Linux before 5.11 counts BPF maps against the locked-memory limit, which is not unlimited here and cannot be lifted, so programs may fail to load (grant it, or raise the limit: ulimit -l unlimited, or LimitMEMLOCK=infinity)"})
		}
	}
	return out
}

func readText(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}
