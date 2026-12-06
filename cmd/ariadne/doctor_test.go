package main

import (
	"strings"
	"testing"
)

func TestCapabilityChecks(t *testing.T) {
	const core = 1<<capBPF | 1<<capPerfmon | 1<<capNetAdmin | 1<<capSysPtrace
	for _, c := range []struct {
		name     string
		eff      uint64
		kernel   string
		memlock  bool
		statuses string // of each line, in order
		detail   string // which some line must contain
	}{
		{"everything", core | 1<<capDacReadSearch | 1<<capSysResource, "5.8.0-63-generic", false, "ok ok ok", "CAP_SYS_RESOURCE"},
		{"new kernel needs no CAP_SYS_RESOURCE", core | 1<<capDacReadSearch, "6.8.0-45-generic", false, "ok ok", ""},
		{"no CAP_DAC_READ_SEARCH", core, "6.8.0", false, "ok warn", "missing CAP_DAC_READ_SEARCH"},
		{"old kernel without CAP_SYS_RESOURCE", core | 1<<capDacReadSearch, "5.8.0", false, "ok ok warn", "missing CAP_SYS_RESOURCE"},
		{"old kernel, limit already lifted", core | 1<<capDacReadSearch, "5.8.0", true, "ok ok", ""},
		{"4.x counts as old", core | 1<<capDacReadSearch, "4.19.0", false, "ok ok warn", "missing CAP_SYS_RESOURCE"},
		{"no CAP_BPF", core &^ (1 << capBPF), "6.8.0", false, "FAIL warn", "missing CAP_BPF;"},
		{"kernel version unreadable", core | 1<<capDacReadSearch, "unknown", false, "ok ok", ""},
	} {
		var statuses, details []string
		for _, l := range capabilityChecks(c.eff, c.kernel, c.memlock) {
			statuses, details = append(statuses, l.status), append(details, l.detail)
		}
		if got := strings.Join(statuses, " "); got != c.statuses {
			t.Errorf("%s: statuses %q, want %q", c.name, got, c.statuses)
		}
		if !strings.Contains(strings.Join(details, "\n"), c.detail) {
			t.Errorf("%s: no line has %q: %q", c.name, c.detail, details)
		}
	}
}
