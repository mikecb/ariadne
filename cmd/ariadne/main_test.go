package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/metrics"
	"github.com/mikecb/ariadne/internal/store"
)

func hs(t time.Time, group, quantum string) inventory.Handshake {
	return inventory.Handshake{Time: t, Protocol: "tls", Role: "server", Local: "10.0.0.1:443", Remote: "10.9.9.9:5000",
		Workload: inventory.Workload{Unit: "web.service"}, KexQuantum: quantum,
		TLS: &inventory.TLS{Version: "TLSv1.3", Group: group, CipherSuite: "TLS_AES_256_GCM_SHA384"}}
}

func op(count uint64, mean float64) inventory.LibraryOp {
	return inventory.LibraryOp{Workload: inventory.Workload{Unit: "web.service"}, Library: "openssl", Layout: "3", Op: "sign",
		Algorithm: "RSA", Quantum: "vulnerable", Count: count, MeanMicros: mean, ProbeOverheadMicros: 30, Log2NS: []uint64{0, 0, count}}
}

// run simulates one run of the agent writing into a store.
func run(t *testing.T, dir, runID string, clock *time.Time, steps func(c *collector)) {
	t.Helper()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	st.Now = func() time.Time { return *clock }
	red, _ := inventory.NewRedactor(inventory.PeersHashed, []byte("salt"))
	var reg metrics.Registry
	c := newCollector(red, export.NewJSONL(st), &reg)
	c.meta = inventory.Meta{Time: *clock, Run: runID, Host: "host-1", Sources: []string{"wire"}}
	st.OnRotate = c.reemit
	c.write(c.out.Meta(c.meta))
	steps(c)
	if c.writeErr != nil {
		t.Fatal(c.writeErr)
	}
	st.Close()
}

func TestStoreAcrossDaysAndRuns(t *testing.T) {
	dir := t.TempDir()
	// store.Open uses the real clock for its first file; start "today" so the
	// simulated clock and the real one agree on the first day.
	clock := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	day1 := clock

	run(t, dir, "run-a", &clock, func(c *collector) {
		c.handshake(hs(clock, "x25519", inventory.QuantumVulnerable))
		c.kernelPoll([]inventory.KernelUse{{Time: clock, Subsystem: "wireguard", Object: "wg0", Source: "snapshot"}})
		c.libraryOps([]inventory.LibraryOp{op(10, 100)})
		c.libraryOps([]inventory.LibraryOp{op(40, 100)}) // the same counter, grown

		clock = clock.Add(24 * time.Hour) // next day: the store rotates on the next write
		c.handshake(hs(clock, "X25519MLKEM768", inventory.QuantumHybrid))
		c.libraryOps([]inventory.LibraryOp{op(60, 100)})
	})
	// The agent restarts: its operation counters begin again from zero.
	run(t, dir, "run-b", &clock, func(c *collector) {
		c.handshake(hs(clock.Add(time.Hour), "X25519MLKEM768", inventory.QuantumHybrid))
		c.libraryOps([]inventory.LibraryOp{op(5, 300)})
	})

	files, _ := filepath.Glob(filepath.Join(dir, "ariadne-*.jsonl"))
	if len(files) != 2 {
		t.Fatalf("day files: %v", files)
	}
	// The second day's file must be readable on its own: it starts with the
	// capture description and the state carried over from the day before.
	second, _ := os.ReadFile(files[1])
	lines := strings.Split(strings.TrimSpace(string(second)), "\n")
	if !strings.Contains(lines[0], `"type":"meta"`) || !strings.Contains(lines[0], `"run":"run-a"`) {
		t.Errorf("second day does not start with the run's meta record: %s", lines[0])
	}
	if !strings.Contains(string(second), `"subsystem":"wireguard"`) {
		t.Error("kernel state was not carried into the second day's file")
	}
	if strings.Contains(string(second), "10.9.9.9") {
		t.Error("a remote address was written unredacted")
	}

	all, err := loadCapture(dir, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.handshakes) != 3 || all.meta.Host != "host-1" {
		t.Errorf("%d handshakes, meta %+v", len(all.handshakes), all.meta)
	}
	r := all.col.report("", nil)
	if len(r.LibraryOps) != 1 {
		t.Fatalf("library ops: %+v", r.LibraryOps)
	}
	// run-a ended at 60, run-b at 5: 65 in total, not 60 (largest) or 115 (every line).
	if o := r.LibraryOps[0]; o.Count != 65 || o.Log2NS[2] != 65 {
		t.Errorf("operations across runs: count %d hist %v, want 65", o.Count, o.Log2NS)
	} else if want := (60*100.0 + 5*300.0) / 65; o.MeanMicros < want-0.1 || o.MeanMicros > want+0.1 {
		t.Errorf("mean %v, want %v", o.MeanMicros, want)
	}
	if len(r.Kernel) != 1 {
		t.Errorf("kernel records: %+v", r.Kernel)
	}

	// Only the second day: one file is read, and it stands alone.
	recent, err := loadCapture(dir, day1.Add(18*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(recent.handshakes) != 2 {
		t.Errorf("%d handshakes since day 2, want 2", len(recent.handshakes))
	}
	rr := recent.col.report("", nil)
	if len(rr.Kernel) != 1 || len(rr.LibraryOps) != 1 || rr.LibraryOps[0].Count != 65 {
		t.Errorf("second day alone: kernel %d, ops %+v", len(rr.Kernel), rr.LibraryOps)
	}
	if !strings.Contains(strings.Join(recent.gaps, "\n"), "since each agent start") {
		t.Error("a time-limited report must say operation counts are not time-limited")
	}

	// A single file still works as a capture.
	one, err := loadCapture(files[0], time.Time{})
	if err != nil || len(one.handshakes) != 1 {
		t.Errorf("single file: %v, %d handshakes", err, len(one.handshakes))
	}
	if _, err := loadCapture(dir, time.Now().Add(1000*time.Hour)); err == nil {
		t.Error("a period with no capture files should be an error")
	}
}
