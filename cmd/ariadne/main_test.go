package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/aggregate"
	"github.com/mikecb/ariadne/internal/cbom"
	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/metrics"
	"github.com/mikecb/ariadne/internal/otlp"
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
	runOn(t, dir, "host-1", runID, clock, steps)
}

// runOn is run on a named host.
func runOn(t *testing.T, dir, host, runID string, clock *time.Time, steps func(c *collector)) {
	t.Helper()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	st.Now = func() time.Time { return *clock }
	red, _ := inventory.NewRedactor(inventory.PeersHashed, []byte("salt"))
	var reg metrics.Registry
	c := newCollector(red, export.NewJSONL(st), &reg)
	c.meta = inventory.Meta{Time: *clock, Run: runID, Host: host, Kernel: "6.8.0-" + host, Sources: []string{"wire"}}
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

// TestFleet reads a store of many hosts, as the aggregator writes it: one
// store directory per host.
func TestFleet(t *testing.T) {
	dir := t.TempDir()
	clock := time.Now().UTC().Truncate(time.Hour)
	wg := func(host string) inventory.KernelUse {
		return inventory.KernelUse{Time: clock, Subsystem: "wireguard", Object: "wg0", Source: "snapshot"}
	}
	lib := inventory.Library{Time: clock, Workload: inventory.Workload{Unit: "web.service"}, Processes: 2, Libraries: []string{"openssl"}}
	// node-a: two runs of the agent; operation counts restart in the second.
	runOn(t, filepath.Join(dir, "node-a"), "node-a", "a1", &clock, func(c *collector) {
		c.handshake(hs(clock, "x25519", inventory.QuantumVulnerable))
		c.kernelPoll([]inventory.KernelUse{wg("node-a")})
		c.libraries([]inventory.Library{lib}, true)
		c.libraryOps([]inventory.LibraryOp{op(10, 100)})
	})
	runOn(t, filepath.Join(dir, "node-a"), "node-a", "a2", &clock, func(c *collector) {
		c.libraryOps([]inventory.LibraryOp{op(5, 100)})
	})
	// node-b: the same service and the same interface name.
	runOn(t, filepath.Join(dir, "node-b"), "node-b", "b1", &clock, func(c *collector) {
		c.handshake(hs(clock, "X25519MLKEM768", inventory.QuantumHybrid))
		c.handshake(hs(clock, "X25519MLKEM768", inventory.QuantumHybrid))
		c.kernelPoll([]inventory.KernelUse{wg("node-b")})
		c.libraries([]inventory.Library{lib}, true)
		c.libraryOps([]inventory.LibraryOp{op(7, 100)})
	})

	c, err := loadCapture(dir, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	r := c.report()
	if strings.Join(r.Hosts, ",") != "node-a,node-b" {
		t.Errorf("hosts %v", r.Hosts)
	}
	// Kernel and library state is per host: the same names on two hosts
	// are two things.
	if len(r.Kernel) != 2 || r.Kernel[0].Host != "node-a" || r.Kernel[1].Host != "node-b" {
		t.Errorf("kernel %+v", r.Kernel)
	}
	if len(r.Libraries) != 2 || r.Libraries[0].Workload.Host != "node-a" {
		t.Errorf("libraries %+v", r.Libraries)
	}
	// Handshakes and operations are totals over hosts and runs.
	total := 0
	for _, u := range r.Usages {
		total += u.Count
	}
	if total != 3 {
		t.Errorf("%d handshakes", total)
	}
	if len(r.LibraryOps) != 1 || r.LibraryOps[0].Count != 10+5+7 || r.LibraryOps[0].Workload.Host != "" {
		t.Errorf("library ops %+v", r.LibraryOps)
	}

	var out strings.Builder
	if err := export.Table(&out, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HOST +SUBSYSTEM", "node-b +wireguard", "HOST +WORKLOAD", `Hosts: 2 \(node-a, node-b\)`} {
		if !regexp.MustCompile(want).MatchString(out.String()) {
			t.Errorf("table lacks %q:\n%s", want, out.String())
		}
	}

	// Policy can tell hosts apart.
	e := c.evaluate(nil)
	n := 0
	for _, f := range e.Facts() {
		if f.Fields["kind"] == "handshake" && f.Fields["host"] == "node-b" {
			n += int(f.Weight)
		}
	}
	if n != 2 {
		t.Errorf("%d handshake facts for node-b", n)
	}

	// The CBOM has a kernel per host, with its version.
	var cb strings.Builder
	in := c.cbomInput(r)
	in.Now, in.Serial = clock, "urn:uuid:test"
	if err := cbom.Write(&cb, in); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"bom-ref": "kernel:node-a"`, `"name": "Linux kernel 6.8.0-node-b on node-b"`, `"name": "2 hosts"`} {
		if !strings.Contains(cb.String(), want) {
			t.Errorf("CBOM lacks %s", want)
		}
	}

	// One host's store on its own reads as before.
	c, err = loadCapture(filepath.Join(dir, "node-b"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.report(); len(r.Hosts) != 0 || c.meta.Host != "node-b" || len(r.Kernel) != 1 {
		t.Errorf("single host: hosts %v meta %+v", r.Hosts, c.meta)
	}
}

// TestAggregate sends two agents' records through OTLP to an aggregator and
// reads the fleet store it writes. One agent loses records on the way and
// sends its state again.
func TestAggregate(t *testing.T) {
	dir := t.TempDir()
	srv, err := aggregate.New(aggregate.Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var down atomic.Bool
	h := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()

	agent := func(host string, steps func(c *collector)) *otlp.Exporter {
		meta := inventory.Meta{Time: time.Now(), Run: "run-" + host, Host: host, Kernel: "6.8.0", Sources: []string{"kernel", "openssl-probes", "wire"}}
		exp, err := otlp.New(otlp.Config{Endpoint: ts.URL + "/v1/logs", Resource: otlp.ResourceFromMeta(meta, "test"),
			Interval: 10 * time.Millisecond, MaxQueue: 3})
		if err != nil {
			t.Fatal(err)
		}
		red, _ := inventory.NewRedactor(inventory.PeersHashed, []byte("salt"))
		var reg metrics.Registry
		c := newCollector(red, export.NewJSONL(exp), &reg)
		c.meta = meta
		resync := export.NewJSONL(exp)
		exp.SetResync(func() { c.mu.Lock(); c.reemitTo(resync); c.mu.Unlock() })
		c.write(c.out.Meta(meta))
		steps(c)
		return exp
	}
	closeAll := func(exps ...*otlp.Exporter) {
		for _, e := range exps {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			cancel()
		}
	}
	now := time.Now()
	a := agent("node-a", func(c *collector) {
		c.handshake(hs(now, "X25519MLKEM768", "pq-hybrid"))
		c.kernelPoll([]inventory.KernelUse{{Time: now, Subsystem: "wireguard", Object: "wg0", Count: 1,
			Algorithms: []inventory.KernelAlg{{Use: "kex", Name: "Curve25519"}}}})
	})
	// node-b's endpoint is down while it works: its queue holds three
	// records, so its meta record and early state are lost, until the
	// endpoint is back and it sends its state again.
	down.Store(true)
	b := agent("node-b", func(c *collector) {
		c.libraryOps([]inventory.LibraryOp{op(4, 100)})
		for range 5 {
			c.handshake(hs(now, "X25519", "vulnerable"))
		}
	})
	wait := time.Now().Add(5 * time.Second)
	for b.Stats().Dropped == 0 && time.Now().Before(wait) {
		time.Sleep(5 * time.Millisecond)
	}
	down.Store(false)
	for b.Stats().Sent < 3+2 && time.Now().Before(wait.Add(10*time.Second)) { // the queue, then meta and the op again
		time.Sleep(5 * time.Millisecond)
	}
	closeAll(a, b)
	if st := b.Stats(); st.Dropped != 4 {
		t.Errorf("node-b %+v", st)
	}

	c, err := loadCapture(dir, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	r := c.report()
	if strings.Join(r.Hosts, ",") != "node-a,node-b" {
		t.Fatalf("hosts %v", r.Hosts)
	}
	if len(c.handshakes) != 1+3 || len(r.Kernel) != 1 || r.Kernel[0].Host != "node-a" {
		t.Errorf("%d handshakes, kernel %+v", len(c.handshakes), r.Kernel)
	}
	if len(r.LibraryOps) != 1 || r.LibraryOps[0].Count != 4 || r.LibraryOps[0].Workload.Host != "node-b" {
		t.Errorf("ops %+v", r.LibraryOps)
	}
	if m := c.hosts["node-b"]; m.Run != "run-node-b" || m.Kernel != "6.8.0" {
		t.Errorf("node-b meta %+v", m)
	}
}

// TestSourceGaps checks that a report's list of what could not be seen
// follows the sources the capture had on.
func TestSourceGaps(t *testing.T) {
	const calls, probeLimits = "calls inside userspace crypto libraries, ", "exited within one"
	write := func(t *testing.T, metas ...inventory.Meta) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "capture.jsonl")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out := export.NewJSONL(f)
		for _, m := range metas {
			if err := out.Meta(m); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	gaps := func(t *testing.T, path string) string {
		t.Helper()
		c, err := loadCapture(path, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(c.gaps, "\n")
	}
	now := time.Now()
	meta := func(run string, sources ...string) inventory.Meta {
		return inventory.Meta{Time: now, Run: run, Host: "web-1", Sources: sources}
	}

	t.Run("wire only", func(t *testing.T) {
		g := gaps(t, write(t, meta("a", "wire")))
		for _, want := range []string{calls, "kernel crypto (disabled", "--libraries=false", "enable per workload with --java"} {
			if !strings.Contains(g, want) {
				t.Errorf("gaps lack %q:\n%s", want, g)
			}
		}
		for _, not := range []string{probeLimits, "in JVMs:", "--ipsec", "the libraries loaded are listed above"} {
			if strings.Contains(g, not) {
				t.Errorf("gaps have %q:\n%s", not, g)
			}
		}
	})
	t.Run("probes and java", func(t *testing.T) {
		g := gaps(t, write(t, meta("a", "java", "kernel", "libraries", "openssl-probes", "wire")))
		for _, want := range []string{probeLimits, "in JVMs:", "processes that carry no probes", "--ipsec", "less than the poll interval"} {
			if !strings.Contains(g, want) {
				t.Errorf("gaps lack %q:\n%s", want, g)
			}
		}
		for _, not := range []string{calls, "enable per workload with --java", "kernel crypto (disabled", "without it"} {
			if strings.Contains(g, not) {
				t.Errorf("gaps have %q:\n%s", not, g)
			}
		}
	})
	t.Run("java without probes", func(t *testing.T) {
		g := gaps(t, write(t, meta("a", "java", "libraries", "wire")))
		if want := "calls inside userspace crypto libraries, other than in the recorded JVMs, including"; !strings.Contains(g, want) {
			t.Errorf("gaps lack %q:\n%s", want, g)
		}
		if !strings.Contains(g, "the libraries loaded are listed above") {
			t.Errorf("gaps do not point at the library list:\n%s", g)
		}
	})
	t.Run("runs that differ", func(t *testing.T) {
		g := gaps(t, write(t, meta("a", "kernel", "wire"), meta("b", "kernel", "openssl-probes", "wire")))
		for _, want := range []string{probeLimits, "in the runs or on the hosts without it: " + calls} {
			if !strings.Contains(g, want) {
				t.Errorf("gaps lack %q:\n%s", want, g)
			}
		}
	})
	t.Run("no description", func(t *testing.T) {
		if g := gaps(t, write(t)); !strings.Contains(g, calls) || strings.Contains(g, probeLimits) {
			t.Errorf("gaps of a capture that does not say its sources:\n%s", g)
		}
	})
}
