package ossl

import (
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func openFiles() int {
	ents, _ := os.ReadDir("/proc/self/fd")
	return len(ents)
}

// TestManyProcesses is what default-on probing meets on a busy host: a few
// hundred processes with OpenSSL loaded, all there when the agent starts.
func TestManyProcesses(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if testing.Short() {
		t.Skip("starts 400 processes")
	}
	b := supported(t)[0]
	const n = 400
	for i := 0; i < n; i++ {
		// Waits on standard input with libcrypto mapped.
		c := b.cmd("dgst", "-sha256")
		in, err := c.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		c.Stdout = io.Discard
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); c.Wait() })
	}
	time.Sleep(time.Second)
	comm, _ := ParseSelector("comm:openssl")
	before := openFiles()
	m, err := Open(Options{Selectors: []Selector{comm}, MaxProcesses: n, Budget: 1})
	if err != nil {
		skipOrFail(t, err.Error())
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	heap := ms.HeapAlloc
	start := time.Now()
	_, notices := m.Poll(start)
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("one link per process: %v; %d processes probed in %s, %d file descriptors, %d KB of heap", m.Multi(), m.Probed(), took, openFiles()-before, (int64(ms.HeapAlloc)-int64(heap))/1024)
	if m.Multi() {
		if m.Probed() < n || len(notices) != 0 {
			t.Errorf("probed %d of %d; notices %v", m.Probed(), n, notices)
		}
	} else if len(notices) > 1 || m.Probed() == 0 {
		// Without multi-uprobe links the open-file limit may stop short
		// of 400, which must be said once and not once per process.
		t.Errorf("probed %d of %d; notices %v", m.Probed(), n, notices)
	}
	start = time.Now()
	m.Poll(start.Add(time.Second))
	t.Logf("a poll with nothing new: %s", time.Since(start))
	start = time.Now()
	m.Close()
	took = time.Since(start)
	t.Logf("detached in %s", took)
	if took > 3*time.Minute {
		t.Errorf("removing the probes took %s", took)
	}
	if after := openFiles(); after > before {
		t.Errorf("%d file descriptors left open", after-before)
	}
}

// TestAggEntries checks that the aggregates map is made smaller on machines
// with many CPUs, where its per-CPU values would otherwise take too much.
func TestAggEntries(t *testing.T) {
	for _, c := range []struct {
		cpus, want int
		capped     bool
	}{{1, 8192, false}, {28, 8192, false}, {32, 7489, true}, {128, 1872, true}, {4096, 256, true}} {
		spec, err := loadOssl()
		if err != nil {
			t.Fatal(err)
		}
		aggs := spec.Maps["aggs"]
		if aggs == nil || aggs.Type != ebpf.LRUCPUHash || aggs.ValueSize != 280 {
			t.Fatalf("aggs map: %+v", aggs)
		}
		got, capped := aggEntries(aggs, c.cpus)
		if got != c.want || capped != c.capped || int(aggs.MaxEntries) != got {
			t.Errorf("%d CPUs: %d entries (capped %v), want %d (%v)", c.cpus, got, capped, c.want, c.capped)
		}
		if mem := uint64(got) * uint64(c.cpus) * 280; c.capped && got > 256 && mem > aggsMemory {
			t.Errorf("%d CPUs: %d bytes", c.cpus, mem)
		}
	}
}
