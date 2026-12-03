package ossl

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGoExternalLink checks a Go program linked by the system linker, as cgo
// programs are (k3s for one): C code comes before Go's own at the start of
// .text, and function addresses read from a stripped binary must still be
// the functions' own. The binary with symbols gives the right answer.
func TestGoExternalLink(t *testing.T) {
	for _, tool := range []string{"go", "gcc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	dir := t.TempDir()
	build := func(name, ldflags string) library {
		t.Helper()
		bin := filepath.Join(dir, name)
		c := exec.Command("go", "build", "-o", bin, "-ldflags="+ldflags, ".")
		c.Dir = "testdata/gocrypto"
		c.Env = append(c.Environ(), "CGO_ENABLED=1", "GOFLAGS=-buildvcs=false")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
		lib := detect(bin)
		if lib.flavor != flavorGo {
			t.Fatalf("%s: not recognised as a Go program", name)
		}
		return lib
	}
	full := build("full", "-linkmode=external")
	stripped := build("stripped", "-linkmode=external -s -w")
	want := map[uint64]bool{}
	for _, off := range full.offsets {
		want[off] = true
	}
	for i, off := range stripped.offsets {
		if !want[off] {
			t.Errorf("%s: probe at %#x is not where the symbols put it", stripped.symbols[i], off)
		}
	}
	if len(stripped.offsets) < len(full.offsets)*3/4 {
		t.Errorf("stripped: %d functions to probe, with symbols %d", len(stripped.offsets), len(full.offsets))
	}
	t.Logf("%d functions with symbols, %d stripped", len(full.offsets), len(stripped.offsets))
}
