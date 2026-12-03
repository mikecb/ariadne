package libscan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func proc(t *testing.T, root string, pid, comm, maps, exe string) {
	t.Helper()
	dir := filepath.Join(root, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "maps"), []byte(maps), 0o644)
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	self, _ := os.Executable() // a Go binary
	const line = "7f00-7f01 r-xp 00000000 fd:01 123 "
	proc(t, root, "10", "nginx", line+"/usr/lib/x86_64-linux-gnu/libssl.so.3\n"+line+"/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"+line+"/usr/lib/libc.so.6\n", "")
	proc(t, root, "11", "nginx", line+"/usr/lib/x86_64-linux-gnu/libssl.so.3\n", "")
	proc(t, root, "20", "java", line+"/usr/lib/jvm/lib/server/libjvm.so\n"+line+"/usr/lib/libnss3.so\n", "")
	proc(t, root, "30", "agent", line+"/usr/lib/libc.so.6\n", self)
	proc(t, root, "40", "plain", line+"/usr/lib/libc.so.6\n"+"7f02-7f03 rw-p 00000000 00:00 0 [heap]\n", "")
	proc(t, root, "2", "kthreadd", "", "") // kernel thread: empty maps
	os.MkdirAll(filepath.Join(root, "sys"), 0o755)

	s := &Scanner{Proc: root, Resolve: func(pid int, comm string) inventory.Workload {
		return inventory.Workload{PID: pid, Comm: comm}
	}}
	got := s.Scan(time.Now())
	want := map[string][]string{"nginx": {"openssl"}, "java": {"jvm", "nss"}, "agent": {"go"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, l := range got {
		if !slices.Equal(l.Libraries, want[l.Workload.Name()]) {
			t.Errorf("%s: %v, want %v", l.Workload.Name(), l.Libraries, want[l.Workload.Name()])
		}
		if l.Workload.PID != 0 {
			t.Errorf("%s: record carries a pid", l.Workload.Name())
		}
		if l.Workload.Name() == "nginx" && l.Processes != 2 {
			t.Errorf("nginx: %d processes, want 2", l.Processes)
		}
	}
}

func TestProcess(t *testing.T) {
	var s Scanner
	l, ok := s.Process(os.Getpid(), inventory.Workload{PID: os.Getpid(), Comm: "me"}, time.Now())
	if !ok || !slices.Contains(l.Libraries, "go") || l.Workload.PID != 0 || l.Processes != 1 {
		t.Errorf("%+v %v", l, ok)
	}
	if _, ok := s.Process(1<<30, inventory.Workload{}, time.Now()); ok {
		t.Error("a process that does not exist was reported")
	}
}

// TestScanLive checks the real /proc: this test binary is a Go program and
// must be found.
func TestScanLive(t *testing.T) {
	var s Scanner
	pid := os.Getpid()
	s.Resolve = func(p int, comm string) inventory.Workload {
		w := inventory.Workload{Comm: comm}
		if p == pid {
			w.Comm = "this-test"
		}
		return w
	}
	for _, l := range s.Scan(time.Now()) {
		if l.Workload.Name() == "this-test" {
			if !slices.Contains(l.Libraries, "go") {
				t.Errorf("libraries %v", l.Libraries)
			}
			return
		}
	}
	t.Error("the test process was not reported")
}

func TestCratesIn(t *testing.T) {
	data := []byte("x\x00/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/ring-0.17.14/src/ec/suite_b.rs\x00" +
		"/cargo/registry/src/x/rustls-0.23.47/src/client/hs.rs\x00/x/ml-kem-0.3.0-pre.2/src/kem.rs\x00" +
		// Not these: another crate whose name ends the same way, a
		// directory that is not a crate's source, a name with no version.
		"/x/my-rsa-0.9.0/src/lib.rs\x00/x/p256-notes/src/a\x00/x/k256-0.13.0/README\x00/srv/ecdsa-/src/\x00")
	if got := cratesIn(data); !slices.Equal(got, []string{"rustls", "ring", "ml-kem"}) {
		t.Errorf("got %v", got)
	}
}

func TestCrateOf(t *testing.T) {
	for sym, want := range map[string]string{
		"_RNvMs3_NtCs4Isv26DdZ9m_12x25519_dalek6x25519NtB5_12StaticSecret14diffie_hellman":                  "x25519-dalek",
		"_ZN12x25519_dalek6x2551912StaticSecret14diffie_hellman17h2df6db4e800e5e5cE":                        "x25519-dalek",
		"_RINvNtCshQKzKTuw7zM_5ecdsa6hazmat15sign_prehashedNtCs9DrJTdiWuNF_4p2568NistP256ECs35KfaMvKT6B_1x": "ecdsa",
		"_ZN5ecdsa6hazmat13SignPrimitive26try_sign_prehashed_rfc697917hef053b339049dce8E":                   "ecdsa",
		"_ZN4core3ptr13drop_in_place17h0123456789abcdefE":                                                   "",
		"_RNvNtCs1234_14my_ecdsa_tool4main":                                                                 "",
		"_ZN14my_ecdsa_tool5ecdsa4sign17h0123456789abcdefE":                                                 "",
	} {
		if got := crateOf(sym); got != want {
			t.Errorf("%s: %q, want %q", sym, got, want)
		}
	}
}
