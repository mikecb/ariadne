package attribution

import (
	"os"
	"testing"
)

func TestParseCgroup(t *testing.T) {
	const id = "4c01db0b339c5f8a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c"
	for _, c := range []struct{ path, unit, container string }{
		{"/system.slice/nginx.service", "nginx.service", ""},
		{"/user.slice/user-1000.slice/session-3.scope", "session-3.scope", ""},
		{"/system.slice/docker-" + id + ".scope", "", id},
		{"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-" + id + ".scope", "", id},
		{"/system.slice/docker.service/" + id, "docker.service", id},
		{"/", "", ""},
		{"", "", ""},
	} {
		unit, container := ParseCgroup(c.path)
		if unit != c.unit || container != c.container {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", c.path, unit, container, c.unit, c.container)
		}
	}
}

func TestCgroupPath(t *testing.T) {
	if got := cgroupPath("2:cpu:/x\n0::/system.slice/a.service\n"); got != "/system.slice/a.service" {
		t.Error(got)
	}
	if got := cgroupPath("2:cpu:/x\n1:name=systemd:/system.slice/b.service\n"); got != "/system.slice/b.service" {
		t.Error(got)
	}
}

func TestLookupSelf(t *testing.T) {
	var r Resolver
	w := r.Lookup(os.Getpid(), "x")
	exe, _ := os.Executable()
	if w.Exe != exe || w.UID == nil || *w.UID != os.Getuid() {
		t.Errorf("%+v", w)
	}
	if w := r.Lookup(0, "swapper/0"); w.Exe != "" || w.Comm != "swapper/0" {
		t.Errorf("%+v", w)
	}
	if w := r.Lookup(1<<30, "gone"); w.Comm != "gone" || w.Exe != "" {
		t.Errorf("%+v", w)
	}
}
