package attribution

import (
	"os"
	"strings"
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
		// A kind node is a container itself: the pod's container is the
		// inner one.
		{"/system.slice/docker-" + strings.Repeat("a", 64) + ".scope/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/" +
			"kubelet-kubepods-besteffort-pod0f2b0b4e_6b1c_4a8e_9d55_0123456789ab.slice/cri-containerd-" + id + ".scope", "", id},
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

func TestPodUID(t *testing.T) {
	const uid = "0f2b0b4e-6b1c-4a8e-9d55-0123456789ab"
	const id = "4c01db0b339c5f8a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c"
	for path, want := range map[string]string{
		// systemd driver, each QoS class.
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0f2b0b4e_6b1c_4a8e_9d55_0123456789ab.slice/cri-containerd-" + id + ".scope": uid,
		"/kubepods.slice/kubepods-pod0f2b0b4e_6b1c_4a8e_9d55_0123456789ab.slice/crio-" + id + ".scope":                                              uid,
		// cgroupfs driver.
		"/kubepods/besteffort/pod0f2b0b4e-6b1c-4a8e-9d55-0123456789ab/" + id: uid,
		"/kubepods/pod0f2b0b4e-6b1c-4a8e-9d55-0123456789ab/" + id:            uid,
		// Seen from inside a cgroup namespace, as by a DaemonSet's pod.
		"/../../kubepods-besteffort-pod0f2b0b4e_6b1c_4a8e_9d55_0123456789ab.slice/cri-containerd-" + id + ".scope": uid,
		// Not pods.
		"/system.slice/docker-" + id + ".scope":                             "",
		"/system.slice/podman-pod0f2b0b4e.service":                          "",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/pod.scope": "",
	} {
		if got := PodUID(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

type fakePods map[string]string

func (f fakePods) Pod(uid, container string) (string, string, string, bool) {
	if f[uid+"/"+container] == "" {
		return "", "", "", false
	}
	return "default", "deployment/web", f[uid+"/"+container], true
}

func TestLookupPod(t *testing.T) {
	const uid = "0f2b0b4e-6b1c-4a8e-9d55-0123456789ab"
	const id = "4c01db0b339c5f8a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c"
	proc := t.TempDir()
	os.MkdirAll(proc+"/42", 0o755)
	os.WriteFile(proc+"/42/cgroup", []byte("0::/kubepods.slice/kubepods-pod0f2b0b4e_6b1c_4a8e_9d55_0123456789ab.slice/cri-containerd-"+id+".scope\n"), 0o644)
	r := Resolver{Proc: proc, Pods: fakePods{uid + "/" + id: "nginx"}}
	w := r.Lookup(42, "nginx")
	if w.Namespace != "default" || w.Controller != "deployment/web" || w.ContainerName != "nginx" || w.Container != id {
		t.Fatalf("%+v", w)
	}
	if got := w.Name(); got != "k8s:default/deployment/web/nginx" {
		t.Errorf("name %q", got)
	}
	// Without the pod known: the container ID, as before.
	r = Resolver{Proc: proc, Pods: fakePods{}}
	if w := r.Lookup(42, "nginx"); w.Namespace != "" || w.Name() != "container:"+id[:12] {
		t.Errorf("%+v", w)
	}
}
