package kube

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	uidWeb   = "0f2b0b4e-6b1c-4a8e-9d55-0123456789ab"
	uidAgent = "11111111-2222-3333-4444-555555555555"
	uidBare  = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	idNginx  = "4c01db0b339c5f8a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c"
	idInit   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idAgent  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var pods = fmt.Sprintf(`{"kind":"PodList","items":[
 {"metadata":{"name":"web-7d4b9c8f6-x2x9z","namespace":"shop","uid":%q,
   "labels":{"app":"web","pod-template-hash":"7d4b9c8f6"},
   "ownerReferences":[{"kind":"ReplicaSet","name":"web-7d4b9c8f6","controller":true}]},
  "status":{"containerStatuses":[{"name":"nginx","containerID":"containerd://%s"}],
            "initContainerStatuses":[{"name":"migrate","containerID":"containerd://%s"}]}},
 {"metadata":{"name":"agent-q8k2l","namespace":"kube-system","uid":%q,
   "ownerReferences":[{"kind":"DaemonSet","name":"agent","controller":true}]},
  "status":{"containerStatuses":[{"name":"agent","containerID":"cri-o://%s"}]}},
 {"metadata":{"name":"debug","namespace":"default","uid":%q},"status":{}}
]}`, uidWeb, idNginx, idInit, uidAgent, idAgent, uidBare)

// server is a fake API server that serves the pod list over TLS, checking
// the request as the real one would.
func server(t *testing.T, body *atomic.Value, lists *atomic.Int32) Config {
	t.Helper()
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	os.WriteFile(token, []byte("secret-token\n"), 0o600)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/pods" || r.URL.Query().Get("fieldSelector") != "spec.nodeName=node-1" ||
			r.Header.Get("Authorization") != "Bearer secret-token" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		lists.Add(1)
		w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(s.Close)
	ca := filepath.Join(dir, "ca.crt")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o644)
	return Config{Server: s.URL, TokenFile: token, CAFile: ca, Node: "node-1"}
}

func TestPods(t *testing.T) {
	var body atomic.Value
	body.Store(pods)
	var lists atomic.Int32
	p, err := New(server(t, &body, &lists))
	if err != nil {
		t.Fatal(err)
	}
	if p.Count() != 3 {
		t.Fatalf("%d pods", p.Count())
	}
	for _, c := range []struct{ uid, id, ns, ctl, name string }{
		{uidWeb, idNginx, "shop", "deployment/web", "nginx"},
		{uidWeb, idInit, "shop", "deployment/web", "migrate"},
		{uidAgent, idAgent, "kube-system", "daemonset/agent", "agent"},
		{uidBare, "", "default", "pod/debug", ""},
	} {
		ns, ctl, name, ok := p.Pod(c.uid, c.id)
		if !ok || ns != c.ns || ctl != c.ctl || name != c.name {
			t.Errorf("%s %s: %q %q %q %v", c.uid, c.id, ns, ctl, name, ok)
		}
	}
	if lists.Load() != 1 {
		t.Errorf("%d lists for known pods", lists.Load())
	}

	// A pod started since the last list is found by listing again.
	p.MinWait = time.Millisecond
	time.Sleep(2 * time.Millisecond)
	body.Store(strings.Replace(pods, `"name":"debug"`, `"name":"debug2"`, 1))
	if _, ctl, _, _ := p.Pod(uidBare, ""); ctl != "pod/debug" {
		t.Errorf("known pod: %q", ctl)
	}
	const uidNew = "deadbeef-0000-1111-2222-333333333333"
	body.Store(strings.Replace(pods, uidBare, uidNew, 1))
	if _, ctl, _, ok := p.Pod(uidNew, ""); !ok || ctl != "pod/debug" {
		t.Errorf("new pod: %q %v", ctl, ok)
	}
	// But not more often than MinWait.
	p.MinWait = time.Hour
	n := lists.Load()
	for i := 0; i < 10; i++ {
		p.Pod("ffffffff-0000-1111-2222-333333333333", "")
	}
	if lists.Load() != n {
		t.Errorf("%d lists for misses", lists.Load()-n)
	}
}

func TestErrors(t *testing.T) {
	var body atomic.Value
	body.Store(pods)
	var lists atomic.Int32
	cfg := server(t, &body, &lists)
	bad := cfg
	bad.Node = ""
	if _, err := New(bad); err == nil || !strings.Contains(err.Error(), "NODE_NAME") {
		t.Errorf("no node: %v", err)
	}
	bad = cfg
	bad.Node = "node-2"
	if _, err := New(bad); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("forbidden: %v", err)
	}
	bad = cfg
	bad.CAFile = cfg.TokenFile
	if _, err := New(bad); err == nil {
		t.Error("bad CA accepted")
	}
}

func TestController(t *testing.T) {
	for _, c := range [][4]string{
		{"ReplicaSet", "web-7d4b9c8f6", "7d4b9c8f6", "deployment/web"},
		{"ReplicaSet", "manual", "", "replicaset/manual"},
		{"StatefulSet", "db", "", "statefulset/db"},
		{"Job", "backup-28812345", "", "job/backup-28812345"},
	} {
		if got := controller(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v: %q", c, got)
		}
	}
}
