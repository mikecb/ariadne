package aggregate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/kube"
	"github.com/mikecb/ariadne/internal/otlp"
	"github.com/mikecb/ariadne/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// agent writes an agent's records through a real exporter.
type agent struct {
	e   *otlp.Exporter
	out *export.JSONL
}

func newAgent(t *testing.T, url, token, host, run string) *agent {
	t.Helper()
	m := inventory.Meta{Time: time.Now(), Run: run, Host: host, Kernel: "6.8.0", Sources: []string{"kernel", "wire"}}
	e, err := otlp.New(otlp.Config{Endpoint: url + "/v1/logs", Headers: map[string]string{"Authorization": "Bearer " + token},
		Resource: otlp.ResourceFromMeta(m, "test"), Interval: time.Hour, Errorf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{e: e, out: export.NewJSONL(e)}
	return a
}

func (a *agent) close(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.e.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// read returns each host's records, as "type detail" strings.
func read(t *testing.T, dir string) map[string][]string {
	t.Helper()
	streams, err := store.Streams(dir, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, s := range streams {
		for _, file := range s.Files {
			f, _ := os.Open(file)
			n, err := export.ReadJSONL(f, export.Handlers{
				Meta:      func(m inventory.Meta) { out[s.Name] = append(out[s.Name], "meta "+m.Host+" "+m.Run+" "+m.Kernel) },
				Handshake: func(h inventory.Handshake) { out[s.Name] = append(out[s.Name], "handshake "+h.Workload.Comm) },
				Kernel:    func(k inventory.KernelUse) { out[s.Name] = append(out[s.Name], "kernel "+k.Object) },
				LibraryOp: func(o inventory.LibraryOp) {
					out[s.Name] = append(out[s.Name], "op "+o.Workload.Comm+" "+o.Algorithm+" "+itoa(o.Count))
				},
			})
			f.Close()
			if err != nil || n > 0 {
				t.Fatalf("%s: %v, %d unreadable", file, err, n)
			}
		}
	}
	return out
}

func itoa(n uint64) string { b, _ := json.Marshal(n); return string(b) }

func TestReceive(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("s3cret\n"), 0o600)
	clk := &clock{t: time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC)}
	var logs []string
	srv, err := New(Config{Dir: dir, Retention: 72 * time.Hour, Auth: TokenFile(tok), Now: clk.now,
		Logf: func(f string, a ...any) { logs = append(logs, f) }})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()

	a := newAgent(t, hs.URL, "s3cret", "node-a", "r1")
	a.out.Meta(inventory.Meta{Time: clk.now(), Run: "r1", Host: "node-a", Kernel: "6.8.0", Sources: []string{"wire"}})
	a.out.Handshake(inventory.Handshake{Protocol: "tls", Workload: inventory.Workload{Comm: "curl"}})
	a.out.Kernel(inventory.KernelUse{Subsystem: "wireguard", Object: "wg0", Count: 1})
	a.out.LibraryOp(inventory.LibraryOp{Workload: inventory.Workload{Comm: "nginx"}, Library: "openssl", Op: "sign", Algorithm: "ECDSA", Count: 3})
	a.out.LibraryOp(inventory.LibraryOp{Workload: inventory.Workload{Comm: "nginx"}, Library: "openssl", Op: "sign", Algorithm: "ECDSA", Count: 5})
	a.close(t)

	// node-b's meta record was lost: the resource stands in for it. It
	// also claims a host name that is not one.
	b := newAgent(t, hs.URL, "s3cret", "node-b", "r2")
	b.out.Handshake(inventory.Handshake{Protocol: "ssh", Workload: inventory.Workload{Comm: "sshd"}})
	b.close(t)
	bad := newAgent(t, hs.URL, "s3cret", "../etc", "r3")
	bad.out.Handshake(inventory.Handshake{Protocol: "ssh"})
	bad.close(t)
	if st := bad.e.Stats(); st.Rejected != 1 || st.Sent != 0 {
		t.Errorf("bad host: %+v", st)
	}

	got := read(t, dir)
	want := map[string][]string{
		"node-a": {"meta node-a r1 6.8.0", "handshake curl", "kernel wg0", "op nginx ECDSA 3", "op nginx ECDSA 5"},
		"node-b": {"meta node-b r2 6.8.0", "handshake sshd"},
	}
	if !equal(got, want) {
		t.Errorf("stored\n got %q\nwant %q", got, want)
	}

	// The next day's file starts with the run's meta record and state, as
	// an agent's own store would.
	clk.add(2 * time.Hour)
	a = newAgent(t, hs.URL, "s3cret", "node-a", "r1")
	a.out.Handshake(inventory.Handshake{Protocol: "tls", Workload: inventory.Workload{Comm: "wget"}})
	a.close(t)
	files, _ := store.Files(filepath.Join(dir, "node-a"), time.Time{})
	if len(files) != 2 {
		t.Fatalf("files %v", files)
	}
	got = read(t, files[1])
	if w := []string{"meta node-a r1 6.8.0", "kernel wg0", "op nginx ECDSA 5", "handshake wget"}; !equal(got, map[string][]string{"": w}) {
		t.Errorf("new day %q", got)
	}

	// A restarted aggregator knows the run and its state from the files.
	srv.Close()
	srv2, err := New(Config{Dir: dir, Now: clk.now, Auth: TokenFile(tok)})
	if err != nil {
		t.Fatal(err)
	}
	hs.Close()
	hs = httptest.NewServer(srv2.Handler())
	clk.add(24 * time.Hour)
	a = newAgent(t, hs.URL, "s3cret", "node-a", "r1")
	a.out.Handshake(inventory.Handshake{Protocol: "tls", Workload: inventory.Workload{Comm: "git"}})
	a.close(t)
	files, _ = store.Files(filepath.Join(dir, "node-a"), time.Time{})
	got = read(t, files[2])
	if w := []string{"meta node-a r1 6.8.0", "kernel wg0", "op nginx ECDSA 5", "handshake git"}; !equal(got, map[string][]string{"": w}) {
		t.Errorf("after restart %q", got)
	}
	srv2.Close()

	// A wrong token is refused and the agent keeps the records.
	w := newAgent(t, hs.URL, "guess", "node-a", "r1")
	w.out.Handshake(inventory.Handshake{Protocol: "tls"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := w.e.Close(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong token: %v", err)
	}
}

func equal(a, b map[string][]string) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func post(t *testing.T, h http.Handler, ct, enc string, body []byte) (*httptest.ResponseRecorder, otlp.Response) {
	t.Helper()
	r := httptest.NewRequest("POST", "/v1/logs", bytes.NewReader(body))
	r.Header.Set("Content-Type", ct)
	if enc != "" {
		r.Header.Set("Content-Encoding", enc)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var resp otlp.Response
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response %q: %v", w.Body, err)
		}
	}
	return w, resp
}

func TestRequests(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Config{Dir: dir, MaxBody: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()
	res := func(host string) otlp.Resource {
		return otlp.Resource{Attributes: []otlp.KeyValue{{Key: "host.name", Value: otlp.String(host)}, {Key: "ariadne.run", Value: otlp.String("r")}}}
	}
	rec := func(line string) otlp.LogRecord {
		r, err := otlp.Record([]byte(line), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good := rec(`{"type":"handshake","protocol":"tls"}`)
	mislabelled := rec(`{"type":"handshake","protocol":"tls"}`)
	mislabelled.Attributes[0].Value = otlp.String("ariadne.kernel")
	unknown := rec(`{"type":"secret","x":1}`)
	wrongShape := rec(`{"type":"kernel","count":"many"}`)
	notOurs := otlp.LogRecord{Body: &otlp.AnyValue{StringValue: new(string)}}
	req := otlp.Request{ResourceLogs: []otlp.ResourceLogs{
		{Resource: res("h1"), ScopeLogs: []otlp.ScopeLogs{
			{Scope: otlp.Scope{Name: "ariadne"}, LogRecords: []otlp.LogRecord{good, mislabelled, unknown, wrongShape}},
			{Scope: otlp.Scope{Name: "some.app"}, LogRecords: []otlp.LogRecord{notOurs, good}},
		}},
		{Resource: res(""), ScopeLogs: []otlp.ScopeLogs{{Scope: otlp.Scope{Name: "ariadne"}, LogRecords: []otlp.LogRecord{good}}}},
	}}
	body, _ := json.Marshal(req)
	w, resp := post(t, h, "application/json; charset=utf-8", "", body)
	if w.Code != 200 || resp.PartialSuccess == nil || resp.PartialSuccess.RejectedLogRecords != 4 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := read(t, dir); !equal(got, map[string][]string{"h1": {"meta h1 r ", "handshake "}}) {
		t.Errorf("stored %q", got)
	}

	for _, c := range []struct {
		ct, enc string
		body    []byte
		code    int
	}{
		{"application/x-protobuf", "", body, 415},
		{"application/json", "br", body, 415},
		{"application/json", "gzip", body, 400},
		{"application/json", "", []byte(`{"resourceLogs":`), 400},
		{"application/json", "", bytes.Repeat([]byte(" "), 5000), 413},
	} {
		if w, _ := post(t, h, c.ct, c.enc, c.body); w.Code != c.code {
			t.Errorf("%s %s: %d %s, want %d", c.ct, c.enc, w.Code, w.Body, c.code)
		}
	}
	r := httptest.NewRequest("GET", "/v1/logs", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	if rw.Code != 405 {
		t.Errorf("GET: %d", rw.Code)
	}
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{`ariadne_aggregator_records_total{result="stored"} 1`, `ariadne_aggregator_records_total{result="rejected"} 4`,
		`ariadne_aggregator_records_total{result="ignored"} 2`, `ariadne_aggregator_requests_total{code="415"} 2`, "ariadne_aggregator_hosts 1"} {
		if !strings.Contains(rw.Body.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, rw.Body)
		}
	}
}

// apiServer is a fake Kubernetes API server answering token reviews.
func apiServer(t *testing.T, reviews *int) kube.Config {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Header.Get("Authorization") != "Bearer aggregator" {
			http.Error(w, "no", 403)
			return
		}
		*reviews++
		var in struct {
			Spec struct {
				Token     string
				Audiences []string
			}
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		if len(in.Spec.Audiences) != 1 || in.Spec.Audiences[0] != "ariadne" {
			http.Error(w, "audience", 400)
			return
		}
		status := map[string]any{"authenticated": false, "error": "invalid bearer token"}
		user := func(name, node string) map[string]any {
			u := map[string]any{"username": name}
			if node != "" {
				u["extra"] = map[string][]string{kube.NodeNameExtra: {node}}
			}
			return u
		}
		switch in.Spec.Token {
		case "agent-on-n1":
			status = map[string]any{"authenticated": true, "audiences": []string{"ariadne"}, "user": user("system:serviceaccount:ariadne:ariadne", "n1")}
		case "other-sa":
			status = map[string]any{"authenticated": true, "audiences": []string{"ariadne"}, "user": user("system:serviceaccount:default:default", "n1")}
		case "for-api-server":
			status = map[string]any{"authenticated": true, "audiences": []string{"https://kubernetes.default.svc"}, "user": user("system:serviceaccount:ariadne:ariadne", "n1")}
		case "down":
			http.Error(w, "etcd is down", 500)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"kind": "TokenReview", "status": status})
	}))
	t.Cleanup(srv.Close)
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("aggregator"), 0o600)
	return kube.Config{Server: srv.URL, TokenFile: tok}
}

func TestKubernetesAuth(t *testing.T) {
	reviews := 0
	rv, err := kube.NewReviewer(apiServer(t, &reviews), kube.Audience)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{Dir: dir, Auth: &Kubernetes{Reviewer: rv, Namespace: "ariadne", ServiceAccount: "ariadne"}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()

	send := func(token, claimedHost string) (otlp.Stats, error) {
		a := newAgent(t, hs.URL, token, claimedHost, "r1")
		a.out.Handshake(inventory.Handshake{Protocol: "tls", Workload: inventory.Workload{Comm: claimedHost}})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := a.e.Close(ctx)
		return a.e.Stats(), err
	}
	// The node the token is bound to is the host, whatever the records say.
	for range 3 {
		if st, err := send("agent-on-n1", "n2"); err != nil || st.Sent != 1 {
			t.Fatalf("%+v %v", st, err)
		}
	}
	if reviews != 1 {
		t.Errorf("%d reviews for one token", reviews)
	}
	if got := read(t, dir); !equal(got, map[string][]string{"n1": {"meta n1 r1 6.8.0", "handshake n2", "handshake n2", "handshake n2"}}) {
		t.Errorf("stored %q", got)
	}
	for token, code := range map[string]string{"other-sa": "403", "for-api-server": "401", "forged": "401", "down": "503"} {
		if _, err := send(token, "n1"); err == nil || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: %v, want %s", token, err, code)
		}
	}
}
