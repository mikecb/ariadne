package otlp

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Records as the agent writes them: nesting, arrays, integers, fractions,
// booleans, nulls and escapes.
var lines = []string{
	`{"type":"meta","time":"2026-12-03T18:31:47.431660516Z","run":"ff21ecf200b6c0d0","host":"node-1","kernel":"7.0.0","sources":["kernel","wire"]}`,
	`{"type":"handshake","time":"2026-12-03T18:04:10.072729752Z","protocol":"tls","role":"client","local":"127.0.0.1:40968","remote":"h-d695c431a6c1:8443","workload":{"pid":14897,"comm":"curl","exe":"/usr/bin/curl","uid":0,"namespace":"demo","controller":"deployment/tls","container_name":"server"},"kex_quantum":"pq-hybrid","client_offers_pq":true,"tls":{"version":"TLSv1.3","group":"X25519MLKEM768","alpn":["h2","http/1.1"],"client_hello_bytes":1546,"hello_latency_ms":1.729409}}`,
	`{"type":"library-op","time":"2026-12-03T18:31:47Z","workload":{"comm":"k3s-server"},"library":"go","op":"sign","algorithm":"ECDSA-P-256","count":9007199254740993,"mean_us":0,"untimed":true,"note":"a \"quoted\" \\ value é","missing":null}`,
}

func TestRoundTrip(t *testing.T) {
	for _, line := range lines {
		r, err := Record([]byte(line+"\n"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		// Through the wire encoding and back.
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back LogRecord
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		got, err := ToJSON(*back.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != line {
			t.Errorf("round trip:\n got %s\nwant %s", got, line)
		}
	}
	r, _ := Record([]byte(lines[1]), time.Now())
	if Attr(r.Attributes, "event.name") != "ariadne.handshake" || Attr(r.Attributes, "ariadne.workload") != "k8s:demo/deployment/tls/server" {
		t.Errorf("attributes %+v", r.Attributes)
	}
	if time.Unix(0, int64(r.TimeUnixNano)).UTC().Format(time.RFC3339Nano) != "2026-12-03T18:04:10.072729752Z" {
		t.Errorf("time %d", r.TimeUnixNano)
	}
	// Integers are strings in OTLP's JSON.
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"intValue":"1546"`) || !strings.Contains(string(b), `"timeUnixNano":"`) {
		t.Errorf("encoding: %s", b)
	}
	if _, err := Record([]byte(`{"no":"type"}`), time.Now()); err == nil {
		t.Error("untyped record accepted")
	}
}

func TestDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	v, err := FromJSON([]byte(deep))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ToJSON(v); err == nil {
		t.Error("deeply nested value accepted")
	}
}

func TestEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	for in, want := range map[string]string{
		"http://agg:4318":         "http://agg:4318/v1/logs",
		"http://agg:4318/":        "http://agg:4318/v1/logs",
		"https://x/otlp/v1/logs":  "https://x/otlp/v1/logs",
		"http://agg:4318/prefix/": "http://agg:4318/prefix/v1/logs",
		"":                        "",
	} {
		if got := Endpoint(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://base:4318/")
	if got := Endpoint(""); got != "http://base:4318/v1/logs" {
		t.Errorf("env base: %q", got)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://logs:9999/custom")
	if got := Endpoint(""); got != "http://logs:9999/custom" {
		t.Errorf("env logs: %q", got)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "api-key=a%20b, x=1")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x=2")
	if h := EnvHeaders(); h["api-key"] != "a b" || h["x"] != "2" {
		t.Errorf("headers %v", h)
	}
}

// sink is a fake OTLP endpoint. Its status can be changed while it runs.
type sink struct {
	mu      sync.Mutex
	records []string
	headers []http.Header
	status  atomic.Int32
	calls   atomic.Int32
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls.Add(1)
	if code := int(s.status.Load()); code != 0 && code != 200 {
		http.Error(w, "no", code)
		return
	}
	var body io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		body = zr
	}
	var req Request
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.headers = append(s.headers, r.Header.Clone())
	for _, rl := range req.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				b, _ := ToJSON(*lr.Body)
				s.records = append(s.records, Attr(rl.Resource.Attributes, "host.name")+" "+sl.Scope.Name+" "+string(b))
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{}`))
}

func (s *sink) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.records...)
}

func record(i int) []byte {
	return []byte(fmt.Sprintf(`{"type":"handshake","time":"2026-12-03T00:00:00Z","n":%d}`+"\n", i))
}

func TestExporter(t *testing.T) {
	var s sink
	srv := httptest.NewServer(&s)
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("first\n"), 0o600)
	var resyncs atomic.Int32
	e, err := New(Config{
		Endpoint: srv.URL + "/v1/logs", Headers: map[string]string{"X-Api-Key": "k"}, TokenFile: token,
		Resource: []KeyValue{{Key: "host.name", Value: String("node-1")}}, Version: "test",
		Interval: 20 * time.Millisecond, MaxBatch: 10, MaxQueue: 25,
		Resync: func() { resyncs.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 15 {
		e.Write(record(i))
	}
	wait(t, func() bool { return len(s.got()) == 15 })
	if g := s.got()[0]; g != `node-1 ariadne {"type":"handshake","time":"2026-12-03T00:00:00Z","n":0}` {
		t.Errorf("first record %q", g)
	}
	s.mu.Lock()
	h := s.headers[0]
	s.mu.Unlock()
	if h.Get("Authorization") != "Bearer first" || h.Get("X-Api-Key") != "k" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", h)
	}

	// Unavailable: records wait, the oldest beyond MaxQueue are dropped,
	// and when the endpoint is back the agent is asked for its state again.
	s.status.Store(503)
	os.WriteFile(token, []byte("rotated"), 0o600)
	for i := 100; i < 140; i++ {
		e.Write(record(i))
	}
	wait(t, func() bool { return s.calls.Load() > 2 }) // refused once; the retry is a second later
	s.status.Store(200)
	wait(t, func() bool { return e.Stats().Sent == 15+25 })
	if st := e.Stats(); st.Dropped != 15 || len(s.got()) != 40 {
		t.Errorf("stats %+v", st)
	}
	if g := s.got()[15]; !strings.Contains(g, `"n":115`) {
		t.Errorf("after overflow, first record %q, want n=115", g)
	}
	wait(t, func() bool { return resyncs.Load() == 1 })
	s.mu.Lock()
	h = s.headers[len(s.headers)-1]
	s.mu.Unlock()
	if h.Get("Authorization") != "Bearer rotated" {
		t.Errorf("token not reread: %q", h.Get("Authorization"))
	}

	// Refused: dropped, not retried.
	s.status.Store(400)
	calls := s.calls.Load()
	e.Write(record(200))
	wait(t, func() bool { return e.Stats().Dropped == 16 })
	time.Sleep(100 * time.Millisecond)
	if n := s.calls.Load() - calls; n != 1 {
		t.Errorf("refused batch sent %d times", n)
	}
	if n := resyncs.Load(); n != 1 {
		t.Errorf("%d resyncs while refused", n) // resending what is refused loses it again
	}

	// Close sends what is left.
	s.status.Store(200)
	e.Write(record(300))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if g := s.got(); !strings.Contains(g[len(g)-1], `"n":300`) {
		t.Errorf("last record %q", g[len(g)-1])
	}
}

func TestExporterConfig(t *testing.T) {
	for _, bad := range []string{"", "agg:4318", "ftp://x/v1/logs", "http:///v1/logs"} {
		if _, err := New(Config{Endpoint: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := New(Config{Endpoint: "http://x/v1/logs", TokenFile: "/nonexistent"}); err == nil {
		t.Error("missing token file accepted")
	}
}

func wait(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out")
}
