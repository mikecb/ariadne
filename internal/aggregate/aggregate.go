// Package aggregate receives the records of many agents over OTLP/HTTP and
// keeps them as a fleet store: one store directory per host, each in the
// format an agent writes with --store, so that "ariadne report" and
// "ariadne verify" read a fleet the way they read one host.
//
// Only the JSON encoding of OTLP is accepted, and only Ariadne's own records
// are kept; other logs sent to it are counted and ignored.
package aggregate

import (
	"bufio"
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/kcrypto"
	"github.com/mikecb/ariadne/internal/kube"
	"github.com/mikecb/ariadne/internal/metrics"
	"github.com/mikecb/ariadne/internal/otlp"
	"github.com/mikecb/ariadne/internal/store"
)

// Identity is who sent a request.
type Identity struct {
	// Name is for logs: the token's user, or "token".
	Name string
	// Host, if set, is the host the sender is known to be, from its
	// credentials; it overrides the host the records claim.
	Host string
}

// Authenticator checks a request's credentials. It returns an error wrapping
// ErrUnauthenticated or ErrForbidden for a request that is refused, and any
// other error when it could not decide (the request is then to be retried).
type Authenticator interface {
	Authenticate(r *http.Request) (Identity, error)
}

var (
	ErrUnauthenticated = errors.New("missing or invalid credentials")
	ErrForbidden       = errors.New("not allowed to send records")
)

func bearer(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// TokenFile accepts requests carrying the token in a file as a bearer token.
// The file is read for each request, so it can be replaced while the
// aggregator runs. Every holder of the token can send records as any host.
type TokenFile string

func (f TokenFile) Authenticate(r *http.Request) (Identity, error) {
	want, err := os.ReadFile(string(f))
	if err != nil {
		return Identity{}, err
	}
	w := strings.TrimSpace(string(want))
	got, ok := bearer(r)
	if !ok || w == "" || subtle.ConstantTimeCompare([]byte(got), []byte(w)) != 1 {
		return Identity{}, ErrUnauthenticated
	}
	return Identity{Name: "token"}, nil
}

// Kubernetes accepts service account tokens issued for kube.Audience to one
// service account, checked with the API server. A token bound to a pod names
// the pod's node, and the records it sends are stored as that node's, so an
// agent cannot write as another node.
type Kubernetes struct {
	Reviewer *kube.Reviewer
	// Namespace and ServiceAccount are the agents' service account.
	Namespace, ServiceAccount string
}

func (k *Kubernetes) Authenticate(r *http.Request) (Identity, error) {
	token, ok := bearer(r)
	if !ok {
		return Identity{}, ErrUnauthenticated
	}
	id, err := k.Reviewer.Review(r.Context(), token)
	if errors.Is(err, kube.ErrUnauthenticated) {
		return Identity{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if err != nil {
		return Identity{}, err
	}
	if want := "system:serviceaccount:" + k.Namespace + ":" + k.ServiceAccount; id.User != want {
		return Identity{}, fmt.Errorf("%w: %s is not %s", ErrForbidden, id.User, want)
	}
	return Identity{Name: id.User, Host: id.Node}, nil
}

// Config configures a Server.
type Config struct {
	// Dir is the fleet store.
	Dir string
	// Retention is how long each host's day files are kept; 0 keeps all.
	Retention time.Duration
	// Auth checks requests; nil accepts every request.
	Auth Authenticator
	// MaxBody bounds a request body, before and after decompression;
	// default 16 MiB.
	MaxBody int64
	// Metrics, if set, receives the aggregator's counters.
	Metrics *metrics.Registry
	// Logf reports refused requests and failures.
	Logf func(format string, a ...any)
	// Now is replaceable for tests.
	Now func() time.Time
}

// Server is the OTLP/HTTP logs receiver.
type Server struct {
	cfg Config

	mu    sync.Mutex
	hosts map[string]*host

	mRecords, mRequests, mHosts *metrics.Metric
}

// host is one host's store and what is needed to start a new day's file
// with everything a reader needs: the run's meta record and the latest of
// each record that describes state.
type host struct {
	st    *store.Store
	meta  inventory.Meta
	state map[string][]byte
	order []string // state keys in the order first seen, for stable files
}

// New opens the fleet store.
func New(cfg Config) (*Server, error) {
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 16 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Metrics == nil {
		cfg.Metrics = &metrics.Registry{}
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, hosts: map[string]*host{}}
	s.mRecords = cfg.Metrics.Counter("ariadne_aggregator_records_total", "Log records received, by what was done with them: stored, rejected (not a valid Ariadne record), ignored (not Ariadne's).", "result")
	s.mRequests = cfg.Metrics.Counter("ariadne_aggregator_requests_total", "OTLP export requests, by HTTP status.", "code")
	s.mHosts = cfg.Metrics.Gauge("ariadne_aggregator_hosts", "Hosts with records since the aggregator started.")
	return s, nil
}

// Close closes every host's store.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	for _, h := range s.hosts {
		err = errors.Join(err, h.st.Close())
	}
	s.hosts = map[string]*host{}
	return err
}

// Handler serves POST /v1/logs, GET /healthz and GET /metrics.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/logs", s.logs)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.Handle("/metrics", s.cfg.Metrics)
	return mux
}

func (s *Server) fail(w http.ResponseWriter, code int, format string, a ...any) {
	s.mRequests.Add(1, strconv.Itoa(code))
	msg := fmt.Sprintf(format, a...)
	if code == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	if code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ariadne"`)
	}
	http.Error(w, msg, code)
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.fail(w, http.StatusMethodNotAllowed, "POST OTLP logs here")
		return
	}
	var id Identity
	if s.cfg.Auth != nil {
		var err error
		id, err = s.cfg.Auth.Authenticate(r)
		switch {
		case errors.Is(err, ErrUnauthenticated):
			s.cfg.Logf("refused a request from %s: %v", r.RemoteAddr, err)
			s.fail(w, http.StatusUnauthorized, "unauthenticated")
			return
		case errors.Is(err, ErrForbidden):
			s.cfg.Logf("refused a request from %s: %v", r.RemoteAddr, err)
			s.fail(w, http.StatusForbidden, "forbidden")
			return
		case err != nil:
			s.cfg.Logf("cannot check a request from %s: %v", r.RemoteAddr, err)
			s.fail(w, http.StatusServiceUnavailable, "cannot check credentials now")
			return
		}
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		s.fail(w, http.StatusUnsupportedMediaType, "only OTLP/HTTP with the JSON encoding is accepted (Content-Type application/json; for an OpenTelemetry SDK or Collector, protocol http/json)")
		return
	}
	body := io.Reader(http.MaxBytesReader(w, r.Body, s.cfg.MaxBody))
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			s.fail(w, http.StatusBadRequest, "gzip: %v", err)
			return
		}
		defer zr.Close()
		body = zr
	default:
		s.fail(w, http.StatusUnsupportedMediaType, "Content-Encoding must be gzip or none")
		return
	}
	data, err := io.ReadAll(io.LimitReader(body, s.cfg.MaxBody+1))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) || int64(len(data)) > s.cfg.MaxBody {
		s.fail(w, http.StatusRequestEntityTooLarge, "request larger than %d bytes", s.cfg.MaxBody)
		return
	}
	if err != nil {
		s.fail(w, http.StatusBadRequest, "reading the request: %v", err)
		return
	}
	var req otlp.Request
	if err := json.Unmarshal(data, &req); err != nil {
		s.fail(w, http.StatusBadRequest, "not an OTLP logs request: %v", err)
		return
	}
	rejected, why, err := s.store(id, req)
	if err != nil {
		s.cfg.Logf("storing records: %v", err)
		s.fail(w, http.StatusServiceUnavailable, "cannot store records now")
		return
	}
	resp := otlp.Response{}
	if rejected > 0 {
		resp.PartialSuccess = &otlp.PartialSuccess{RejectedLogRecords: otlp.Int64(rejected), ErrorMessage: why}
	}
	s.mRequests.Add(1, "200")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// hostName is what a host's directory may be called: a DNS name or the like.
var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// store writes a request's records. It returns how many it rejected and why
// (the first reason), and an error if the store failed, in which case the
// request should be retried. Records written before a failure stay written;
// they are records of state or are deduplicated by the reader, except
// handshakes, which a retry duplicates.
func (s *Server) store(id Identity, req otlp.Request) (rejected int, why string, err error) {
	reject := func(n int, reason string) {
		rejected += n
		s.mRecords.Add(float64(n), "rejected")
		if why == "" {
			why = reason
		}
	}
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rl := range req.ResourceLogs {
		attrs := rl.Resource.Attributes
		name := otlp.Attr(attrs, otlp.AttrHost)
		if id.Host != "" {
			name = id.Host
		}
		var ours []otlp.LogRecord
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				if sl.Scope.Name == otlp.ScopeName && strings.HasPrefix(otlp.Attr(lr.Attributes, "event.name"), otlp.EventPrefix) {
					ours = append(ours, lr)
				} else {
					s.mRecords.Add(1, "ignored")
				}
			}
		}
		if len(ours) == 0 {
			continue
		}
		if !hostName.MatchString(name) || name == "." || name == ".." {
			reject(len(ours), fmt.Sprintf("resource attribute %s %q is not a usable host name", otlp.AttrHost, name))
			continue
		}
		h, err := s.host(name)
		if err != nil {
			return rejected, why, err
		}
		run := otlp.Attr(attrs, otlp.AttrRun)
		for _, lr := range ours {
			line, typ, reason := check(lr)
			if reason != "" {
				reject(1, reason)
				continue
			}
			if typ == export.TypeMeta {
				var m inventory.Meta
				json.Unmarshal(line, &m) // checked
				m.Host = name
				if m.Run != h.meta.Run {
					h.newRun()
				}
				h.meta = m
				if err := export.NewJSONL(h.st).Meta(m); err != nil {
					return rejected, why, err
				}
				s.mRecords.Add(1, "stored")
				continue
			}
			if h.meta.Host == "" || run != h.meta.Run {
				// The run's meta record is not in this store, as when it
				// was dropped on the way: describe the run from the
				// resource, which says the same.
				m := otlp.MetaFromResource(attrs, now)
				m.Host = name
				h.newRun()
				h.meta = m
				if err := export.NewJSONL(h.st).Meta(m); err != nil {
					return rejected, why, err
				}
			}
			if _, err := h.st.Write(append(line, '\n')); err != nil {
				return rejected, why, err
			}
			h.keep(typ, line)
			s.mRecords.Add(1, "stored")
		}
	}
	return rejected, why, nil
}

// check turns a log record back into the JSON line it was made from, and
// checks that it is a record of the type its event.name says.
func check(lr otlp.LogRecord) (line []byte, typ, reason string) {
	typ = strings.TrimPrefix(otlp.Attr(lr.Attributes, "event.name"), otlp.EventPrefix)
	if lr.Body == nil || lr.Body.KvlistValue == nil {
		return nil, "", "body is not a key-value list"
	}
	line, err := otlp.ToJSON(*lr.Body)
	if err != nil {
		return nil, "", err.Error()
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &head); err != nil || head.Type != typ {
		return nil, "", fmt.Sprintf("body type %q does not match event.name", head.Type)
	}
	var v any
	switch typ {
	case export.TypeHandshake:
		v = &inventory.Handshake{}
	case export.TypeKernel:
		v = &inventory.KernelUse{}
	case export.TypeLibrary:
		v = &inventory.Library{}
	case export.TypeLibraryOp:
		v = &inventory.LibraryOp{}
	case export.TypeMeta:
		v = &inventory.Meta{}
	default:
		return nil, "", fmt.Sprintf("unknown record type %q", typ)
	}
	if err := json.Unmarshal(line, v); err != nil {
		return nil, "", fmt.Sprintf("%s record: %v", typ, err)
	}
	return line, typ, ""
}

// stateKey identifies what a state record describes; ok is false for a
// record that is not state.
func stateKey(typ string, line []byte) (key string, ok bool) {
	switch typ {
	case export.TypeKernel:
		var k inventory.KernelUse
		if json.Unmarshal(line, &k) == nil {
			return typ + "\x00" + kcrypto.Key(k), true
		}
	case export.TypeLibrary:
		var l inventory.Library
		if json.Unmarshal(line, &l) == nil {
			return typ + "\x00" + l.Workload.Name(), true
		}
	case export.TypeLibraryOp:
		var o inventory.LibraryOp
		if json.Unmarshal(line, &o) == nil {
			return typ + "\x00" + o.Key(), true
		}
	}
	return "", false
}

func (h *host) newRun() {
	h.state, h.order = map[string][]byte{}, nil
}

func (h *host) keep(typ string, line []byte) {
	k, ok := stateKey(typ, line)
	if !ok {
		return
	}
	if _, seen := h.state[k]; !seen {
		h.order = append(h.order, k)
	}
	h.state[k] = line
}

// rotated starts a new day's file the way an agent's store does: with the
// run's meta record and the current state. The server lock is held.
func (h *host) rotated() {
	if h.meta.Host == "" {
		return
	}
	export.NewJSONL(h.st).Meta(h.meta)
	for _, k := range h.order {
		h.st.Write(append(h.state[k], '\n'))
	}
}

// host returns a host's store, opening it on first use. The meta record and
// state of the run in its latest file are read back, so that a restarted
// aggregator neither repeats the meta record nor starts the next day's file
// without the state.
func (s *Server) host(name string) (*host, error) {
	if h, ok := s.hosts[name]; ok {
		return h, nil
	}
	dir := filepath.Join(s.cfg.Dir, name)
	h := &host{}
	h.newRun()
	last := ""
	if files, err := store.Files(dir, time.Time{}); err == nil {
		last = files[len(files)-1]
		if err := h.load(last); err != nil {
			s.cfg.Logf("%s: %v", last, err)
		}
	}
	st, err := store.OpenAt(dir, s.cfg.Retention, s.cfg.Now)
	if err != nil {
		return nil, err
	}
	st.OnRotate = h.rotated
	h.st = st
	if last != "" && st.File() != last {
		// A later day than the file read back: start it as a rotation
		// would, or it would have records but not their run.
		h.rotated()
	}
	s.hosts[name] = h
	s.mHosts.Set(float64(len(s.hosts)))
	return h, nil
}

func (h *host) load(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(line, &head) != nil {
			continue
		}
		if head.Type == export.TypeMeta {
			var m inventory.Meta
			if json.Unmarshal(line, &m) == nil {
				if m.Run != h.meta.Run {
					h.newRun()
				}
				h.meta = m
			}
			continue
		}
		h.keep(head.Type, append([]byte(nil), line...))
	}
	return sc.Err()
}
