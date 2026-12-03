package otlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Config says where and how to send.
type Config struct {
	// Endpoint is the full URL logs are posted to, such as
	// http://collector:4318/v1/logs.
	Endpoint string
	// Headers are sent with every request, e.g. an API key.
	Headers map[string]string
	// TokenFile, if set, holds a bearer token read afresh for each request,
	// so that a rotated token (a Kubernetes projected token) is picked up.
	TokenFile string
	// CAFile, if set, holds the certificates that verify an https endpoint
	// instead of the system's.
	CAFile string
	// Resource describes the source of every record: host, run, kernel.
	Resource []KeyValue
	// Version is the agent's, for the instrumentation scope.
	Version string
	// Interval is how long records wait before they are sent; default 5s.
	Interval time.Duration
	// MaxBatch is the most records in one request; default 512.
	MaxBatch int
	// MaxQueue is the most records held while the endpoint cannot be
	// reached; beyond it the oldest are dropped. Default 20000.
	MaxQueue int
	// Resync, if set, is called after records were dropped and the endpoint
	// accepts records again. It should write the agent's current state
	// (kernel, libraries, operation totals) again, so that what was lost of
	// it is restored. Handshakes that were dropped stay lost.
	Resync func()
	// Errorf reports a failure; it is called at most once per minute per
	// kind of failure.
	Errorf func(format string, a ...any)
}

// Endpoint works out where logs go, as OpenTelemetry's exporters do: a URL
// given here, or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT as is, or
// OTEL_EXPORTER_OTLP_ENDPOINT with /v1/logs appended. A URL given here is a
// base URL unless it already ends in /v1/logs. It returns "" if none is set.
func Endpoint(flag string) string {
	switch {
	case flag != "":
		if strings.HasSuffix(strings.TrimRight(flag, "/"), "/v1/logs") {
			return flag
		}
		return strings.TrimRight(flag, "/") + "/v1/logs"
	case os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") != "":
		return os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
	case os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "":
		return strings.TrimRight(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"), "/") + "/v1/logs"
	}
	return ""
}

// EnvHeaders reads OTEL_EXPORTER_OTLP_HEADERS and then
// OTEL_EXPORTER_OTLP_LOGS_HEADERS: "key=value,key2=value2", values
// URL-encoded.
func EnvHeaders() map[string]string {
	h := map[string]string{}
	for _, name := range []string{"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_HEADERS"} {
		for _, pair := range strings.Split(os.Getenv(name), ",") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(k) == "" {
				continue
			}
			if dv, err := url.QueryUnescape(strings.TrimSpace(v)); err == nil {
				v = dv
			}
			h[strings.TrimSpace(k)] = v
		}
	}
	return h
}

// EnvCAFile returns OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE or
// OTEL_EXPORTER_OTLP_CERTIFICATE.
func EnvCAFile() string {
	if f := os.Getenv("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE"); f != "" {
		return f
	}
	return os.Getenv("OTEL_EXPORTER_OTLP_CERTIFICATE")
}

// Exporter sends records as they are written to it. Each Write must be one
// complete JSON record, as export.JSONL writes them. Writes never block on
// the network.
type Exporter struct {
	cfg    Config
	client *http.Client
	scope  Scope

	mu         sync.Mutex
	queue      []LogRecord
	dropped    bool // since the last resync
	stats      Stats
	lastErr    map[string]time.Time
	kick, done chan struct{}
	stopped    sync.WaitGroup
}

// Stats counts records.
type Stats struct {
	Sent, Dropped, Rejected, Unreadable uint64
}

// New starts an exporter.
func New(cfg Config) (*Exporter, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("OTLP endpoint %q: want an http or https URL", cfg.Endpoint)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = 512
	}
	if cfg.MaxQueue <= 0 {
		cfg.MaxQueue = 20000
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if cfg.TokenFile != "" {
		if _, err := os.ReadFile(cfg.TokenFile); err != nil {
			return nil, err
		}
	}
	e := &Exporter{
		cfg: cfg, client: &http.Client{Transport: tr, Timeout: 30 * time.Second},
		scope:   Scope{Name: ScopeName, Version: cfg.Version},
		lastErr: map[string]time.Time{},
		kick:    make(chan struct{}, 1), done: make(chan struct{}),
	}
	e.stopped.Add(1)
	go e.loop()
	return e, nil
}

// Record converts one JSON record to a log record.
func Record(line []byte, observed time.Time) (LogRecord, error) {
	var head struct {
		Type     string              `json:"type"`
		Time     time.Time           `json:"time"`
		Workload *inventory.Workload `json:"workload"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return LogRecord{}, err
	}
	if head.Type == "" {
		return LogRecord{}, errors.New("record has no type")
	}
	body, err := FromJSON(bytes.TrimSpace(line))
	if err != nil {
		return LogRecord{}, err
	}
	r := LogRecord{
		ObservedTimeUnixNano: Uint64(observed.UnixNano()),
		SeverityNumber:       SeverityInfo, SeverityText: "INFO",
		Body:       &body,
		Attributes: []KeyValue{{Key: "event.name", Value: String(EventPrefix + head.Type)}},
	}
	if !head.Time.IsZero() {
		r.TimeUnixNano = Uint64(head.Time.UnixNano())
	}
	if head.Workload != nil {
		r.Attributes = append(r.Attributes, KeyValue{Key: "ariadne.workload", Value: String(head.Workload.Name())})
	}
	return r, nil
}

// Write queues one record.
func (e *Exporter) Write(p []byte) (int, error) {
	r, err := Record(p, time.Now())
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.stats.Unreadable++
		return len(p), nil
	}
	e.queue = append(e.queue, r)
	if over := len(e.queue) - e.cfg.MaxQueue; over > 0 {
		e.queue = append(e.queue[:0:0], e.queue[over:]...)
		e.stats.Dropped += uint64(over)
		e.dropped = true
	}
	if len(e.queue) >= e.cfg.MaxBatch {
		select {
		case e.kick <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

// SetResource replaces the resource sent with records from now on, for an
// agent that knows what it is only once its sources are set up.
func (e *Exporter) SetResource(attrs []KeyValue) {
	e.mu.Lock()
	e.cfg.Resource = attrs
	e.mu.Unlock()
}

// SetResync sets Config.Resync.
func (e *Exporter) SetResync(f func()) {
	e.mu.Lock()
	e.cfg.Resync = f
	e.mu.Unlock()
}

// Stats returns the counts so far.
func (e *Exporter) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats
}

// Close sends what is queued, giving up when ctx ends.
func (e *Exporter) Close(ctx context.Context) error {
	close(e.done)
	e.stopped.Wait()
	for {
		e.mu.Lock()
		n := len(e.queue)
		e.mu.Unlock()
		if n == 0 {
			return nil
		}
		if _, _, err := e.flush(ctx); err != nil {
			e.mu.Lock()
			left := len(e.queue)
			e.stats.Dropped += uint64(left)
			e.queue = nil
			e.mu.Unlock()
			return fmt.Errorf("OTLP: %d records not sent: %w", left, err)
		}
	}
}

func (e *Exporter) loop() {
	defer e.stopped.Done()
	t := time.NewTicker(e.cfg.Interval)
	defer t.Stop()
	backoff := time.Duration(0)
	for {
		if backoff > 0 {
			select {
			case <-time.After(backoff):
			case <-e.done:
				return
			}
		} else {
			select {
			case <-t.C:
			case <-e.kick:
			case <-e.done:
				return
			}
		}
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			more, sent, err := e.flush(ctx)
			cancel()
			var retry *retryError
			switch {
			case errors.As(err, &retry):
				backoff = min(max(2*backoff, time.Second), 30*time.Second)
				if retry.after > 0 {
					backoff = min(retry.after, time.Minute)
				}
			case err != nil:
				backoff = 0
			case sent:
				// Only once the endpoint has taken records: resending to
				// one that refuses them would only lose them again.
				backoff = 0
				e.resync()
			default:
				backoff = 0
			}
			if err != nil || !more {
				break
			}
		}
	}
}

// resync asks for the current state again after records were lost.
func (e *Exporter) resync() {
	e.mu.Lock()
	f := e.cfg.Resync
	need := e.dropped && f != nil
	e.dropped = false
	e.mu.Unlock()
	if need {
		f()
	}
}

// retryError is a failure worth retrying: the endpoint could not be reached
// or asked for the request again later.
type retryError struct {
	err   error
	after time.Duration
}

func (r *retryError) Error() string { return r.err.Error() }

// flush sends one batch. It reports whether more is queued and whether a
// batch was accepted. A batch that fails in a way worth retrying stays
// queued; one the endpoint refuses is dropped.
func (e *Exporter) flush(ctx context.Context) (more, sent bool, err error) {
	e.mu.Lock()
	n := min(len(e.queue), e.cfg.MaxBatch)
	batch := e.queue[:n:n]
	e.queue = e.queue[n:]
	e.mu.Unlock()
	if n == 0 {
		return false, false, nil
	}
	rejected, err := e.send(ctx, batch)
	e.mu.Lock()
	defer e.mu.Unlock()
	var retry *retryError
	if errors.As(err, &retry) {
		// Back at the front, still bounded: what arrived meanwhile may push
		// the oldest of the batch out.
		e.queue = append(batch, e.queue...)
		if over := len(e.queue) - e.cfg.MaxQueue; over > 0 {
			e.queue = e.queue[over:]
			e.stats.Dropped += uint64(over)
			e.dropped = true
		}
		e.complain("unreachable", "OTLP: cannot send to %s, will retry: %v", e.cfg.Endpoint, err)
		return true, false, err
	}
	if err != nil {
		e.stats.Dropped += uint64(n)
		e.dropped = true
		e.complain("refused", "OTLP: %s refused %d records: %v", e.cfg.Endpoint, n, err)
		return len(e.queue) > 0, false, err
	}
	e.stats.Sent += uint64(n) - uint64(rejected)
	e.stats.Rejected += uint64(rejected)
	return len(e.queue) > 0, true, nil
}

// complain reports a failure at most once a minute per kind. The lock is
// held.
func (e *Exporter) complain(kind, format string, a ...any) {
	if e.cfg.Errorf == nil || time.Since(e.lastErr[kind]) < time.Minute {
		return
	}
	e.lastErr[kind] = time.Now()
	e.cfg.Errorf(format, a...)
}

func (e *Exporter) send(ctx context.Context, batch []LogRecord) (rejected int64, err error) {
	e.mu.Lock()
	res := e.cfg.Resource
	e.mu.Unlock()
	body, err := json.Marshal(Request{ResourceLogs: []ResourceLogs{{
		Resource:  Resource{Attributes: res},
		ScopeLogs: []ScopeLogs{{Scope: e.scope, LogRecords: batch}},
	}}})
	if err != nil {
		return 0, err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(body)
	zw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint, &gz)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "ariadne/"+e.cfg.Version)
	for k, v := range e.cfg.Headers {
		req.Header.Set(k, v)
	}
	if e.cfg.TokenFile != "" {
		token, err := os.ReadFile(e.cfg.TokenFile)
		if err != nil {
			return 0, &retryError{err: err}
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, &retryError{err: err}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		var r Response
		if json.Unmarshal(data, &r) == nil && r.PartialSuccess != nil {
			if r.PartialSuccess.RejectedLogRecords > 0 {
				e.mu.Lock()
				e.complain("rejected", "OTLP: %s rejected %d records: %s", e.cfg.Endpoint, r.PartialSuccess.RejectedLogRecords, r.PartialSuccess.ErrorMessage)
				e.mu.Unlock()
			}
			return int64(r.PartialSuccess.RejectedLogRecords), nil
		}
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadGateway ||
		resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
		after := time.Duration(0)
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			after = time.Duration(s) * time.Second
		}
		return 0, &retryError{err: fmt.Errorf("%s", resp.Status), after: after}
	}
	msg := strings.TrimSpace(string(data))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return 0, fmt.Errorf("%s: %s", resp.Status, msg)
}
