// Package metrics is a small Prometheus text-format exporter. It exists so
// the agent stays a single static binary with few dependencies; it supports
// only what Ariadne needs: counters, gauges and fixed-bucket histograms.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// MaxSeries bounds the label combinations kept per metric, so an unexpected
// label value explosion cannot exhaust memory or overwhelm the scraper.
const MaxSeries = 2000

// Registry holds metrics and renders them.
type Registry struct {
	mu      sync.Mutex
	metrics []*Metric
	dropped uint64
	// OnScrape callbacks run before each render, to refresh gauges.
	onScrape []func()
}

// Metric is a counter, gauge or histogram with a fixed label set.
type Metric struct {
	r       *Registry
	name    string
	help    string
	kind    string
	labels  []string
	buckets []float64
	series  map[string]*series
}

type series struct {
	values []string
	v      float64
	counts []uint64 // histogram: per-bucket, non-cumulative, plus +Inf
	sum    float64
	n      uint64
}

func (r *Registry) add(kind, name, help string, buckets []float64, labels []string) *Metric {
	m := &Metric{r: r, name: name, help: help, kind: kind, labels: labels, buckets: buckets, series: map[string]*series{}}
	r.mu.Lock()
	r.metrics = append(r.metrics, m)
	r.mu.Unlock()
	return m
}

// Counter registers a monotonically increasing metric.
func (r *Registry) Counter(name, help string, labels ...string) *Metric {
	return r.add("counter", name, help, nil, labels)
}

// Gauge registers a metric that can go up and down.
func (r *Registry) Gauge(name, help string, labels ...string) *Metric {
	return r.add("gauge", name, help, nil, labels)
}

// Histogram registers a histogram with the given upper bounds.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Metric {
	return r.add("histogram", name, help, buckets, labels)
}

// OnScrape registers a function to run before each scrape.
func (r *Registry) OnScrape(f func()) {
	r.mu.Lock()
	r.onScrape = append(r.onScrape, f)
	r.mu.Unlock()
}

func (m *Metric) get(values []string) *series {
	if len(values) != len(m.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", m.name, len(m.labels), len(values)))
	}
	key := strings.Join(values, "\x00")
	s := m.series[key]
	if s == nil {
		if len(m.series) >= MaxSeries {
			m.r.dropped++
			return nil
		}
		s = &series{values: append([]string(nil), values...)}
		if m.kind == "histogram" {
			s.counts = make([]uint64, len(m.buckets)+1)
		}
		m.series[key] = s
	}
	return s
}

// Add increases a counter or gauge.
func (m *Metric) Add(v float64, labelValues ...string) {
	m.r.mu.Lock()
	defer m.r.mu.Unlock()
	if s := m.get(labelValues); s != nil {
		s.v += v
	}
}

// Set sets a gauge, or a counter that mirrors an external cumulative value.
func (m *Metric) Set(v float64, labelValues ...string) {
	m.r.mu.Lock()
	defer m.r.mu.Unlock()
	if s := m.get(labelValues); s != nil {
		s.v = v
	}
}

// Reset removes all series, for gauges rebuilt from a fresh snapshot.
func (m *Metric) Reset() {
	m.r.mu.Lock()
	defer m.r.mu.Unlock()
	clear(m.series)
}

// Observe records one histogram observation.
func (m *Metric) Observe(v float64, labelValues ...string) {
	m.r.mu.Lock()
	defer m.r.mu.Unlock()
	s := m.get(labelValues)
	if s == nil {
		return
	}
	i := sort.SearchFloat64s(m.buckets, v) // first bucket with bound >= v
	s.counts[i]++
	s.sum += v
	s.n++
}

// Write renders all metrics in Prometheus text exposition format.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	hooks := append([]func(){}, r.onScrape...)
	r.mu.Unlock()
	for _, f := range hooks {
		f()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.metrics {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.kind)
		keys := make([]string, 0, len(m.series))
		for k := range m.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := m.series[k]
			if m.kind != "histogram" {
				fmt.Fprintf(w, "%s%s %s\n", m.name, labelString(m.labels, s.values, "", ""), num(s.v))
				continue
			}
			var cum uint64
			for i, b := range m.buckets {
				cum += s.counts[i]
				fmt.Fprintf(w, "%s_bucket%s %d\n", m.name, labelString(m.labels, s.values, "le", num(b)), cum)
			}
			fmt.Fprintf(w, "%s_bucket%s %d\n", m.name, labelString(m.labels, s.values, "le", "+Inf"), s.n)
			fmt.Fprintf(w, "%s_sum%s %s\n", m.name, labelString(m.labels, s.values, "", ""), num(s.sum))
			fmt.Fprintf(w, "%s_count%s %d\n", m.name, labelString(m.labels, s.values, "", ""), s.n)
		}
	}
	fmt.Fprintf(w, "# HELP ariadne_metrics_series_dropped_total Updates discarded because a metric reached its series limit.\n"+
		"# TYPE ariadne_metrics_series_dropped_total counter\nariadne_metrics_series_dropped_total %d\n", r.dropped)
}

// ServeHTTP serves the metrics.
func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	r.Write(w)
}

func num(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func labelString(names, values []string, extraName, extraValue string) string {
	var parts []string
	for i, n := range names {
		parts = append(parts, n+`="`+escaper.Replace(values[i])+`"`)
	}
	if extraName != "" {
		parts = append(parts, extraName+`="`+extraValue+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}
