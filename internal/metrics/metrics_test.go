package metrics

import (
	"fmt"
	"strings"
	"testing"
)

func render(r *Registry) string {
	var b strings.Builder
	r.Write(&b)
	return b.String()
}

func TestRender(t *testing.T) {
	var r Registry
	c := r.Counter("handshakes_total", "Handshakes.", "workload", "kex")
	g := r.Gauge("users", "Users.")
	h := r.Histogram("latency_seconds", "Latency.", []float64{0.001, 0.01, 0.1}, "role")
	c.Add(1, "nginx", "x25519")
	c.Add(2, "nginx", "x25519")
	c.Add(1, `we"ird\name`, "p\n256")
	g.Set(7)
	for _, v := range []float64{0.0005, 0.001, 0.005, 0.5} {
		h.Observe(v, "client")
	}
	hooked := false
	r.OnScrape(func() { hooked = true })

	got := render(&r)
	for _, want := range []string{
		"# TYPE handshakes_total counter\n",
		`handshakes_total{workload="nginx",kex="x25519"} 3` + "\n",
		`handshakes_total{workload="we\"ird\\name",kex="p\n256"} 1` + "\n",
		"users 7\n",
		`latency_seconds_bucket{role="client",le="0.001"} 2` + "\n", // 0.001 is inclusive
		`latency_seconds_bucket{role="client",le="0.01"} 3` + "\n",
		`latency_seconds_bucket{role="client",le="0.1"} 3` + "\n",
		`latency_seconds_bucket{role="client",le="+Inf"} 4` + "\n",
		`latency_seconds_sum{role="client"} 0.5065` + "\n",
		`latency_seconds_count{role="client"} 4` + "\n",
		"ariadne_metrics_series_dropped_total 0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if !hooked {
		t.Error("scrape hook not called")
	}
	g.Reset()
	if strings.Contains(render(&r), "users 7") {
		t.Error("Reset did not clear the gauge")
	}
}

func TestSeriesLimit(t *testing.T) {
	var r Registry
	c := r.Counter("c_total", "C.", "id")
	for i := 0; i < MaxSeries+50; i++ {
		c.Add(1, fmt.Sprint(i))
	}
	c.Add(1, "0") // an existing series still updates
	got := render(&r)
	if n := strings.Count(got, "c_total{"); n != MaxSeries {
		t.Errorf("%d series, want %d", n, MaxSeries)
	}
	if !strings.Contains(got, "ariadne_metrics_series_dropped_total 50\n") || !strings.Contains(got, `c_total{id="0"} 2`) {
		t.Errorf("limit accounting wrong")
	}
}
