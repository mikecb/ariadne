package otlp

import (
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Resource attribute names. The host and kernel use OpenTelemetry's
// semantic conventions; the rest are Ariadne's own.
const (
	AttrHost    = "host.name"
	AttrKernel  = "os.version"
	AttrRun     = "ariadne.run"
	AttrSources = "ariadne.sources"
)

// ResourceFromMeta describes an agent run as a resource.
func ResourceFromMeta(m inventory.Meta, version string) []KeyValue {
	attrs := []KeyValue{
		{Key: "service.name", Value: String("ariadne")},
		{Key: "service.version", Value: String(version)},
		{Key: AttrHost, Value: String(m.Host)},
		{Key: "os.type", Value: String("linux")},
		{Key: AttrRun, Value: String(m.Run)},
		{Key: AttrSources, Value: Strings(m.Sources)},
	}
	if m.Kernel != "" {
		attrs = append(attrs, KeyValue{Key: AttrKernel, Value: String(m.Kernel)})
	}
	return attrs
}

// MetaFromResource is the inverse of ResourceFromMeta, for a receiver that
// has records of a run without its meta record (lost, or in an earlier
// file). The time is when the receiver learnt of the run.
func MetaFromResource(attrs []KeyValue, now time.Time) inventory.Meta {
	return inventory.Meta{
		Time: now, Run: Attr(attrs, AttrRun), Host: Attr(attrs, AttrHost),
		Kernel: Attr(attrs, AttrKernel), Sources: AttrStrings(attrs, AttrSources),
	}
}
