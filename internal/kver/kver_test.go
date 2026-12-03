package kver

import (
	"errors"
	"strings"
	"testing"
)

func TestExplain(t *testing.T) {
	cause := errors.New("map create: invalid argument")
	defer func(f func() string) { release = f }(release)
	for rel, old := range map[string]bool{
		"5.4.0-216-generic": true, "5.14.21": true, "5.15.0-204-generic": false,
		"6.18.44-fc": false, "": false, "unparseable": false,
	} {
		release = func() string { return rel }
		err := Explain(cause, "OpenSSL probes", 5, 15)
		if !errors.Is(err, cause) {
			t.Errorf("%q: cause lost", rel)
		}
		if got := strings.Contains(err.Error(), "OpenSSL probes: Linux 5.15 or later is needed, and this is "+rel); got != old {
			t.Errorf("%q: %v", rel, err)
		}
	}
	if Explain(nil, "x", 5, 8) != nil {
		t.Error("nil error explained")
	}
}
