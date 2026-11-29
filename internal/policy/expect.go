package policy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Expectation is a claim about a share of observations, for verifying that a
// change took effect:
//
//	kex_quantum=pq-hybrid >= 99% where kind=handshake,workload=nginx.service
//
// The share is the weight of facts meeting the conditions on the left, out
// of the facts selected by the "where" clause.
type Expectation struct {
	Source string
	want   []cond
	where  []cond
	op     string
	pct    float64
}

type cond struct {
	field, pattern string
	negate         bool
}

func (c cond) match(f Fact) bool {
	return glob(c.pattern, f.Fields[c.field]) != c.negate
}

var expectRe = regexp.MustCompile(`^(.+?)\s*(>=|<=|==)\s*([0-9.]+)\s*%(?:\s+where\s+(.+))?$`)

// ParseExpectation parses the form shown on Expectation.
func ParseExpectation(s string) (*Expectation, error) {
	m := expectRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return nil, fmt.Errorf("bad expectation %q: want 'FIELD=VALUE[,...] >= N%% [where FIELD=VALUE[,...]]'", s)
	}
	pct, err := strconv.ParseFloat(m[3], 64)
	if err != nil || pct < 0 || pct > 100 {
		return nil, fmt.Errorf("bad expectation %q: percentage must be between 0 and 100", s)
	}
	e := &Expectation{Source: s, op: m[2], pct: pct}
	if e.want, err = parseConds(m[1]); err != nil {
		return nil, fmt.Errorf("bad expectation %q: %w", s, err)
	}
	if m[4] != "" {
		if e.where, err = parseConds(m[4]); err != nil {
			return nil, fmt.Errorf("bad expectation %q: %w", s, err)
		}
	}
	return e, nil
}

func parseConds(s string) ([]cond, error) {
	var out []cond
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		var c cond
		if f, v, ok := strings.Cut(part, "!="); ok {
			c = cond{strings.TrimSpace(f), strings.TrimSpace(v), true}
		} else if f, v, ok := strings.Cut(part, "="); ok {
			c = cond{strings.TrimSpace(f), strings.TrimSpace(v), false}
		} else {
			return nil, fmt.Errorf("condition %q is not FIELD=VALUE or FIELD!=VALUE", part)
		}
		if c.field == "" {
			return nil, fmt.Errorf("condition %q has no field", part)
		}
		out = append(out, c)
	}
	return out, nil
}

// Outcome is the result of checking an expectation.
type Outcome struct {
	Expectation *Expectation
	OK          bool
	Selected    uint64  // weight selected by the where clause
	Meeting     uint64  // of those, weight meeting the conditions
	Percent     float64 // Meeting / Selected, 0 when nothing was selected
	// Residual lists what was selected but did not meet the conditions.
	Residual []Subject
}

// Check evaluates the expectation. With nothing selected it fails: an
// expectation that cannot be checked has not been met.
func (e *Expectation) Check(facts []Fact) Outcome {
	o := Outcome{Expectation: e}
	rest := map[string]uint64{}
next:
	for _, f := range facts {
		for _, c := range e.where {
			if !c.match(f) {
				continue next
			}
		}
		o.Selected += f.Weight
		for _, c := range e.want {
			if !c.match(f) {
				rest[f.Subject+" ("+c.field+"="+f.Fields[c.field]+")"] += f.Weight
				continue next
			}
		}
		o.Meeting += f.Weight
	}
	o.Residual = rank(rest)
	if o.Selected == 0 {
		return o
	}
	o.Percent = 100 * float64(o.Meeting) / float64(o.Selected)
	switch e.op {
	case ">=":
		o.OK = o.Percent >= e.pct
	case "<=":
		o.OK = o.Percent <= e.pct
	case "==":
		o.OK = o.Percent == e.pct
	}
	return o
}
