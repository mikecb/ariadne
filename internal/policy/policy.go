// Package policy evaluates observations against rule profiles and checks
// expectations such as "99% of this service's handshakes are post-quantum".
package policy

import (
	"embed"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed profiles/*.yaml
var shipped embed.FS

// Severities, lowest first.
var severities = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank returns the position of a severity, or -1 if it is not one.
func SeverityRank(s string) int {
	for i, v := range severities {
		if v == s {
			return i
		}
	}
	return -1
}

// Profile is a named set of rules.
type Profile struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	// Basis says what the rules are derived from and how far to trust them.
	Basis string `yaml:"basis"`
	Rules []Rule `yaml:"rules"`
}

// Rule flags facts that match all of its conditions.
type Rule struct {
	ID       string `yaml:"id"`
	Title    string `yaml:"title"`
	Severity string `yaml:"severity"`
	// Deadline is an optional date (YYYY-MM-DD) by which the finding should
	// be resolved, taken from the guidance the profile implements.
	Deadline string `yaml:"deadline"`
	Advice   string `yaml:"advice"`
	// Match: every listed field must equal one of its patterns.
	Match map[string]Patterns `yaml:"match"`
	// Not: no listed field may equal any of its patterns.
	Not map[string]Patterns `yaml:"not"`
	// Below: every listed field must be present, numeric and below the value.
	Below map[string]float64 `yaml:"below"`
}

// Patterns is one pattern or a list. Patterns are case-insensitive and may
// use * and ? wildcards. An empty pattern matches a missing or empty field.
type Patterns []string

// UnmarshalYAML accepts a scalar or a sequence.
func (p *Patterns) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*p = Patterns{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*p = list
	return nil
}

func (p Patterns) match(value string) bool {
	for _, pat := range p {
		if glob(pat, value) {
			return true
		}
	}
	return false
}

// glob matches case-insensitively with * (any run of characters, including
// none) and ? (exactly one). Unlike path.Match, * crosses "/" so patterns
// work on executable paths, and no other character is special.
func glob(pattern, value string) bool {
	p, v := []rune(strings.ToLower(pattern)), []rune(strings.ToLower(value))
	pi, vi, star, mark := 0, 0, -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, vi
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// Matches reports whether a fact triggers the rule.
func (r *Rule) Matches(f Fact) bool {
	for field, pats := range r.Match {
		if !pats.match(f.Fields[field]) {
			return false
		}
	}
	for field, pats := range r.Not {
		if pats.match(f.Fields[field]) {
			return false
		}
	}
	for field, limit := range r.Below {
		v, err := strconv.ParseFloat(f.Fields[field], 64)
		if err != nil || v >= limit {
			return false
		}
	}
	return true
}

// Shipped lists the names of the built-in profiles.
func Shipped() []string {
	ents, _ := shipped.ReadDir("profiles")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".yaml"))
	}
	sort.Strings(out)
	return out
}

// Load reads a built-in profile by name, or a profile file by path.
func Load(nameOrPath string) (*Profile, error) {
	b, err := shipped.ReadFile("profiles/" + nameOrPath + ".yaml")
	if err != nil {
		b, err = os.ReadFile(nameOrPath)
		if err != nil {
			return nil, fmt.Errorf("no built-in profile %q (have %s) and no such file", nameOrPath, strings.Join(Shipped(), ", "))
		}
	}
	return Parse(b)
}

// Parse validates a profile. Unknown keys are errors, so a typo in a rule
// cannot silently turn it into one that matches everything.
func Parse(b []byte) (*Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if p.Name == "" || len(p.Rules) == 0 {
		return nil, fmt.Errorf("profile: needs a name and at least one rule")
	}
	known := map[string]bool{"kind": true}
	for _, fields := range FieldDocs {
		for _, f := range fields {
			known[f[0]] = true
		}
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		where := fmt.Sprintf("profile %s rule %d (%s)", p.Name, i+1, r.ID)
		switch {
		case r.ID == "" || r.Title == "":
			return nil, fmt.Errorf("%s: needs id and title", where)
		case seen[r.ID]:
			return nil, fmt.Errorf("%s: duplicate id", where)
		case SeverityRank(r.Severity) < 0:
			return nil, fmt.Errorf("%s: severity %q is not one of %s", where, r.Severity, strings.Join(severities, ", "))
		case len(r.Match)+len(r.Below) == 0:
			return nil, fmt.Errorf("%s: needs a match or below condition", where)
		}
		seen[r.ID] = true
		for _, m := range []map[string]Patterns{r.Match, r.Not} {
			for field := range m {
				if !known[field] {
					return nil, fmt.Errorf("%s: unknown field %q", where, field)
				}
			}
		}
		for field := range r.Below {
			if !known[field] {
				return nil, fmt.Errorf("%s: unknown field %q", where, field)
			}
		}
	}
	return &p, nil
}

// Finding is a rule that matched at least one fact.
type Finding struct {
	Profile string
	Rule    Rule
	Count   uint64 // total weight of matching facts
	// Subjects are the distinct things that matched, most frequent first.
	Subjects []Subject
}

// Subject is one distinct matching thing and how often it was seen.
type Subject struct {
	Name  string
	Count uint64
}

// Evaluator accumulates facts against profiles.
type Evaluator struct {
	profiles []*Profile
	hits     map[[2]string]map[string]uint64 // (profile, rule id) -> subject -> weight
	facts    []Fact
}

// NewEvaluator evaluates against the given profiles.
func NewEvaluator(profiles ...*Profile) *Evaluator {
	return &Evaluator{profiles: profiles, hits: map[[2]string]map[string]uint64{}}
}

// Add evaluates one fact. Facts are also kept for expectations.
func (e *Evaluator) Add(f Fact) {
	e.facts = append(e.facts, f)
	for _, p := range e.profiles {
		for i := range p.Rules {
			r := &p.Rules[i]
			if !r.Matches(f) {
				continue
			}
			k := [2]string{p.Name, r.ID}
			if e.hits[k] == nil {
				e.hits[k] = map[string]uint64{}
			}
			e.hits[k][f.Subject] += f.Weight
		}
	}
}

// Facts returns everything added so far.
func (e *Evaluator) Facts() []Fact { return e.facts }

// Findings returns the matched rules, most severe first.
func (e *Evaluator) Findings() []Finding {
	var out []Finding
	for _, p := range e.profiles {
		for _, r := range p.Rules {
			subj := e.hits[[2]string{p.Name, r.ID}]
			if len(subj) == 0 {
				continue
			}
			f := Finding{Profile: p.Name, Rule: r, Subjects: rank(subj)}
			for _, s := range f.Subjects {
				f.Count += s.Count
			}
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return SeverityRank(out[i].Rule.Severity) > SeverityRank(out[j].Rule.Severity)
	})
	return out
}

func rank(m map[string]uint64) []Subject {
	out := make([]Subject, 0, len(m))
	for n, c := range m {
		out = append(out, Subject{n, c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}
