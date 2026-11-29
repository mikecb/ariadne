// Package export writes observations and usage records.
package export

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/mikecb/ariadne/internal/inventory"
)

// JSONL writes one handshake per line.
type JSONL struct {
	enc *json.Encoder
}

// NewJSONL returns a writer that emits one JSON object per line.
func NewJSONL(w io.Writer) *JSONL { return &JSONL{json.NewEncoder(w)} }

// Write emits one handshake.
func (j *JSONL) Write(h inventory.Handshake) error { return j.enc.Encode(h) }

// ReadJSONL feeds every handshake in r to fn. Lines that are not valid
// handshakes are counted and skipped.
func ReadJSONL(r io.Reader, fn func(inventory.Handshake)) (skipped int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var h inventory.Handshake
		if json.Unmarshal(sc.Bytes(), &h) != nil || h.Protocol == "" {
			skipped++
			continue
		}
		fn(h)
	}
	return skipped, sc.Err()
}

// Summary describes the capture a table was built from.
type Summary struct {
	Handshakes int
	Window     string // human-readable observation window
	Gaps       []string
}

// Table writes usage records as an aligned text table followed by totals.
func Table(w io.Writer, usages []inventory.Usage, s Summary) error {
	if len(usages) == 0 {
		fmt.Fprintln(w, "No TLS or SSH handshakes observed.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "WORKLOAD\tROLE\tENDPOINT\tPROTOCOL\tKEY EXCHANGE\tQUANTUM\tCIPHER\tAUTH\tCOUNT")
		var total, hybrid, vulnerable, unknown, partial int
		for _, u := range usages {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
				shorten(u.Workload), u.Role, u.Endpoint, proto(u), dash(u.Kex), u.KexQuantum, dash(u.Cipher), dash(u.Auth), u.Count)
			total += u.Count
			partial += u.Partial
			switch u.KexQuantum {
			case inventory.QuantumHybrid:
				hybrid += u.Count
			case inventory.QuantumVulnerable:
				vulnerable += u.Count
			default:
				unknown += u.Count
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintf(w, "\n%d handshakes: %d post-quantum hybrid, %d quantum-vulnerable, %d unknown key exchange",
			total, hybrid, vulnerable, unknown)
		if partial > 0 {
			fmt.Fprintf(w, "; %d partially observed", partial)
		}
		fmt.Fprintln(w)
	}
	if s.Window != "" {
		fmt.Fprintf(w, "Observation window: %s. Anything not listed was not observed in this window, which does not mean it is not used.\n", s.Window)
	}
	for _, g := range s.Gaps {
		fmt.Fprintln(w, "Not covered:", g)
	}
	return nil
}

// shorten keeps the last two components of a long executable path. The full
// path is always in the JSONL output.
func shorten(w string) string {
	if len(w) <= 40 || !strings.HasPrefix(w, "/") {
		return w
	}
	parts := strings.Split(w, "/")
	return ".../" + strings.Join(parts[len(parts)-2:], "/")
}

func proto(u inventory.Usage) string {
	switch {
	case u.Protocol == "ssh":
		return "SSH-" + u.Version
	case u.Version != "":
		return u.Version
	}
	return "TLS"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
