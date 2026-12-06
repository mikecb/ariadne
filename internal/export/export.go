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
	"github.com/mikecb/ariadne/internal/policy"
)

// Record types in a JSONL capture.
const (
	TypeHandshake = "handshake"
	TypeKernel    = "kernel"
	TypeLibrary   = "library"
	TypeLibraryOp = "library-op"
	TypeMeta      = "meta"
)

// JSONL writes one record per line, each tagged with a "type".
type JSONL struct {
	enc *json.Encoder
}

// NewJSONL returns a writer that emits one JSON object per line.
func NewJSONL(w io.Writer) *JSONL { return &JSONL{json.NewEncoder(w)} }

// Handshake writes a handshake record.
func (j *JSONL) Handshake(h inventory.Handshake) error {
	return j.enc.Encode(struct {
		Type string `json:"type"`
		inventory.Handshake
	}{TypeHandshake, h})
}

// Kernel writes a kernel crypto record.
func (j *JSONL) Kernel(k inventory.KernelUse) error {
	return j.enc.Encode(struct {
		Type string `json:"type"`
		inventory.KernelUse
	}{TypeKernel, k})
}

// Library writes a loaded-library record.
func (j *JSONL) Library(l inventory.Library) error {
	return j.enc.Encode(struct {
		Type string `json:"type"`
		inventory.Library
	}{TypeLibrary, l})
}

// Meta writes the capture description.
func (j *JSONL) Meta(m inventory.Meta) error {
	return j.enc.Encode(struct {
		Type string `json:"type"`
		inventory.Meta
	}{TypeMeta, m})
}

// LibraryOp writes a library operation record.
func (j *JSONL) LibraryOp(o inventory.LibraryOp) error {
	return j.enc.Encode(struct {
		Type string `json:"type"`
		inventory.LibraryOp
	}{TypeLibraryOp, o})
}

// Handlers receive the records of a capture as it is read back.
type Handlers struct {
	Handshake func(inventory.Handshake)
	Kernel    func(inventory.KernelUse)
	Library   func(inventory.Library)
	LibraryOp func(inventory.LibraryOp)
	Meta      func(inventory.Meta)
}

// ReadJSONL feeds every record in r to the matching handler. Lines that
// cannot be understood are counted and skipped. Untyped lines with a
// protocol are handshakes, as written by the first release.
func ReadJSONL(r io.Reader, h Handlers) (skipped int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var head struct {
			Type     string `json:"type"`
			Protocol string `json:"protocol"`
		}
		line := sc.Bytes()
		if json.Unmarshal(line, &head) != nil {
			skipped++
			continue
		}
		var decErr error
		switch {
		case head.Type == TypeHandshake || (head.Type == "" && head.Protocol != ""):
			var v inventory.Handshake
			if decErr = json.Unmarshal(line, &v); decErr == nil && h.Handshake != nil {
				h.Handshake(v)
			}
		case head.Type == TypeKernel:
			var v inventory.KernelUse
			if decErr = json.Unmarshal(line, &v); decErr == nil && h.Kernel != nil {
				h.Kernel(v)
			}
		case head.Type == TypeLibrary:
			var v inventory.Library
			if decErr = json.Unmarshal(line, &v); decErr == nil && h.Library != nil {
				h.Library(v)
			}
		case head.Type == TypeLibraryOp:
			var v inventory.LibraryOp
			if decErr = json.Unmarshal(line, &v); decErr == nil && h.LibraryOp != nil {
				h.LibraryOp(v)
			}
		case head.Type == TypeMeta:
			var v inventory.Meta
			if decErr = json.Unmarshal(line, &v); decErr == nil && h.Meta != nil {
				h.Meta(v)
			}
		default:
			skipped++
		}
		if decErr != nil {
			skipped++
		}
	}
	return skipped, sc.Err()
}

// Report is everything a text report is built from.
type Report struct {
	Usages    []inventory.Usage
	Kernel    []inventory.KernelUse
	Libraries []inventory.Library
	// LibraryOps is nil when no workload was opted in to library probes.
	LibraryOps []inventory.LibraryOp
	ProbesOn   bool
	Window     string // human-readable observation window
	// Hosts names the hosts of a capture from more than one; with one it is
	// empty and the tables have no host column.
	Hosts []string
	// Gaps are things this capture could not see, stated on every report.
	Gaps []string
}

// Findings writes policy findings, most severe first, with the most frequent
// subjects under each.
func Findings(w io.Writer, findings []policy.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "No findings.")
		return
	}
	for _, f := range findings {
		r := f.Rule
		fmt.Fprintf(w, "[%s] %s (%s/%s): %d observed", strings.ToUpper(r.Severity), r.Title, f.Profile, r.ID, f.Count)
		if r.Deadline != "" {
			fmt.Fprintf(w, ", due %s", r.Deadline)
		}
		fmt.Fprintln(w)
		const show = 5
		for i, s := range f.Subjects {
			if i == show {
				fmt.Fprintf(w, "    ... and %d more\n", len(f.Subjects)-show)
				break
			}
			// A subject starts with the workload, which may be a long path.
			name := s.Name
			if wl, rest, ok := strings.Cut(name, " "); ok {
				name = shorten(wl) + " " + rest
			}
			fmt.Fprintf(w, "    %6d  %s\n", s.Count, name)
		}
		if r.Advice != "" {
			fmt.Fprintf(w, "    %s\n", r.Advice)
		}
	}
}

// Table writes the report as aligned text tables.
func Table(w io.Writer, r Report) error {
	fmt.Fprintln(w, "HANDSHAKES (TLS, QUIC, SSH, IKE)")
	if len(r.Usages) == 0 {
		fmt.Fprintln(w, "None observed.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "WORKLOAD\tROLE\tENDPOINT\tPROTOCOL\tKEY EXCHANGE\tQUANTUM\tCIPHER\tAUTH\tCOUNT")
		var total, pq, hybrid, psk, vulnerable, unknown, partial int
		for _, u := range r.Usages {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
				shorten(u.Workload), u.Role, u.Endpoint, proto(u), dash(u.Kex), u.KexQuantum, dash(u.Cipher), dash(u.Auth), u.Count)
			total += u.Count
			partial += u.Partial
			switch u.KexQuantum {
			case inventory.QuantumPQ:
				pq += u.Count
			case inventory.QuantumHybrid:
				hybrid += u.Count
			case inventory.QuantumPSK:
				psk += u.Count
			case inventory.QuantumVulnerable:
				vulnerable += u.Count
			default:
				unknown += u.Count
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintf(w, "%d handshakes: %d post-quantum hybrid, %d quantum-vulnerable, %d unknown key exchange",
			total, hybrid, vulnerable, unknown)
		if pq > 0 {
			fmt.Fprintf(w, ", %d post-quantum only", pq)
		}
		if psk > 0 {
			fmt.Fprintf(w, ", %d protected by a post-quantum pre-shared key", psk)
		}
		if partial > 0 {
			fmt.Fprintf(w, "; %d partially observed", partial)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintln(w, "\nKERNEL CRYPTO")
	var fips string
	var kernel []inventory.KernelUse
	for _, k := range r.Kernel {
		if k.Subsystem == "fips-mode" {
			fips = k.Object
			continue
		}
		kernel = append(kernel, k)
	}
	if len(kernel) == 0 {
		fmt.Fprintln(w, "Nothing in use was found.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, hostCol(r, "HOST\t")+"SUBSYSTEM\tOBJECT\tALGORITHMS\tTASK\tUSERS\tNOTE")
		for _, k := range kernel {
			users := "-"
			if k.Count > 0 {
				users = fmt.Sprint(k.Count)
			}
			fmt.Fprintf(tw, "%s%s\t%s\t%s\t%s\t%s\t%s\n", hostCol(r, dash(k.Host)+"\t"), k.Subsystem, dash(k.Object), algs(k.Algorithms), dash(k.Comm), users, k.Note)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if fips != "" && len(r.Hosts) == 0 {
		fmt.Fprintf(w, "Kernel FIPS mode: %s\n", fips)
	}
	if len(r.Hosts) > 0 {
		for _, k := range r.Kernel {
			if k.Subsystem == "fips-mode" {
				fmt.Fprintf(w, "Kernel FIPS mode on %s: %s\n", dash(k.Host), k.Object)
			}
		}
	}

	if r.ProbesOn || len(r.LibraryOps) > 0 {
		fmt.Fprintln(w, "\nCRYPTO LIBRARIES LOADED (calls inside them are under LIBRARY OPERATIONS, for probed workloads)")
	} else {
		fmt.Fprintln(w, "\nCRYPTO LIBRARIES LOADED (calls inside them are not observed)")
	}
	if len(r.Libraries) == 0 {
		fmt.Fprintln(w, "None found.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, hostCol(r, "HOST\t")+"WORKLOAD\tPROCESSES\tLIBRARIES")
		for _, l := range r.Libraries {
			fmt.Fprintf(tw, "%s%s\t%d\t%s\n", hostCol(r, dash(l.Workload.Host)+"\t"), shorten(l.Workload.Name()), l.Processes, strings.Join(l.Libraries, ", "))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	if r.ProbesOn || len(r.LibraryOps) > 0 {
		fmt.Fprintln(w, "\nLIBRARY OPERATIONS (probed workloads only)")
		if len(r.LibraryOps) == 0 {
			fmt.Fprintln(w, "None observed.")
		} else {
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "WORKLOAD\tLIBRARY\tOPERATION\tALGORITHM\tQUANTUM\tCOUNT\tMEAN\tP50\tP99\tPROBE COST")
			unreliable, requests, sampled, timed := false, false, false, false
			for _, o := range r.LibraryOps {
				if o.Untimed {
					// Counted, not timed: Go programs, JVMs, and symmetric
					// setup.
					lib, count := o.Library+" "+o.Layout, fmt.Sprint(o.Count)
					if o.Provider != "" {
						lib += " (" + o.Provider + ")"
					}
					if o.Requests {
						count, requests = count+"+", true
					}
					if o.Sampled {
						count, sampled = count+"~", true
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t-\t-\t-\t-\n", shorten(o.Workload.Name()), lib,
						o.Op, o.Algorithm, dash(o.Quantum), count)
					continue
				}
				timed = true
				mark := ""
				if !o.LatencyReliable {
					mark, unreliable = "*", true
				}
				fmt.Fprintf(tw, "%s\t%s %s\t%s\t%s\t%s\t%d\t%s%s\t<%s\t<%s\t~%s\n", shorten(o.Workload.Name()), o.Library, o.Layout,
					o.Op, o.Algorithm, dash(o.Quantum), o.Count, micros(o.MeanMicros), mark, micros(o.P50Micros), micros(o.P99Micros), micros(o.ProbeOverheadMicros))
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if timed {
				fmt.Fprintln(w, "Latencies include the probe cost shown (an estimate); do not compare them with unprobed figures.")
			}
			if requests {
				fmt.Fprintln(w, "+ how often the JVM asked for the algorithm. It may have used it more often than that.")
			}
			if sampled {
				fmt.Fprintln(w, "~ seen in short sampling windows: the algorithm is in use, but this is not how often.")
			}
			if unreliable {
				fmt.Fprintln(w, "* the operation is not much slower than the probe itself, so this figure mostly measures the probe.")
			}
		}
	}

	fmt.Fprintln(w)
	if len(r.Hosts) > 0 {
		fmt.Fprintf(w, "Hosts: %d (%s). Handshakes and library operations are totals over them.\n", len(r.Hosts), strings.Join(r.Hosts, ", "))
	}
	if r.Window != "" {
		fmt.Fprintf(w, "Observation window: %s. Anything not listed was not observed in this window, which does not mean it is not used.\n", r.Window)
	}
	for _, g := range r.Gaps {
		fmt.Fprintln(w, "Not covered:", g)
	}
	return nil
}

// hostCol returns s when the report covers several hosts, and "" otherwise.
func hostCol(r Report, s string) string {
	if len(r.Hosts) == 0 {
		return ""
	}
	return s
}

func micros(us float64) string {
	if us >= 1000 {
		return fmt.Sprintf("%.1fms", us/1000)
	}
	return fmt.Sprintf("%.0fµs", us)
}

func algs(as []inventory.KernelAlg) string {
	if len(as) == 0 {
		return "-"
	}
	parts := make([]string, len(as))
	for i, a := range as {
		parts[i] = a.Use + " " + a.Name
		if a.KeyBits > 0 {
			parts[i] += fmt.Sprintf(" (%d-bit key)", a.KeyBits)
		}
		if a.Quantum != "" {
			parts[i] += " [" + a.Quantum + "]"
		}
	}
	return strings.Join(parts, "; ")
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
	case u.Protocol == "quic":
		return "QUIC"
	case u.Protocol == "ike":
		return u.Version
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
