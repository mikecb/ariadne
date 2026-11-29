// Command symprobe is an M0 spike tool: it attaches uprobes to a list of
// symbols in one or more ELF files, runs a command, and reports which symbols
// fired, how often, and what a chosen argument contained.
//
// Probe spec: sym[:kind[:arg]] where kind is one of
//
//	none   count only (default)
//	str    read argument <arg> as a C string
//	int    read a 32-bit int at the address in argument <arg>
//	val    record argument <arg> itself as a 32-bit int
//	hs     handshake bracket: marks the thread until the function returns
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf/headers -I/usr/include/x86_64-linux-gnu -D__TARGET_ARCH_x86" symprobe symprobe.bpf.c

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

type probe struct {
	sym  string
	kind uint64
	arg  uint64
}

var kinds = map[string]uint64{"none": 0, "str": 1, "int": 2, "hs": 3, "val": 4}

func parseProbes(s string) ([]probe, error) {
	var out []probe
	var fields []string
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields = append(fields, strings.Fields(strings.ReplaceAll(line, ",", " "))...)
	}
	for _, f := range fields {
		parts := strings.Split(f, ":")
		p := probe{sym: parts[0]}
		if len(parts) > 1 {
			k, ok := kinds[parts[1]]
			if !ok {
				return nil, fmt.Errorf("bad kind in %q", f)
			}
			p.kind = k
		}
		if len(parts) > 2 {
			a, err := strconv.ParseUint(parts[2], 10, 8)
			if err != nil {
				return nil, fmt.Errorf("bad arg in %q", f)
			}
			p.arg = a
		}
		out = append(out, p)
	}
	return out, nil
}

func main() {
	var libs multi
	flag.Var(&libs, "lib", "ELF file to probe (repeatable)")
	spec := flag.String("probes", "", "probe specs, space or comma separated")
	specFile := flag.String("probes-file", "", "file containing probe specs")
	allRet := flag.Bool("ret", false, "also attach a uretprobe to every symbol")
	noEntry := flag.Bool("no-attach", false, "load but attach nothing (baseline)")
	flag.Parse()
	if len(libs) == 0 || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: symprobe -lib FILE [-lib FILE] -probes SPEC -- command [args]")
		os.Exit(2)
	}
	if *specFile != "" {
		b, err := os.ReadFile(*specFile)
		check(err)
		*spec += " " + string(b)
	}
	probes, err := parseProbes(*spec)
	check(err)
	check(rlimit.RemoveMemlock())

	var objs symprobeObjects
	check(loadSymprobeObjects(&objs, nil))
	defer objs.Close()

	// attached[i] lists the libraries in which symbol i was found.
	attached := make([][]string, len(probes))
	if !*noEntry {
		for _, lib := range libs {
			ex, err := link.OpenExecutable(lib)
			check(err)
			for i, p := range probes {
				cookie := uint64(i) | p.kind<<16 | p.arg<<24
				l, err := ex.Uprobe(p.sym, objs.OnEntry, &link.UprobeOptions{Cookie: cookie})
				if err != nil {
					// Missing, or present only as an import from another library.
					if errors.Is(err, link.ErrNoSymbol) || errors.Is(err, ebpf.ErrNotSupported) {
						continue
					}
					check(fmt.Errorf("%s in %s: %w", p.sym, lib, err))
				}
				defer l.Close()
				attached[i] = append(attached[i], shortLib(lib))
				if *allRet || p.kind == kinds["hs"] {
					r, err := ex.Uretprobe(p.sym, objs.OnReturn, &link.UprobeOptions{Cookie: cookie})
					check(err)
					defer r.Close()
				}
			}
		}
	}

	cmd := exec.Command(flag.Arg(0), flag.Args()[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "command:", err)
	}

	valsBySym := map[uint32][]string{}
	var k symprobeValKey
	var n uint64
	it := objs.Vals.Iterate()
	for it.Next(&k, &n) {
		var v string
		if probes[k.Idx].kind == kinds["str"] {
			b := make([]byte, len(k.Str))
			for i, c := range k.Str {
				b[i] = byte(c)
			}
			v = string(bytes.TrimRight(b, "\x00"))
		} else {
			v = strconv.Itoa(int(k.Ival))
		}
		valsBySym[k.Idx] = append(valsBySym[k.Idx], fmt.Sprintf("%s×%d", v, n))
	}
	check(it.Err())

	fmt.Printf("%-34s %-10s %8s %8s %8s  %s\n", "SYMBOL", "FOUND_IN", "CALLS", "IN_HS", "RETURNS", "VALUES")
	for i, p := range probes {
		var c symprobeCount
		check(objs.Counts.Lookup(uint32(i), &c))
		found := strings.Join(attached[i], "+")
		if found == "" {
			found = "absent"
		}
		vs := valsBySym[uint32(i)]
		sort.Strings(vs)
		fmt.Printf("%-34s %-10s %8d %8d %8d  %s\n", p.sym, found, c.Calls, c.InHandshake, c.Returns, strings.Join(vs, " "))
	}
}

func shortLib(p string) string {
	b := p[strings.LastIndex(p, "/")+1:]
	if i := strings.Index(b, "."); i > 0 {
		b = b[:i]
	}
	return strings.TrimPrefix(b, "lib")
}

func check(err error) {
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) && len(ve.Log) > 12 {
			ve.Log = ve.Log[len(ve.Log)-12:]
			fmt.Fprintf(os.Stderr, "%+v\n", ve)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
