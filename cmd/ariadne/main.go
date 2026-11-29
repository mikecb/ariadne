// Command ariadne observes the cryptography actually used on a Linux host.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mikecb/ariadne/internal/attribution"
	"github.com/mikecb/ariadne/internal/export"
	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/wire"
)

const usage = `ariadne observes the cryptography actually used on this host.

Usage:
  ariadne run [flags] [-- command [args...]]   capture until interrupted, for a duration,
                                               or while a command runs
  ariadne report FILE.jsonl                    summarise a capture written by "run --jsonl"

Run "ariadne run -h" for flags. Capturing needs root (or CAP_BPF, CAP_PERFMON
and CAP_NET_ADMIN) and a cgroup v2 mount.
`

// v1 sources not built yet, stated on every report so the inventory is not
// mistaken for complete.
var coverageGaps = []string{
	"cryptography outside TLS and SSH handshakes (library calls, kernel crypto, files at rest)",
	"TLS 1.3 certificate and signature algorithms (encrypted on the wire)",
	"QUIC, STARTTLS-style upgrades, and connections established before the capture started",
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ariadne:", err)
		os.Exit(1)
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	duration := fs.Duration("duration", 0, "stop after this long (default: until interrupted or the command exits)")
	jsonl := fs.String("jsonl", "", "write one JSON object per handshake to this file (\"-\" for stdout)")
	peers := fs.String("peers", inventory.PeersHashed, "remote addresses: full, hashed or none")
	stateDir := fs.String("state-dir", "/var/lib/ariadne", "directory for the address-hashing salt")
	cgroup := fs.String("cgroup", "", "cgroup v2 directory to attach to (default: the cgroup v2 mount)")
	idle := fs.Duration("idle", 3*time.Second, "how long to wait for the rest of a handshake")
	quiet := fs.Bool("quiet", false, "do not print the summary table")
	fs.Parse(args)

	red, err := inventory.NewRedactor(*peers, nil)
	if err != nil {
		return err
	}
	if red.Mode == inventory.PeersHashed {
		red.Salt = loadSalt(*stateDir)
	}

	var out *export.JSONL
	table := io.Writer(os.Stdout)
	switch *jsonl {
	case "":
	case "-":
		out, table = export.NewJSONL(os.Stdout), os.Stderr
	default:
		f, err := os.OpenFile(*jsonl, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		out = export.NewJSONL(f)
	}

	var res attribution.Resolver
	src, err := wire.Open(wire.Options{CgroupPath: *cgroup, Idle: *idle, Resolve: res.Lookup})
	if err != nil {
		return err
	}
	defer src.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	var cmdErr error
	if fs.NArg() > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		cmd := exec.CommandContext(ctx, fs.Arg(0), fs.Args()[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
		go func() {
			cmdErr = cmd.Run()
			// Give the kernel a moment to deliver the last handshake.
			time.Sleep(300 * time.Millisecond)
			cancel()
		}()
	}

	start := time.Now()
	fmt.Fprintf(os.Stderr, "ariadne: capturing TLS and SSH handshakes (cgroup %s)\n", src.Cgroup)
	var agg inventory.Aggregator
	var n int
	var writeErr error
	err = src.Run(ctx, func(h inventory.Handshake) {
		red.Apply(&h)
		agg.Add(h)
		n++
		if out != nil && writeErr == nil {
			writeErr = out.Write(h)
		}
	})
	if err != nil {
		return err
	}
	if writeErr != nil {
		return fmt.Errorf("write %s: %w", *jsonl, writeErr)
	}
	st, statErr := src.Stats()
	if !*quiet {
		gaps := coverageGaps
		if statErr == nil && st.Drops > 0 {
			gaps = append([]string{fmt.Sprintf("%d kernel events were dropped (ring buffer full); some handshakes are missing or partial", st.Drops)}, gaps...)
		}
		window := fmt.Sprintf("%s starting %s", time.Since(start).Round(time.Second), start.Format(time.RFC3339))
		if err := export.Table(table, agg.Usages(), export.Summary{Handshakes: n, Window: window, Gaps: gaps}); err != nil {
			return err
		}
	}
	var exit *exec.ExitError
	if cmdErr != nil && !errors.As(cmdErr, &exit) && ctx.Err() == nil {
		return fmt.Errorf("command: %w", cmdErr)
	}
	return nil
}

func cmdReport(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ariadne report FILE.jsonl")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	var agg inventory.Aggregator
	var n int
	var first, last time.Time
	skipped, err := export.ReadJSONL(f, func(h inventory.Handshake) {
		agg.Add(h)
		n++
		if first.IsZero() || h.Time.Before(first) {
			first = h.Time
		}
		if h.Time.After(last) {
			last = h.Time
		}
	})
	if err != nil {
		return err
	}
	s := export.Summary{Handshakes: n, Gaps: coverageGaps}
	if n > 0 {
		s.Window = fmt.Sprintf("%s to %s", first.Format(time.RFC3339), last.Format(time.RFC3339))
	}
	if skipped > 0 {
		s.Gaps = append([]string{fmt.Sprintf("%d unreadable lines in %s were skipped", skipped, args[0])}, s.Gaps...)
	}
	return export.Table(os.Stdout, agg.Usages(), s)
}

// loadSalt returns a persistent random salt so hashed addresses stay
// comparable across runs. If the state directory is not writable the salt
// lasts for this run only.
func loadSalt(dir string) []byte {
	path := filepath.Join(dir, "salt")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 16 {
		return b
	}
	salt := make([]byte, 32)
	rand.Read(salt)
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(path, salt, 0o600) != nil {
		fmt.Fprintf(os.Stderr, "ariadne: cannot store salt in %s; hashed addresses will not match other runs\n", dir)
	}
	return salt
}
