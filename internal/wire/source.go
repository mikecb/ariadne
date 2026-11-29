// Package wire is the wire-level source: it loads the cgroup_skb programs,
// reads handshake bytes from the kernel and turns them into
// inventory.Handshake observations.
package wire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Options configures a Source.
type Options struct {
	// CgroupPath is the cgroup v2 directory to attach to. Empty means the
	// cgroup v2 mount point found in /proc/self/mountinfo.
	CgroupPath string
	// Idle is how long to wait for the rest of a handshake. Default 3s.
	Idle time.Duration
	// Resolve maps a process to a workload.
	Resolve func(pid int, comm string) inventory.Workload
}

// Stats are kernel-side counters.
type Stats struct {
	Packets      uint64 // TCP packets seen
	TrackedFlows uint64 // socket directions that started like TLS or SSH
	Events       uint64 // events sent to userspace
	Drops        uint64 // events lost because the ring buffer was full
}

// Source is an attached wire source.
type Source struct {
	objs   wireObjects
	links  []link.Link
	reader *ringbuf.Reader
	opts   Options
	tap    func(Event) // test hook: sees every decoded event
	// Cgroup is the directory the programs are attached to.
	Cgroup string
}

// FindCgroup2 returns the first cgroup v2 mount point.
func FindCgroup2() (string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// "... mountpoint opts - fstype source superopts"
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		if !ok || !strings.HasPrefix(post, "cgroup2 ") {
			continue
		}
		if f := strings.Fields(pre); len(f) >= 5 {
			return f[4], nil
		}
	}
	return "", errors.New("no cgroup v2 mount found")
}

// Open loads and attaches the programs.
func Open(opts Options) (*Source, error) {
	if opts.Idle == 0 {
		opts.Idle = 3 * time.Second
	}
	if opts.Resolve == nil {
		opts.Resolve = func(pid int, comm string) inventory.Workload {
			return inventory.Workload{PID: pid, Comm: comm}
		}
	}
	if opts.CgroupPath == "" {
		p, err := FindCgroup2()
		if err != nil {
			return nil, err
		}
		opts.CgroupPath = p
	}
	// Needed on kernels before 5.11; harmless afterwards.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}
	s := &Source{opts: opts, Cgroup: opts.CgroupPath}
	if err := loadWireObjects(&s.objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF programs: %w", err)
	}
	for _, a := range []struct {
		t ebpf.AttachType
		p *ebpf.Program
	}{{ebpf.AttachCGroupInetIngress, s.objs.WireIngress}, {ebpf.AttachCGroupInetEgress, s.objs.WireEgress}} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: opts.CgroupPath, Attach: a.t, Program: a.p})
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("attach to cgroup %s: %w", opts.CgroupPath, err)
		}
		s.links = append(s.links, l)
	}
	rd, err := ringbuf.NewReader(s.objs.Events)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.reader = rd
	return s, nil
}

// Close detaches the programs and releases all kernel resources.
func (s *Source) Close() {
	if s.reader != nil {
		s.reader.Close()
	}
	for _, l := range s.links {
		l.Close()
	}
	s.objs.Close()
}

// Stats reads the kernel-side counters.
func (s *Source) Stats() (Stats, error) {
	var out [4]uint64
	for i := range out {
		var perCPU []uint64
		if err := s.objs.Stats.Lookup(uint32(i), &perCPU); err != nil {
			return Stats{}, err
		}
		for _, v := range perCPU {
			out[i] += v
		}
	}
	return Stats{out[0], out[1], out[2], out[3]}, nil
}

// Run delivers handshakes to emit until ctx is cancelled, then reports
// whatever is still in flight. emit is called from a single goroutine.
func (s *Source) Run(ctx context.Context, emit func(inventory.Handshake)) error {
	tr := &Tracker{Resolve: s.opts.Resolve, Emit: emit, Idle: s.opts.Idle}
	lastSweep := time.Now()
	for {
		// Wake up regularly to sweep idle sockets and notice cancellation.
		s.reader.SetDeadline(time.Now().Add(250 * time.Millisecond))
		rec, err := s.reader.Read()
		now := time.Now()
		switch {
		case err == nil:
			if e, ok := decode(rec.RawSample); ok {
				if s.tap != nil {
					s.tap(e)
				}
				tr.Handle(e, now)
			}
		case errors.Is(err, os.ErrDeadlineExceeded):
			if ctx.Err() != nil {
				tr.Sweep(now, true)
				return nil
			}
		case errors.Is(err, ringbuf.ErrClosed):
			tr.Sweep(now, true)
			return nil
		default:
			return err
		}
		if now.Sub(lastSweep) >= 500*time.Millisecond {
			tr.Sweep(now, false)
			lastSweep = now
		}
	}
}

var hdrSize = int(unsafe.Sizeof(wireEventHdr{}))

func decode(raw []byte) (Event, bool) {
	var h wireEventHdr
	if len(raw) < hdrSize || binary.Read(bytes.NewReader(raw[:hdrSize]), binary.NativeEndian, &h) != nil {
		return Event{}, false
	}
	if int(h.DataLen) > len(raw)-hdrSize {
		return Event{}, false
	}
	comm := make([]byte, 0, len(h.Comm))
	for _, c := range h.Comm {
		if c == 0 {
			break
		}
		comm = append(comm, byte(c))
	}
	e := Event{
		Cookie: h.Cookie, MonoNS: h.TsNs, PID: int(h.PidTgid >> 32), Comm: string(comm),
		Seq: h.Seq, Dir: h.Dir, Proto: h.Proto, Flags: h.Flags,
		Src: addrPort(h.Family, h.Saddr, h.Sport), Dst: addrPort(h.Family, h.Daddr, h.Dport),
		Data: append([]byte(nil), raw[hdrSize:hdrSize+int(h.DataLen)]...),
	}
	return e, true
}

func addrPort(family uint8, a [16]uint8, port uint16) netip.AddrPort {
	if family == 4 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(a[:4])), port)
	}
	return netip.AddrPortFrom(netip.AddrFrom16(a), port)
}
