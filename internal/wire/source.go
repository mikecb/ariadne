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
	"math"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mikecb/ariadne/internal/inventory"
	"github.com/mikecb/ariadne/internal/kver"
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
	// ForceHookAttribution uses the connect and accept hooks even where the
	// kernel supports the direct method. For tests.
	ForceHookAttribution bool
	// UpgradePackets is how many packets of a connection that began as
	// something else are checked, in each direction, for TLS starting
	// late (STARTTLS and the like). 0 means the default, 64; negative
	// means every packet for as long as the connection lasts.
	UpgradePackets int
}

// How a socket's owning process is determined.
const (
	// AttributionPacket asks for the running task while handling the socket's
	// outgoing packets. Needs a kernel of about 6.10 or later.
	AttributionPacket = "packet"
	// AttributionHooks records the task at connect and accept time.
	AttributionHooks = "connect-accept"
	// AttributionClientOnly means only the connect hook attached: accepted
	// (server-side) connections have no process.
	AttributionClientOnly = "connect-only"
	// AttributionNone means no method is available on this kernel.
	AttributionNone = "none"
)

// Stats are kernel-side counters.
type Stats struct {
	Packets      uint64 // TCP packets seen
	TrackedFlows uint64 // socket directions that started like TLS or SSH
	Events       uint64 // events sent to userspace
	Drops        uint64 // events lost because the ring buffer was full
}

// Source is an attached wire source.
type Source struct {
	coll  *ebpf.Collection
	extra []*ebpf.Collection
	// ownersSpec describes the map the fallback programs share with the
	// capture programs.
	ownersSpec *ebpf.MapSpec
	links      []link.Link
	reader     *ringbuf.Reader
	opts       Options
	tap        func(Event) // test hook: sees every decoded event
	// Cgroup is the directory the programs are attached to.
	Cgroup string
	// Attribution is one of the Attribution constants.
	Attribution string
	// UDPAttribution reports whether unconnected UDP sockets (QUIC servers,
	// IKE daemons) can be attributed. Always true with the direct method.
	UDPAttribution bool
}

// fallbackProgs are loaded separately, and only where they are needed.
var fallbackProgs = []string{"own_connect4", "own_connect6", "own_sendmsg4", "own_sendmsg6", "own_accept4", "own_accept2"}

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
	s := &Source{opts: opts, Cgroup: opts.CgroupPath, Attribution: AttributionPacket, UDPAttribution: true}
	spec, err := loadWire()
	if err != nil {
		return nil, fmt.Errorf("load BPF programs: %w", err)
	}
	direct := !opts.ForceHookAttribution && features.HaveProgramHelper(ebpf.CGroupSKB, asm.FnGetCurrentPidTgid) == nil
	if err := spec.Variables["have_skb_current"].Set(boolU32(direct)); err != nil {
		return nil, fmt.Errorf("load BPF programs: %w", err)
	}
	if n := opts.UpgradePackets; n != 0 {
		watch := uint32(math.MaxUint32)
		if n > 0 && int64(n) < math.MaxUint32 {
			watch = uint32(n)
		}
		if err := spec.Variables["watch_packets"].Set(watch); err != nil {
			return nil, fmt.Errorf("load BPF programs: %w", err)
		}
	}
	fallback := map[string]*ebpf.ProgramSpec{}
	for _, name := range fallbackProgs {
		fallback[name] = spec.Programs[name]
		delete(spec.Programs, name)
	}
	s.ownersSpec = spec.Maps["owners"].Copy()
	if s.coll, err = ebpf.NewCollection(spec); err != nil {
		// 5.8 brought the ring buffer the capture program reports through.
		return nil, kver.Explain(fmt.Errorf("load BPF programs: %w", err), "handshake capture", 5, 8)
	}
	for _, a := range []struct {
		t    ebpf.AttachType
		prog string
	}{{ebpf.AttachCGroupInetIngress, "wire_ingress"}, {ebpf.AttachCGroupInetEgress, "wire_egress"}} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: opts.CgroupPath, Attach: a.t, Program: s.coll.Programs[a.prog]})
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("attach to cgroup %s: %w", opts.CgroupPath, err)
		}
		s.links = append(s.links, l)
	}
	if !direct {
		s.attachFallback(fallback)
	}
	rd, err := ringbuf.NewReader(s.coll.Maps["events"])
	if err != nil {
		s.Close()
		return nil, err
	}
	s.reader = rd
	return s, nil
}

func boolU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// loadFallback loads one fallback program against the shared owners map.
func (s *Source) loadFallback(ps *ebpf.ProgramSpec) (*ebpf.Program, error) {
	spec := &ebpf.CollectionSpec{
		Maps:     map[string]*ebpf.MapSpec{"owners": s.ownersSpec.Copy()},
		Programs: map[string]*ebpf.ProgramSpec{ps.Name: ps},
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{"owners": s.coll.Maps["owners"]},
	})
	if err != nil {
		return nil, err
	}
	s.extra = append(s.extra, coll)
	return coll.Programs[ps.Name], nil
}

// attachFallback attaches whatever part of connect/accept attribution this
// kernel allows, and records how far it got. Failing here never fails the
// source: handshakes are still captured, just without a process.
func (s *Source) attachFallback(progs map[string]*ebpf.ProgramSpec) {
	s.Attribution, s.UDPAttribution = AttributionNone, false
	senders := 0
	for name, at := range map[string]ebpf.AttachType{"own_sendmsg4": ebpf.AttachCGroupUDP4Sendmsg, "own_sendmsg6": ebpf.AttachCGroupUDP6Sendmsg} {
		p, err := s.loadFallback(progs[name])
		if err != nil {
			continue
		}
		l, err := link.AttachCgroup(link.CgroupOptions{Path: s.Cgroup, Attach: at, Program: p})
		if err != nil {
			continue
		}
		s.links = append(s.links, l)
		senders++
	}
	s.UDPAttribution = senders == 2
	connected := 0
	for name, at := range map[string]ebpf.AttachType{"own_connect4": ebpf.AttachCGroupInet4Connect, "own_connect6": ebpf.AttachCGroupInet6Connect} {
		p, err := s.loadFallback(progs[name])
		if err != nil {
			continue
		}
		l, err := link.AttachCgroup(link.CgroupOptions{Path: s.Cgroup, Attach: at, Program: p})
		if err != nil {
			continue
		}
		s.links = append(s.links, l)
		connected++
	}
	if connected == 0 {
		return
	}
	s.Attribution = AttributionClientOnly
	// The accept hook has one program per kernel function signature; the
	// verifier rejects the one that does not fit.
	for _, name := range []string{"own_accept4", "own_accept2"} {
		p, err := s.loadFallback(progs[name])
		if err != nil {
			continue
		}
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			continue
		}
		s.links = append(s.links, l)
		s.Attribution = AttributionHooks
		return
	}
}

// Close detaches the programs and releases all kernel resources.
func (s *Source) Close() {
	if s.reader != nil {
		s.reader.Close()
	}
	for _, l := range s.links {
		l.Close()
	}
	for _, c := range s.extra {
		c.Close()
	}
	if s.coll != nil {
		s.coll.Close()
	}
}

// Stats reads the kernel-side counters.
func (s *Source) Stats() (Stats, error) {
	var out [4]uint64
	for i := range out {
		var perCPU []uint64
		if err := s.coll.Maps["stats"].Lookup(uint32(i), &perCPU); err != nil {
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
