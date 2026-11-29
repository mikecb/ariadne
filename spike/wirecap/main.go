// Command wirecap is an M0 spike tool: it attaches cgroup_skb programs to a
// cgroup v2 root, captures the cleartext start of TLS handshakes on every
// local socket, and prints what was offered and negotiated.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mikecb/ariadne/internal/decode/tlswire"
)

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf/headers -I/usr/include/x86_64-linux-gnu" -type event wirecap wirecap.bpf.c

type chunk struct {
	seq  uint32
	data []byte
}

type stream struct {
	first      wirecapEvent
	chunks     []chunk
	packets    int
	payload    int
	truncated  bool
	start, end uint64
}

type key struct {
	cookie uint64
	dir    uint8
}

func main() {
	cg := flag.String("cgroup", "/sys/fs/cgroup", "cgroup v2 directory to attach to")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: wirecap [-cgroup DIR] -- command [args]")
		os.Exit(2)
	}
	check(rlimit.RemoveMemlock())
	var objs wirecapObjects
	check(loadWirecapObjects(&objs, nil))
	defer objs.Close()

	for _, a := range []struct {
		t ebpf.AttachType
		p *ebpf.Program
	}{{ebpf.AttachCGroupInetIngress, objs.OnIngress}, {ebpf.AttachCGroupInetEgress, objs.OnEgress}} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: *cg, Attach: a.t, Program: a.p})
		check(err)
		defer l.Close()
	}

	rd, err := ringbuf.NewReader(objs.Events)
	check(err)
	streams := map[key]*stream{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			rec, err := rd.Read()
			if err != nil {
				return
			}
			var e wirecapEvent
			if binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e) != nil {
				continue
			}
			k := key{e.Cookie, e.Dir}
			s := streams[k]
			if s == nil {
				s = &stream{first: e, start: e.TsNs}
				streams[k] = s
			}
			s.chunks = append(s.chunks, chunk{e.Seq, append([]byte(nil), e.Data[:e.DataLen]...)})
			s.packets++
			s.payload += int(e.PayloadLen)
			s.truncated = s.truncated || e.DataLen < e.PayloadLen
			s.end = e.TsNs
		}
	}()

	cmd := exec.Command(flag.Arg(0), flag.Args()[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "command:", err)
	}
	time.Sleep(300 * time.Millisecond)
	rd.Close()
	<-done

	var keys []key
	for k := range streams {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return streams[keys[i]].start < streams[keys[j]].start })
	for _, k := range keys {
		report(k, streams[k])
	}
	var st [4]uint64
	for i := range st {
		check(objs.Stats.Lookup(uint32(i), &st[i]))
	}
	fmt.Printf("\nstats: packets=%d tracked_flows=%d events=%d ringbuf_drops=%d\n", st[0], st[1], st[2], st[3])
}

// reassemble orders chunks by TCP sequence number and joins the contiguous prefix.
func reassemble(cs []chunk) []byte {
	sort.Slice(cs, func(i, j int) bool { return int32(cs[i].seq-cs[j].seq) < 0 })
	var out []byte
	next := cs[0].seq
	for _, c := range cs {
		if c.seq != next {
			if int32(c.seq-next) < 0 {
				continue // retransmission
			}
			break // gap
		}
		out = append(out, c.data...)
		next += uint32(len(c.data))
	}
	return out
}

func addr(e *wirecapEvent, a [16]uint8, port uint16) string {
	if e.Family == 4 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(a[:4])), port).String()
	}
	return netip.AddrPortFrom(netip.AddrFrom16(a), port).String()
}

func names(vs []uint16, f func(uint16) string) string {
	var out []string
	for _, v := range vs {
		if !tlswire.IsGREASE(v) {
			out = append(out, f(v))
		}
	}
	return strings.Join(out, ",")
}

func report(k key, s *stream) {
	e := &s.first
	dir := "ingress"
	if k.dir == 1 {
		dir = fmt.Sprintf("egress pid~%d", e.Pid)
	}
	data := reassemble(s.chunks)
	fmt.Printf("\nsocket %x %s  %s -> %s  packets=%d captured=%dB\n",
		k.cookie, dir, addr(e, e.Saddr, e.Sport), addr(e, e.Daddr, e.Dport), s.packets, len(data))
	if bytes.HasPrefix(data, []byte("SSH-")) {
		line, _, _ := bytes.Cut(data, []byte("\r\n"))
		fmt.Printf("  SSH banner: %s\n", line)
		return
	}
	f, err := tlswire.Parse(data)
	if err != nil {
		fmt.Println("  ", err)
		return
	}
	for _, ch := range f.ClientHellos {
		fmt.Printf("  ClientHello  %dB  sni=%q versions=[%s]\n", ch.Size, ch.ServerName, names(ch.SupportedVersions, tlswire.VersionName))
		fmt.Printf("    groups=[%s]\n    key_shares=[%s]\n    sigalgs=[%s]\n",
			names(ch.Groups, tlswire.GroupName), names(ch.KeyShares, tlswire.GroupName), names(ch.SignatureAlgs, tlswire.SignatureAlgName))
	}
	for _, sh := range f.ServerHellos {
		kind := "ServerHello"
		if sh.HelloRetryRequest {
			kind = "HelloRetryRequest"
		}
		g := "-"
		if sh.Group != 0 {
			g = tlswire.GroupName(sh.Group)
			if tlswire.IsPQGroup(sh.Group) {
				g += " (PQ hybrid)"
			}
		}
		fmt.Printf("  %s  version=%s suite=%s group=%s\n", kind, tlswire.VersionName(sh.Version), tlswire.CipherSuiteName(sh.CipherSuite), g)
	}
	if a := f.Auth; a != nil {
		if a.Leaf != nil {
			fmt.Printf("  Certificate  key=%s sig=%s chain=%d size=%dB\n", a.Leaf.PublicKeyAlgorithm, a.Leaf.SignatureAlgorithm, a.ChainLen, a.CertificateLen)
		}
		if a.KeyExchGroup != 0 {
			fmt.Printf("  ServerKeyExchange  group=%s sig=%s\n", tlswire.GroupName(a.KeyExchGroup), tlswire.SignatureAlgName(a.KeyExchSigAlg))
		}
	} else if len(f.ServerHellos) > 0 {
		fmt.Println("  server authentication: not visible (encrypted in TLS 1.3)")
	}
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
