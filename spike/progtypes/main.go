// Command progtypes reports which BPF program types this host lets us load.
// It exists because some environments refuse tracing programs outright.
package main

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	rlimit.RemoveMemlock()
	ret := func(v int32) asm.Instructions {
		return asm.Instructions{asm.Mov.Imm(asm.R0, v), asm.Return()}
	}
	for _, s := range []*ebpf.ProgramSpec{
		{Name: "kprobe", Type: ebpf.Kprobe, Instructions: ret(0)},
		{Name: "tracepoint", Type: ebpf.TracePoint, Instructions: ret(0)},
		{Name: "raw_tp", Type: ebpf.RawTracepoint, Instructions: ret(0)},
		{Name: "perf_event", Type: ebpf.PerfEvent, Instructions: ret(0)},
		{Name: "cgroup_skb", Type: ebpf.CGroupSKB, Instructions: ret(1)},
		{Name: "cgroup_sockopt", Type: ebpf.CGroupSockopt, AttachType: ebpf.AttachCGroupSetsockopt, Instructions: ret(1)},
		{Name: "cgroup_sock_addr", Type: ebpf.CGroupSockAddr, AttachType: ebpf.AttachCGroupInet4Connect, Instructions: ret(1)},
		{Name: "sock_ops", Type: ebpf.SockOps, Instructions: ret(1)},
		{Name: "fentry", Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: "tcp_connect", Instructions: ret(0)},
		{Name: "tp_btf", Type: ebpf.Tracing, AttachType: ebpf.AttachTraceRawTp, AttachTo: "sched_switch", Instructions: ret(0)},
		{Name: "iter_task", Type: ebpf.Tracing, AttachType: ebpf.AttachTraceIter, AttachTo: "task", Instructions: ret(0)},
		{Name: "lsm", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac, AttachTo: "file_open", Instructions: ret(0)},
	} {
		s.License = "GPL"
		p, err := ebpf.NewProgram(s)
		if err != nil {
			fmt.Printf("%-18s REFUSED  %v\n", s.Name, err)
			continue
		}
		p.Close()
		fmt.Printf("%-18s ok\n", s.Name)
	}
}
