//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// M0 spike: count uprobe hits per symbol and sample one argument.
#include <linux/bpf.h>
#include <linux/types.h>
#include <asm/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_SYMS 256
#define STR_LEN 40

// Attach cookie layout: idx (16 bits) | kind (8 bits) | arg index (8 bits).
enum kind { K_NONE = 0, K_STR = 1, K_DEREF_INT = 2, K_HS_ENTER = 3, K_VAL = 4 };

struct count {
	__u64 calls;
	__u64 in_handshake;
	__u64 returns;
};

struct val_key {
	__u32 idx;
	__s32 ival;
	char str[STR_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYMS);
	__type(key, __u32);
	__type(value, struct count);
} counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct val_key);
	__type(value, __u64);
} vals SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} in_hs SEC(".maps");

SEC("uprobe")
int on_entry(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u32 idx = cookie & 0xffff;
	__u32 kind = (cookie >> 16) & 0xff;
	__u32 argi = (cookie >> 24) & 0xff;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	struct count *c = bpf_map_lookup_elem(&counts, &idx);
	if (!c)
		return 0;
	__sync_fetch_and_add(&c->calls, 1);

	if (kind == K_HS_ENTER) {
		__u8 one = 1;
		bpf_map_update_elem(&in_hs, &tid, &one, BPF_ANY);
		return 0;
	}
	if (bpf_map_lookup_elem(&in_hs, &tid))
		__sync_fetch_and_add(&c->in_handshake, 1);

	if (kind == K_NONE)
		return 0;

	struct val_key k = {};
	k.idx = idx;
	// Copy the argument registers first: the verifier rejects ctx access
	// through a variable offset.
	volatile unsigned long a0 = PT_REGS_PARM1(ctx), a1 = PT_REGS_PARM2(ctx),
		      a2 = PT_REGS_PARM3(ctx), a3 = PT_REGS_PARM4(ctx),
		      a4 = PT_REGS_PARM5(ctx), a5 = PT_REGS_PARM6(ctx);
	unsigned long p = a0;
	if (argi == 1) p = a1;
	else if (argi == 2) p = a2;
	else if (argi == 3) p = a3;
	else if (argi == 4) p = a4;
	else if (argi == 5) p = a5;
	if (kind == K_STR) {
		if (bpf_probe_read_user_str(k.str, sizeof(k.str), (void *)p) < 0)
			k.str[0] = '?';
	} else if (kind == K_VAL) {
		k.ival = (__s32)p;
	} else {
		if (bpf_probe_read_user(&k.ival, sizeof(k.ival), (void *)p) < 0)
			k.ival = -999999;
	}
	__u64 *v = bpf_map_lookup_elem(&vals, &k);
	if (v) {
		__sync_fetch_and_add(v, 1);
	} else {
		__u64 one = 1;
		bpf_map_update_elem(&vals, &k, &one, BPF_ANY);
	}
	return 0;
}

SEC("uretprobe")
int on_return(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u32 idx = cookie & 0xffff;
	__u32 kind = (cookie >> 16) & 0xff;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	struct count *c = bpf_map_lookup_elem(&counts, &idx);
	if (c)
		__sync_fetch_and_add(&c->returns, 1);
	if (kind == K_HS_ENTER)
		bpf_map_delete_elem(&in_hs, &tid);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
