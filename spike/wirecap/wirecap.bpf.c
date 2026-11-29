//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// M0 spike: capture the cleartext start of TLS handshakes for every local
// socket from cgroup_skb hooks. Read-only: every program returns 1 (allow).
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define MAX_DATA 4096      /* bytes copied per packet */
#define FLOW_CAP 16384     /* bytes copied per socket and direction */

enum { DIR_INGRESS = 0, DIR_EGRESS = 1 };
enum { ST_TRACK = 1, ST_IGNORE = 2 };

struct flow_key {
	__u64 cookie;
	__u32 dir;
	__u32 pad;
};

struct flow_state {
	__u32 state;
	__u32 captured;
};

struct event {
	__u64 cookie;
	__u64 ts_ns;
	__u32 seq;
	__u32 pid; /* task running at egress: a hint, not reliable attribution */
	__u32 payload_len;
	__u32 data_len;
	__u16 sport;
	__u16 dport;
	__u8 dir;
	__u8 family;
	__u8 pad[2];
	__u8 saddr[16];
	__u8 daddr[16];
	__u8 data[MAX_DATA];
};

/* Keeps struct event in the object's BTF so bpf2go can generate a Go type. */
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps"); /* 0 packets, 1 tracked flows, 2 events, 3 ringbuf drops */

static __always_inline void bump(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &i);
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline int handle(struct __sk_buff *skb, __u32 dir)
{
	__u8 saddr[16] = {}, daddr[16] = {};
	__u32 l4 = 0;
	__u8 family = 0;

	bump(0);
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 h[20];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
			return 1;
		if (h[9] != IPPROTO_TCP)
			return 1;
		l4 = (h[0] & 0x0f) * 4;
		__builtin_memcpy(saddr, h + 12, 4);
		__builtin_memcpy(daddr, h + 16, 4);
		family = 4;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 h[40];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
			return 1;
		if (h[6] != IPPROTO_TCP) /* extension headers are not followed */
			return 1;
		l4 = 40;
		__builtin_memcpy(saddr, h + 8, 16);
		__builtin_memcpy(daddr, h + 24, 16);
		family = 6;
	} else {
		return 1;
	}

	__u8 t[20];
	if (bpf_skb_load_bytes(skb, l4, t, sizeof(t)) < 0)
		return 1;
	__u32 off = l4 + (t[12] >> 4) * 4;
	if (skb->len <= off)
		return 1; /* no payload */
	__u32 payload_len = skb->len - off;

	struct flow_key key = { .cookie = bpf_get_socket_cookie(skb), .dir = dir };
	struct flow_state *st = bpf_map_lookup_elem(&flows, &key);
	if (!st) {
		/* First payload on this socket in this direction: decide once. */
		__u8 p[5] = {};
		struct flow_state ns = { .state = ST_IGNORE };
		if (payload_len >= 5 && bpf_skb_load_bytes(skb, off, p, sizeof(p)) == 0) {
			int tls = p[0] == 22 && p[1] == 3 && p[2] <= 4;
			int ssh = p[0] == 'S' && p[1] == 'S' && p[2] == 'H' && p[3] == '-';
			if (tls || ssh)
				ns.state = ST_TRACK;
		}
		bpf_map_update_elem(&flows, &key, &ns, BPF_ANY);
		if (ns.state != ST_TRACK)
			return 1;
		bump(1);
		st = bpf_map_lookup_elem(&flows, &key);
		if (!st)
			return 1;
	}
	if (st->state != ST_TRACK)
		return 1;
	if (st->captured >= FLOW_CAP) {
		st->state = ST_IGNORE;
		return 1;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump(3);
		return 1;
	}
	/* Bound the copy to [1, MAX_DATA] in a form the verifier can follow. */
	__u32 n = payload_len;
	if (n > MAX_DATA)
		n = MAX_DATA;
	n -= 1;
	barrier_var(n);
	n &= MAX_DATA - 1;
	n += 1;
	e->cookie = key.cookie;
	e->ts_ns = bpf_ktime_get_ns();
	e->seq = (__u32)t[4] << 24 | (__u32)t[5] << 16 | (__u32)t[6] << 8 | t[7];
	e->pid = dir == DIR_EGRESS ? bpf_get_current_pid_tgid() >> 32 : 0;
	e->payload_len = payload_len;
	e->data_len = n;
	e->sport = (__u16)t[0] << 8 | t[1];
	e->dport = (__u16)t[2] << 8 | t[3];
	e->dir = dir;
	e->family = family;
	__builtin_memcpy(e->saddr, saddr, 16);
	__builtin_memcpy(e->daddr, daddr, 16);
	if (bpf_skb_load_bytes(skb, off, e->data, n) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 1;
	}
	__sync_fetch_and_add(&st->captured, n);
	bpf_ringbuf_submit(e, 0);
	bump(2);
	return 1;
}

SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb)
{
	return handle(skb, DIR_INGRESS);
}

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb)
{
	return handle(skb, DIR_EGRESS);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
