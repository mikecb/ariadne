//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Wire source: copies the cleartext start of TLS and SSH handshakes for every
// local TCP socket, from cgroup_skb hooks on the cgroup v2 root.
//
// Guarantees enforced here rather than in userspace:
//   - read-only: every program returns 1 (allow);
//   - TLS: copying stops at the first record that is not a handshake record,
//     so no application data record is ever copied;
//   - SSH: copying stops after SSH_CAP bytes per direction;
//   - a flow that does not start with a TLS handshake record or an SSH banner
//     is never copied.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6

#define MAX_DATA 4096   /* bytes per event */
#define MAX_CHUNKS 4    /* events per packet */
#define TLS_CAP 16384   /* bytes per socket and direction */
#define SSH_CAP 3072
#define MAX_RECORDS 8   /* TLS records walked per packet */

enum { DIR_INGRESS = 0, DIR_EGRESS = 1 };
enum { ST_TLS = 1, ST_SSH = 2, ST_IGNORE = 3, ST_DONE = 4 };
enum {
	F_LAST = 1,   /* this direction is finished */
	F_GAP = 2,    /* finished because a segment was missed */
	F_CAPPED = 4, /* finished because the byte cap was reached */
	F_SPLIT = 8,  /* finished because a split record header could not be completed */
	F_ACTIVE = 16, /* this socket opened the connection (its SYN was seen) */
};

struct flow_key {
	__u64 cookie;
	__u32 dir;
	__u32 pad;
};

struct flow_state {
	__u32 state;
	__u32 next_seq;      /* sequence number expected next */
	__u32 rec_remaining; /* TLS: bytes of the current record still to come */
	__u32 captured;
	__u32 hdr_have; /* TLS: bytes of a record header carried over from the last packet */
	__u8 hdr[8];
};

struct event_hdr {
	__u64 cookie;
	__u64 ts_ns;
	__u64 pid_tgid; /* task in whose context the packet was sent; egress only */
	__u32 seq;
	__u32 data_len;
	__u16 sport;
	__u16 dport;
	__u8 dir;
	__u8 family;
	__u8 proto;
	__u8 flags;
	__u8 saddr[16];
	__u8 daddr[16];
	char comm[16];
};

struct event {
	struct event_hdr h;
	__u8 data[MAX_DATA];
};

/* Keep the event types in BTF for bpf2go. */
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 23);
} events SEC(".maps");

/* Sockets whose outgoing SYN was seen, i.e. the active (client) side. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u8);
} active_open SEC(".maps");

/* Whether this kernel lets a cgroup_skb program ask which task is running
 * (about 6.10 onwards). Set by the loader after probing. When it cannot, the
 * owner of a socket is learned from the connect and accept hooks below. */
volatile const __u32 have_skb_current = 1;

struct owner {
	__u64 pid_tgid;
	char comm[16];
};

/* Socket cookie -> the task that connected or accepted it. Fallback only. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct owner);
} owners SEC(".maps");

enum { S_PACKETS, S_TRACKED, S_EVENTS, S_DROPS, S_MAX };

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, S_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &i);
	if (v)
		*v += 1;
}

struct pkt {
	__u64 cookie;
	__u32 seq;
	__u32 off; /* payload offset in skb */
	__u32 len; /* payload length */
	__u16 sport;
	__u16 dport;
	__u8 family;
	__u8 syn;
	__u8 saddr[16];
	__u8 daddr[16];
};

static __always_inline void fill_hdr(struct event_hdr *h, const struct pkt *p, __u32 dir,
				     __u32 proto, __u32 seq, __u32 n, __u32 flags)
{
	h->cookie = p->cookie;
	h->ts_ns = bpf_ktime_get_ns();
	h->seq = seq;
	h->data_len = n;
	h->sport = p->sport;
	h->dport = p->dport;
	h->dir = dir;
	h->family = p->family;
	h->proto = proto;
	h->flags = flags;
	if (bpf_map_lookup_elem(&active_open, &p->cookie))
		h->flags |= F_ACTIVE;
	__builtin_memcpy(h->saddr, p->saddr, 16);
	__builtin_memcpy(h->daddr, p->daddr, 16);
	h->pid_tgid = 0;
	__builtin_memset(h->comm, 0, sizeof(h->comm));
	if (dir == DIR_EGRESS) {
		if (have_skb_current) {
			h->pid_tgid = bpf_get_current_pid_tgid();
			bpf_get_current_comm(h->comm, sizeof(h->comm));
		} else {
			struct owner *o = bpf_map_lookup_elem(&owners, &p->cookie);
			if (o) {
				h->pid_tgid = o->pid_tgid;
				__builtin_memcpy(h->comm, o->comm, sizeof(h->comm));
			}
		}
	}
}

/* Emit copy_len payload bytes as up to MAX_CHUNKS events; flags go on the last. */
static __always_inline void emit(struct __sk_buff *skb, const struct pkt *p, __u32 dir,
				 __u32 proto, __u32 copy_len, __u32 flags)
{
	__u32 done = 0;

	if (copy_len == 0) {
		if (!flags)
			return;
		struct event_hdr *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
		if (!h) {
			bump(S_DROPS);
			return;
		}
		fill_hdr(h, p, dir, proto, p->seq, 0, flags);
		bpf_ringbuf_submit(h, 0);
		bump(S_EVENTS);
		return;
	}
	for (int i = 0; i < MAX_CHUNKS; i++) {
		if (done >= copy_len)
			break;
		__u32 n = copy_len - done;
		if (n > MAX_DATA)
			n = MAX_DATA;
		__u32 last = done + n >= copy_len;
		/* Bound n to [1, MAX_DATA] in a form the verifier can follow. */
		n -= 1;
		barrier_var(n);
		n &= MAX_DATA - 1;
		n += 1;

		struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			bump(S_DROPS);
			return;
		}
		fill_hdr(&e->h, p, dir, proto, p->seq + done, n, last ? flags : 0);
		if (bpf_skb_load_bytes(skb, p->off + done, e->data, n) < 0) {
			bpf_ringbuf_discard(e, 0);
			return;
		}
		bpf_ringbuf_submit(e, 0);
		bump(S_EVENTS);
		done += n;
	}
}

static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	__u32 l4;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 h[20];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0 || h[9] != IPPROTO_TCP)
			return -1;
		l4 = (h[0] & 0x0f) * 4;
		__builtin_memcpy(p->saddr, h + 12, 4);
		__builtin_memcpy(p->daddr, h + 16, 4);
		p->family = 4;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 h[40];
		/* Extension headers are not followed. */
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0 || h[6] != IPPROTO_TCP)
			return -1;
		l4 = 40;
		__builtin_memcpy(p->saddr, h + 8, 16);
		__builtin_memcpy(p->daddr, h + 24, 16);
		p->family = 6;
	} else {
		return -1;
	}

	__u8 t[20];
	if (bpf_skb_load_bytes(skb, l4, t, sizeof(t)) < 0)
		return -1;
	p->off = l4 + (t[12] >> 4) * 4;
	p->syn = (t[13] & 0x12) == 0x02; /* SYN without ACK */
	if (skb->len <= p->off)
		return p->syn ? 1 : -1; /* no payload */
	p->len = skb->len - p->off;
	p->sport = (__u16)t[0] << 8 | t[1];
	p->dport = (__u16)t[2] << 8 | t[3];
	p->seq = (__u32)t[4] << 24 | (__u32)t[5] << 16 | (__u32)t[6] << 8 | t[7];
	return 0;
}

static __always_inline int handle(struct __sk_buff *skb, __u32 dir)
{
	struct pkt p = {};

	bump(S_PACKETS);
	int r = parse(skb, &p);
	if (r < 0)
		return 1;
	p.cookie = bpf_get_socket_cookie(skb);
	if (r > 0) {
		if (dir == DIR_EGRESS) {
			__u8 one = 1;
			bpf_map_update_elem(&active_open, &p.cookie, &one, BPF_ANY);
		}
		return 1;
	}

	struct flow_key key = { .cookie = p.cookie, .dir = dir };
	struct flow_state *st = bpf_map_lookup_elem(&flows, &key);
	if (!st) {
		/* First payload on this socket in this direction: decide once. */
		__u8 b[5] = {};
		struct flow_state ns = { .state = ST_IGNORE, .next_seq = p.seq };
		if (p.len >= 5 && bpf_skb_load_bytes(skb, p.off, b, sizeof(b)) == 0) {
			if (b[0] == 22 && b[1] == 3 && b[2] <= 4)
				ns.state = ST_TLS;
			else if (b[0] == 'S' && b[1] == 'S' && b[2] == 'H' && b[3] == '-')
				ns.state = ST_SSH;
		}
		bpf_map_update_elem(&flows, &key, &ns, BPF_ANY);
		if (ns.state == ST_IGNORE)
			return 1;
		bump(S_TRACKED);
		st = bpf_map_lookup_elem(&flows, &key);
		if (!st)
			return 1;
	}
	if (st->state != ST_TLS && st->state != ST_SSH)
		return 1;

	__u32 proto = st->state;
	__s32 delta = (__s32)(p.seq - st->next_seq);
	if (delta < 0)
		return 1; /* retransmission */
	if (delta > 0) {
		st->state = ST_DONE;
		emit(skb, &p, dir, proto, 0, F_LAST | F_GAP);
		return 1;
	}
	st->next_seq = p.seq + p.len;

	__u32 copy_len = p.len, flags = 0;
	__u32 cap = proto == ST_TLS ? TLS_CAP : SSH_CAP;

	if (proto == ST_TLS) {
		/* Walk record headers; stop at the first non-handshake record. */
		__u32 pos = st->rec_remaining;
		__u8 tmp[4] = {};

		if (st->hdr_have) {
			/* Finish a header that started in the previous packet. Its
			 * type byte was already checked. */
			__u32 have = st->hdr_have, need = 5 - have;
			__u32 n = need;
			n -= 1;
			barrier_var(n);
			n &= 3;
			n += 1;
			if (have > 4 || p.len < need ||
			    bpf_skb_load_bytes(skb, p.off, tmp, n) < 0) {
				copy_len = 0;
				flags = F_LAST | F_SPLIT;
			} else {
				/* Branch-free: bytes past the header land in the
				 * unused tail of hdr[]. */
				st->hdr[(have + 0) & 7] = tmp[0];
				st->hdr[(have + 1) & 7] = tmp[1];
				st->hdr[(have + 2) & 7] = tmp[2];
				st->hdr[(have + 3) & 7] = tmp[3];
				if (st->hdr[1] != 3) {
					copy_len = 0;
					flags = F_LAST;
				}
				pos = need + ((__u32)st->hdr[3] << 8 | st->hdr[4]);
			}
			st->hdr_have = 0;
		}
		for (int i = 0; i < MAX_RECORDS && !flags; i++) {
			__u8 r[5];
			if (pos >= p.len)
				break;
			if (pos + 5 > p.len) {
				/* Header straddles packets: check what we can see
				 * and carry the rest over. */
				__u32 k = p.len - pos, n = k;
				n -= 1;
				barrier_var(n);
				n &= 3;
				n += 1;
				if (bpf_skb_load_bytes(skb, p.off + pos, tmp, n) < 0 ||
				    tmp[0] != 22) {
					copy_len = pos;
					flags = F_LAST;
					break;
				}
				__builtin_memcpy(st->hdr, tmp, 4);
				st->hdr_have = k;
				pos = p.len;
				break;
			}
			if (bpf_skb_load_bytes(skb, p.off + pos, r, sizeof(r)) < 0 ||
			    r[0] != 22 || r[1] != 3) {
				copy_len = pos;
				flags = F_LAST;
				break;
			}
			pos += 5 + ((__u32)r[3] << 8 | r[4]);
		}
		if (!flags) {
			if (pos >= p.len) {
				st->rec_remaining = pos - p.len;
			} else {
				/* More records than we are willing to walk. */
				copy_len = pos;
				flags = F_LAST | F_CAPPED;
			}
		}
	}
	if (st->captured + copy_len >= cap) {
		copy_len = cap - st->captured;
		flags = F_LAST | F_CAPPED;
	}
	if (copy_len > MAX_CHUNKS * MAX_DATA) {
		copy_len = MAX_CHUNKS * MAX_DATA;
		flags = F_LAST | F_CAPPED;
	}
	st->captured += copy_len;
	if (flags & F_LAST)
		st->state = ST_DONE;
	emit(skb, &p, dir, proto, copy_len, flags);
	return 1;
}

SEC("cgroup_skb/ingress")
int wire_ingress(struct __sk_buff *skb)
{
	return handle(skb, DIR_INGRESS);
}

SEC("cgroup_skb/egress")
int wire_egress(struct __sk_buff *skb)
{
	return handle(skb, DIR_EGRESS);
}

/*
 * Fallback attribution for kernels where cgroup_skb programs cannot ask for
 * the current task. These run in the context of the process making the
 * system call, once per connection, and are only attached when needed.
 */
static __always_inline void remember_owner(__u64 cookie)
{
	struct owner o = {};

	if (!cookie)
		return;
	o.pid_tgid = bpf_get_current_pid_tgid();
	bpf_get_current_comm(o.comm, sizeof(o.comm));
	bpf_map_update_elem(&owners, &cookie, &o, BPF_ANY);
}

SEC("cgroup/connect4")
int own_connect4(struct bpf_sock_addr *ctx)
{
	remember_owner(bpf_get_socket_cookie(ctx));
	return 1;
}

SEC("cgroup/connect6")
int own_connect6(struct bpf_sock_addr *ctx)
{
	remember_owner(bpf_get_socket_cookie(ctx));
	return 1;
}

/*
 * inet_csk_accept() returns the new socket. Its argument count changed in
 * 6.10 (four before, two after), and the return value sits after the last
 * argument, so there is one program per shape; the loader uses whichever the
 * kernel accepts.
 */
struct sock;

SEC("fexit/inet_csk_accept")
int own_accept4(__u64 *ctx)
{
	struct sock *sk = (struct sock *)ctx[4];

	if (sk)
		remember_owner(bpf_get_socket_cookie(sk));
	return 0;
}

SEC("fexit/inet_csk_accept")
int own_accept2(__u64 *ctx)
{
	struct sock *sk = (struct sock *)ctx[2];

	if (sk)
		remember_owner(bpf_get_socket_cookie(sk));
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
