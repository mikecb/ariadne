//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Wire source: copies the cleartext handshakes of TLS, SSH, QUIC and IKE for
// every local socket, from cgroup_skb hooks on the cgroup v2 root.
//
// Guarantees enforced here rather than in userspace:
//   - read-only: every program returns 1 (allow);
//   - TLS: copying starts at a ClientHello or ServerHello and stops at the
//     first record that is not a handshake record, so no application data
//     record is ever copied. A TCP flow that starts with something else
//     (SMTP before STARTTLS, a database's upgrade request, a proxy CONNECT)
//     is watched for a hello at the start of one of its first packets; the
//     bytes before it are inspected here and never copied;
//   - SSH: copying stops after SSH_CAP bytes per direction;
//   - QUIC: only datagrams that begin with an Initial packet are copied.
//     Initial packets carry handshake data under keys derived from public
//     values. Anything coalesced after one in the same datagram is under
//     keys this program never has;
//   - IKE: only IKE_SA_INIT (and IKEv1 phase 1) messages are copied. They
//     are cleartext and carry proposals and public key-exchange values;
//   - everything else is never copied.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define SOCK_STREAM 1
#define SOCK_DGRAM 2

#define MAX_DATA 4096   /* bytes per event */
#define MAX_CHUNKS 4    /* events per packet */
#define TLS_CAP 16384   /* bytes per socket and direction */
#define SSH_CAP 3072
#define MAX_RECORDS 8   /* TLS records walked per packet */
#define UDP_BURST 400   /* datagrams copied per CPU per 100 ms */

enum { DIR_INGRESS = 0, DIR_EGRESS = 1 };
enum { ST_TLS = 1, ST_SSH = 2, ST_IGNORE = 3, ST_DONE = 4, ST_WATCH = 5 };
/* Protocols as reported to userspace. TLS and SSH share values with states. */
enum { PROTO_TLS = 1, PROTO_SSH = 2, PROTO_QUIC = 6, PROTO_IKE = 7 };
enum {
	F_LAST = 1,   /* this direction is finished */
	F_GAP = 2,    /* finished because a segment was missed */
	F_CAPPED = 4, /* finished because the byte cap was reached */
	F_SPLIT = 8,  /* finished because a split record header could not be completed */
	F_ACTIVE = 16, /* this socket opened the connection (its SYN was seen) */
	F_UPGRADED = 32, /* TLS began after other data on the connection */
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
	__u32 watch_left; /* ST_WATCH: packets still to check */
	__u32 upgraded;   /* TLS began after other data */
	__u32 busy;       /* programs working on this flow now; see flow_enter() */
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
/* Packets of a flow that began as something else which are checked for a late
 * TLS start, per direction; 0xffffffff never stops checking. Set at load. */
volatile const __u32 watch_packets = 64;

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

/* Per-CPU budget for copied datagrams, so a flood of QUIC Initials or IKE
 * requests cannot swamp the ring buffer. */
struct burst {
	__u64 window_ns;
	__u32 count;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct burst);
} udp_burst SEC(".maps");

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
	__u8 dir;
	__u8 proto;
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
/* A BPF function takes at most five arguments, so direction and protocol
 * travel in the packet description. */
static __noinline void emit(struct __sk_buff *skb, const struct pkt *p, __u32 copy_len, __u32 flags)
{
	__u32 dir = p->dir, proto = p->proto;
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

/* parse_ip fills in the addresses and returns the IP protocol, with *l4 set
 * to the transport header offset; negative if the packet is of no interest. */
static __always_inline int parse_ip(struct __sk_buff *skb, struct pkt *p, __u32 *l4)
{
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 h[20];
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
			return -1;
		*l4 = (h[0] & 0x0f) * 4;
		__builtin_memcpy(p->saddr, h + 12, 4);
		__builtin_memcpy(p->daddr, h + 16, 4);
		p->family = 4;
		return h[9];
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 h[40];
		/* Extension headers are not followed. */
		if (bpf_skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
			return -1;
		*l4 = 40;
		__builtin_memcpy(p->saddr, h + 8, 16);
		__builtin_memcpy(p->daddr, h + 24, 16);
		p->family = 6;
		return h[6];
	}
	return -1;
}

/* parse_tcp returns 0 for a segment with payload, 1 for a bare SYN, -1 otherwise. */
static __always_inline int parse_tcp(struct __sk_buff *skb, struct pkt *p, __u32 l4)
{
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

/* is_hello reports whether the payload at off starts a TLS record holding a
 * ClientHello or ServerHello. */
static __always_inline int is_hello(struct __sk_buff *skb, __u32 off, __u32 len)
{
	__u8 b[6];
	if (len < 6 || bpf_skb_load_bytes(skb, off, b, sizeof(b)) < 0)
		return 0;
	return b[0] == 22 && b[1] == 3 && b[2] <= 4 && (b[5] == 1 || b[5] == 2);
}

/* handle_udp copies a datagram if it starts a QUIC or IKE handshake. */
static __always_inline int handle_udp(struct __sk_buff *skb, struct pkt *p, __u32 dir, __u32 l4)
{
	__u8 u[8];
	__u32 proto = 0;

	if (bpf_skb_load_bytes(skb, l4, u, sizeof(u)) < 0)
		return 1;
	p->sport = (__u16)u[0] << 8 | u[1];
	p->dport = (__u16)u[2] << 8 | u[3];
	p->off = l4 + 8;
	if (skb->len < p->off + 28)
		return 1; /* shorter than an IKE header; a QUIC Initial is far longer */
	p->len = skb->len - p->off;

	if (p->sport == 500 || p->dport == 500 || p->sport == 4500 || p->dport == 4500) {
		__u8 h[20];
		if (p->sport == 4500 || p->dport == 4500) {
			/* NAT traversal: IKE is marked by four zero bytes; anything
			 * else on this port is ESP. */
			__u8 m[4];
			if (bpf_skb_load_bytes(skb, p->off, m, sizeof(m)) < 0 || m[0] | m[1] | m[2] | m[3])
				return 1;
			p->off += 4;
			p->len -= 4;
			if (p->len < 28)
				return 1;
		}
		/* Bytes 16..19: next payload, version, exchange type, flags. */
		if (bpf_skb_load_bytes(skb, p->off, h, sizeof(h)) < 0)
			return 1;
		if (h[17] == 0x20 && h[18] == 34) /* IKEv2 IKE_SA_INIT */
			proto = PROTO_IKE;
		else if (h[17] == 0x10 && (h[18] == 2 || h[18] == 4)) /* IKEv1 main or aggressive mode */
			proto = PROTO_IKE;
	} else {
		__u8 q[5];
		if (bpf_skb_load_bytes(skb, p->off, q, sizeof(q)) < 0)
			return 1;
		/* Long header, fixed bit set, type Initial: 0b00 in version 1,
		 * 0b01 in version 2. */
		__u32 version = (__u32)q[1] << 24 | (__u32)q[2] << 16 | (__u32)q[3] << 8 | q[4];
		if ((q[0] & 0xc0) == 0xc0 &&
		    ((version == 1 && (q[0] & 0x30) == 0x00) || (version == 0x6b3343cf && (q[0] & 0x30) == 0x10)))
			proto = PROTO_QUIC;
	}
	if (!proto)
		return 1;

	__u32 zero = 0;
	struct burst *b = bpf_map_lookup_elem(&udp_burst, &zero);
	if (b) {
		__u64 now = bpf_ktime_get_ns();
		if (now - b->window_ns > 100000000ULL) {
			b->window_ns = now;
			b->count = 0;
		}
		if (b->count >= UDP_BURST) {
			bump(S_DROPS);
			return 1;
		}
		b->count += 1;
	}
	p->cookie = bpf_get_socket_cookie(skb);
	__u32 n = p->len, flags = F_LAST;
	/* A datagram too large for one event goes out as several, in order,
	 * with the offset of each in the sequence field. */
	if (n > MAX_CHUNKS * MAX_DATA) {
		n = MAX_CHUNKS * MAX_DATA;
		flags |= F_CAPPED;
	}
	p->proto = proto;
	emit(skb, p, n, flags);
	return 1;
}

/*
 * A flow's state is one map entry, and the kernel does not keep two CPUs out
 * of it: a socket's incoming segments pass the ingress hook before the
 * socket is locked, so two of them, delivered to different CPUs, can be here
 * at once. Each would walk the records from where the other was half-way
 * through moving it, and a record boundary put in the wrong place is how
 * bytes that are not a handshake could come to be copied.
 *
 * So a program claims the entry before reading it. Atomic addition is all
 * that every supported kernel has (compare-and-exchange came in 5.12), which
 * is enough: each program adds one and looks at the sum. The first sees 1
 * and goes on. Any other sees more, takes its one back and leaves its packet
 * alone, as if it had not been seen; if the packet carried handshake bytes,
 * the next one finds a hole and the flow ends as F_GAP, incomplete and not
 * wrong. (Two that add at the same moment both step back.) A helper cannot
 * be called under bpf_spin_lock, which also does not go in an LRU map.
 */
static __always_inline int flow_enter(struct flow_state *st)
{
	__sync_fetch_and_add(&st->busy, 1);
	__s32 n = *(volatile __s32 *)&st->busy;
	if (n == 1)
		return 1;
	if (n < 1) {
		/* Not a count this program's own addition allows. The entry was
		 * evicted and given to this flow while a program still held it
		 * for the last one, and that program has since taken its one
		 * out. Start the count again. */
		st->busy = 1;
		return 1;
	}
	__sync_fetch_and_add(&st->busy, -1);
	return 0;
}

static __always_inline void flow_leave(struct flow_state *st)
{
	__sync_fetch_and_add(&st->busy, -1);
}

/* handle_flow follows one segment of a TCP flow. The caller has claimed st. */
static __always_inline void handle_flow(struct __sk_buff *skb, struct pkt *p, struct flow_state *st)
{
	if (st->state == ST_WATCH) {
		if (is_hello(skb, p->off, p->len)) {
			st->state = ST_TLS;
			st->next_seq = p->seq;
			st->rec_remaining = 0;
			st->hdr_have = 0;
			st->upgraded = 1;
			bump(S_TRACKED);
		} else {
			if (st->watch_left == 0xffffffff)
				;
			else if (st->watch_left <= 1)
				st->state = ST_IGNORE;
			else
				st->watch_left -= 1;
			return;
		}
	}
	if (st->state != ST_TLS && st->state != ST_SSH)
		return;

	__u32 proto = st->state;
	__u32 base_flags = st->upgraded ? F_UPGRADED : 0;
	p->proto = proto;
	__s32 delta = (__s32)(p->seq - st->next_seq);
	if (delta < 0) {
		/* A retransmission. One that only repeats what was seen is
		 * passed over; one that goes on past it (segments resent as
		 * one, or cut at another place) has new bytes after the
		 * repeated ones, and without them the next segment would look
		 * like a hole. Follow it from the first new byte. */
		__u32 seen = (__u32)-delta;
		if (seen >= p->len)
			return;
		p->seq += seen;
		p->off += seen;
		p->len -= seen;
	}
	if (delta > 0) {
		st->state = ST_DONE;
		emit(skb, p, 0, F_LAST | F_GAP | base_flags);
		return;
	}
	st->next_seq = p->seq + p->len;

	__u32 copy_len = p->len, flags = 0;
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
			if (have > 4 || p->len < need ||
			    bpf_skb_load_bytes(skb, p->off, tmp, n) < 0) {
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
			if (pos >= p->len)
				break;
			if (pos + 5 > p->len) {
				/* Header straddles packets: check what we can see
				 * and carry the rest over. */
				__u32 k = p->len - pos, n = k;
				n -= 1;
				barrier_var(n);
				n &= 3;
				n += 1;
				if (bpf_skb_load_bytes(skb, p->off + pos, tmp, n) < 0 ||
				    tmp[0] != 22) {
					copy_len = pos;
					flags = F_LAST;
					break;
				}
				__builtin_memcpy(st->hdr, tmp, 4);
				st->hdr_have = k;
				pos = p->len;
				break;
			}
			if (bpf_skb_load_bytes(skb, p->off + pos, r, sizeof(r)) < 0 ||
			    r[0] != 22 || r[1] != 3) {
				copy_len = pos;
				flags = F_LAST;
				break;
			}
			pos += 5 + ((__u32)r[3] << 8 | r[4]);
		}
		if (!flags) {
			if (pos >= p->len) {
				st->rec_remaining = pos - p->len;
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
	if (copy_len || flags)
		emit(skb, p, copy_len, flags | base_flags);
}

static __always_inline int handle(struct __sk_buff *skb, __u32 dir)
{
	struct pkt p = {};

	__u32 l4 = 0;

	p.dir = dir;
	bump(S_PACKETS);
	int ipproto = parse_ip(skb, &p, &l4);
	if (ipproto != IPPROTO_UDP && ipproto != IPPROTO_TCP)
		return 1;
	/* A raw socket (a DHCP client, a sniffer) is handed a copy of every
	 * packet of its protocol. That copy is not a connection of its own. */
	struct bpf_sock *sk = skb->sk;
	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (sk && sk->type != (ipproto == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM))
		return 1;
	if (ipproto == IPPROTO_UDP)
		return handle_udp(skb, &p, dir, l4);
	int r = parse_tcp(skb, &p, l4);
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
		/* Not TLS or SSH from the start: keep an eye on the next few
		 * packets in case TLS begins later. */
		struct flow_state ns = { .state = ST_WATCH, .next_seq = p.seq, .watch_left = watch_packets };
		if (p.len >= 5 && bpf_skb_load_bytes(skb, p.off, b, sizeof(b)) == 0) {
			if (b[0] == 22 && b[1] == 3 && b[2] <= 4)
				ns.state = ST_TLS;
			else if (b[0] == 'S' && b[1] == 'S' && b[2] == 'H' && b[3] == '-')
				ns.state = ST_SSH;
		}
		/* Only if it is still new: another CPU may have seen the flow's
		 * first packet at the same moment, and its state stands. */
		if (bpf_map_update_elem(&flows, &key, &ns, BPF_NOEXIST) == 0) {
			if (ns.state == ST_WATCH)
				return 1;
			bump(S_TRACKED);
		}
		st = bpf_map_lookup_elem(&flows, &key);
		if (!st)
			return 1;
	}
	if (st->state == ST_IGNORE || st->state == ST_DONE)
		return 1;
	if (!flow_enter(st))
		return 1;
	handle_flow(skb, &p, st);
	flow_leave(st);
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
 * UDP sockets are often never connected (a QUIC server, an IKE daemon), so
 * their owner is learned when they first send. Later sends only look up.
 */
static __always_inline void remember_sender(__u64 cookie)
{
	if (cookie && !bpf_map_lookup_elem(&owners, &cookie))
		remember_owner(cookie);
}

SEC("cgroup/sendmsg4")
int own_sendmsg4(struct bpf_sock_addr *ctx)
{
	remember_sender(bpf_get_socket_cookie(ctx));
	return 1;
}

SEC("cgroup/sendmsg6")
int own_sendmsg6(struct bpf_sock_addr *ctx)
{
	remember_sender(bpf_get_socket_cookie(ctx));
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
