//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// OpenSSL source: counts and times public-key operations in processes that
// were explicitly opted in. Probes are attached per process by the loader, so
// no other process pays for them.
//
// Only the outermost operation on a thread is recorded: OpenSSL nests these
// calls (a hybrid KEM is three encapsulations and a derivation), and timing
// the inner ones would count the same work twice.
//
// Nothing is read from a key's material, or from a signature, plaintext or
// ciphertext argument. The only data read from the process is the
// algorithm's name (OpenSSL 3) or numeric ID (OpenSSL 1.1), found through
// the context pointer, and, for AWS-LC's elliptic-curve functions, the
// address of the curve a key is on (AWS-LC, BoringSSL and Nettle), and for
// NSS, a key's type and a public key's curve. For symmetric ciphers and
// digests, the algorithm's NID, or the address of BoringSSL's AEAD, and
// whether a key argument is NULL: never the key.
#include <linux/bpf.h>
#include <linux/types.h>
#include "ptregs.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define NAME_LEN 32
#define HIST_SLOTS 32
#define STALE_NS (10ULL * 1000 * 1000 * 1000)

/* Each kind of target (a flavor) has its own entry program, which the loader
 * picks by the flavor in the cookie: a hit runs, and the verifier checks,
 * only the code for that library's calling convention. One return program
 * serves them all.
 *
 * Attach cookie, built by the loader:
 *   bits  0-7   operation
 *   bits  8-15  argument kind: 0 = EVP_PKEY_CTX*, 1 = EVP_MD_CTX*
 *   bits 16-23  flavor: 1 = OpenSSL 1.1 layout, 3 and 4 = OpenSSL 3 and 4 layouts
 *   bits 24-31  offset of EVP_MD_CTX.pctx
 *   bits 32-39  offset of EVP_PKEY_CTX.keytype (flavors 3 and 4)
 *   bit  40     the second argument is an output buffer; NULL there means the
 *               caller is only asking for the output length
 *   bit  41     only count when EVP_PKEY_CTX.operation is key generation
 *               (EVP_PKEY_generate also serves parameter generation)
 *
 * Flavor 16 is a Go function instead: bits 24-39 then identify the algorithm,
 * and the call is counted on entry. Public-key operations read nothing from
 * the process. A symmetric cipher's or a digest's setup may read one number,
 * which goes into the record's nid above the target's 16 bits:
 *   bits 40-43  the integer argument, by Go's register ABI (1-4), that is
 *               the number (a key's length: a slice's second word)
 *   bit  44     the argument is a pointer instead, and the number is the
 *               byte at the offset in bits 48-59 of what it points at,
 *               with 0x100 added when it was read
 *   bit  15     the probe is only attached in sampling windows, as for
 *               flavor 20
 *
 * Flavor 17 is a function whose name says what it does (the crypto in Rust
 * programs, and BoringSSL): bits 24-39 identify it, it is timed like an
 * OpenSSL call, and nothing is read from the process. With bit 42 set it is a marker instead:
 * a function that is only reached for one variant of an algorithm, such as
 * one curve's scalar multiplication. A marker is not an operation; it labels
 * the operation it is called from. With bit 15 it is only attached in
 * sampling windows, as for flavor 20. Without bit 42, bits 8-10 can name an
 * argument (1-6) that is an AWS-LC or BoringSSL EC_KEY: its first or
 * second field points at the key's curve, and the loader has listed where
 * each process's built-in curves are. Bit 44 marks EC_POINT_mul, whose
 * arguments say whether it computes a public key or an agreement. Bits 48-63 can hold a marker already known from the
 * function's name, such as the curve in a generic Rust function's type
 * arguments. With bit 43 set the call is counted on entry and not timed,
 * for a function that is only part of an operation. With bit 45 or 46
 * set, the argument named by bits 8-15 says a variant of the algorithm (a
 * curve, a parameter set) as a small number, which is kept as the marker
 * with bit 15 set, for userspace to name. With bit 46 the argument is that
 * number. With bit 45 it is in a structure the argument points at: at the
 * byte offset in bits 48-55, one byte wide with bit 56 set or else four,
 * and with bits 57-62 not zero, in the structure pointed to by that field
 * (counted in 8-byte fields) of the argument's.
 *
 * Flavor 18 is an NSS PK11_* function, timed like an OpenSSL call. Its
 * arguments say the algorithm through NSS's public, ABI-stable structures:
 *   bits  8-11  the argument that is a PKCS#11 mechanism number
 *   bits 12-15  the argument that is a key; its KeyType is read
 *   bits 24-27  another argument to read, as bits 28-31 say:
 *               1  a SECKEYPublicKey: its KeyType, and for an EC key the
 *                  curve's DER-encoded OID, for a Kyber key its parameters
 *               2  a SECItem of DER-encoded EC parameters (key generation)
 *               3  a SECItem, of which only the length is wanted
 * The mechanism becomes the record's nid; the rest goes into its name:
 *   [0] the key's KeyType, [1] the public key's, [2-3] Kyber parameters or
 *   a length, [4] the OID's length, [5..] the OID.
 *
 * Flavor 19 is a libgcrypt function, timed like an OpenSSL call:
 *   bits  8-11  the argument that is an S-expression: a key, or a key
 *               generation's parameters. Its first list, after the outer
 *               one, names the algorithm, and for an elliptic-curve key
 *               that list usually starts with the curve:
 *               (private-key (ecc (curve "NIST P-256") ...)). The
 *               algorithm goes into the record's name at [0..7], the
 *               curve at [8..31].
 *   bits 12-15  the argument that is an algorithm number (a KEM, or a
 *               curve for gcry_ecc_mul_point)
 *   bits 24-27  an argument that is a point; NULL there means the
 *               generator, and the call is a key generation
 *   bits 32-39  what the number is, kept in the nid's upper half
 * Data, signatures and the key's own parameters are not read.
 *
 * Flavor 20 is the setup of a symmetric cipher or a digest, in OpenSSL or
 * BoringSSL, recorded like an OpenSSL call but only to be counted:
 *   bits  8-10  the argument that is the key; NULL there means the call
 *               sets something else up (an IV, a nonce), and it is not
 *               counted. 0: there is no key (a digest).
 *   bits 11-13  the argument that is the algorithm (EVP_CIPHER, EVP_MD or
 *               EVP_AEAD); NULL there means the one already in the context
 *               (the first argument), at the byte offset in bits 40-47
 *   bit  14     the algorithm is known by its address, which the loader
 *               has listed in groups; otherwise its first field is its NID
 *   bit  15     the probe is only attached in short sampling windows: its
 *               hits are charged to sampled_hits, not hits
 *   bits 24-31  the library, and bits 32-39 its layout, for userspace
 * The NID goes into the record's nid, and bits 24-39 and 15 into its
 * name, [0], [1] and [2]. Nothing else is read: never a key or data.
 *
 * With bit 63 set, flavor 20 is another library's setup function, whose
 * algorithm userspace names from the function (bits 32-39, its place in
 * the library's list, go into name[1]) and up to two numbers:
 *   bits 11-13  argument A, a number; with bit 14, a pointer, and the
 *               number is the 4 bytes (with bit 61, the byte) at the byte
 *               offset in bits 40-47 of what it points at; with bit 62,
 *               an address, and the number is the one the loader listed it
 *               with in groups (0 if none)
 *   bits 48-50  argument B, a number; with bit 51 a pointer, and the
 *               number is the 4 bytes at the byte offset in bits 52-59
 * The record's nid is A's low 16 bits, and B's above them. Bits 8-10 and
 * 15 are as above.
 */
#define FLAVOR_GO 16
#define FLAVOR_NAMED 17
#define FLAVOR_NSS 18
#define FLAVOR_GCRYPT 19
#define FLAVOR_SYM 20
#define OP_KEYGEN 1
#define SEXP_DATA 1
#define SEXP_OPEN 3
#define CURVE_MAX 23
#define NSS_EC_KEY 6
#define NSS_KYBER_KEY 9
#define CKM_EC_KEY_PAIR_GEN 0x1040
#define CKM_EC_EDWARDS_KEY_PAIR_GEN 0x1055
#define CKM_EC_MONTGOMERY_KEY_PAIR_GEN 0x1056
#define OID_MAX 24
#define EVP_PKEY_OP_KEYGEN 4
#define OP_CALIBRATE 255

struct call {
	__u64 start_ns;
	__u32 depth;
	__u32 op;
	__s32 nid;
	__u32 flavor;
	__u32 skip; /* tracked for nesting, but not an operation to record */
	__u32 nested; /* probed calls made inside this one */
	__u32 mark; /* the first marker reached inside this one */
	__u32 wdepth; /* of depth, the calls made through sampling-window probes */
	char name[NAME_LEN];
};

struct agg_key {
	__u32 tgid;
	__u32 op;
	__s32 nid;
	__u32 flavor;
	char name[NAME_LEN];
};

struct agg_val {
	__u64 count;
	__u64 total_ns;
	__u64 nested; /* probed calls inside the recorded ones; each added two probe hits */
	__u64 hist[HIST_SLOTS]; /* slot i counts durations in [2^i, 2^(i+1)) ns */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct call);
} calls SEC(".maps");

/* Each CPU keeps its own counts and histogram, which the loader adds up at
 * each poll: threads of one process doing the same operation on different
 * cores would otherwise pass one entry's cache lines between them. The
 * loader lowers max_entries on machines with many CPUs, so that the map's
 * memory, which is per CPU and allocated up front, stays bounded. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct agg_key);
	__type(value, struct agg_val);
} aggs SEC(".maps");

/* Where each probed process keeps AWS-LC's or BoringSSL's built-in curves, and the marker
 * each stands for. Filled in by the loader. */
struct group_key {
	__u32 tgid;
	__u32 pad;
	__u64 addr;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct group_key);
	__type(value, __u32);
} groups SEC(".maps");

/* Probe hits per process, nested calls included: what the budget is charged.
 * Every hit of every thread of a process lands here, so each CPU counts for
 * itself and the loader adds them up: one shared counter would be passed
 * from core to core on every hit. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} hits SEC(".maps");

/* The same, for the probes only attached in sampling windows (flavor 20,
 * bit 15), which have their own allowance. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} sampled_hits SEC(".maps");

/* The processes whose sampling window is open: set once all its probes
 * are attached, and cleared before any is detached. A window's probes
 * attach and detach one function at a time, and in between, a function
 * could be seen without the one it is called from (AES-GCM's CTR mode
 * without AES-GCM). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} windows_open SEC(".maps");

/* Whether a probe is one only attached in sampling windows: bit 15 of a
 * symmetric setup's cookie, a Go function's, or a named function's. */
static __always_inline __u32 is_windowed(__u64 cookie)
{
	__u32 flavor = (cookie >> 16) & 0xff;
	return (flavor == FLAVOR_SYM || flavor == FLAVOR_GO || flavor == FLAVOR_NAMED) && ((cookie >> 15) & 1);
}

/* Charges a hit to its process, and says whether the hit is to be ignored:
 * it is a window probe's, and the window is not open. */
static __always_inline int hit(__u32 tgid, __u32 windowed)
{
	void *m = &hits;
	if (windowed)
		m = &sampled_hits;
	__u64 *v = bpf_map_lookup_elem(m, &tgid);
	if (!v) {
		/* Looked up again whether or not this put it there: another
		 * CPU may have, at the same moment, and the hit still counts. */
		__u64 zero = 0;
		bpf_map_update_elem(m, &tgid, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(m, &tgid);
	}
	/* This CPU's own count, but still added atomically: a probe on
	 * another thread can interrupt this one. */
	if (v)
		__sync_fetch_and_add(v, 1);
	return windowed && !bpf_map_lookup_elem(&windows_open, &tgid);
}

/* Whether a thread is inside a call that is being followed. */
static __always_inline int inside(const struct call *c, __u64 now)
{
	return c && c->depth > 0 && now - c->start_ns < STALE_NS;
}

/* A call made inside one being followed is only counted as nested. A call
 * through a sampling window's probe is noted too: when the window closes,
 * the loader takes the depth these added back out of the threads still
 * inside one, whose return will not be seen. */
static __always_inline int nest(struct call *c, __u64 now, __u32 windowed)
{
	if (!inside(c, now))
		return 0;
	c->depth += 1;
	c->wdepth += windowed;
	c->nested += 1;
	return 1;
}

/* Counts a call that is recorded on entry and not timed. */
static __always_inline void count_call(struct agg_key *k)
{
	struct agg_val *v = bpf_map_lookup_elem(&aggs, k);
	if (!v) {
		static const struct agg_val zero;
		bpf_map_update_elem(&aggs, k, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&aggs, k);
	}
	if (v)
		__sync_fetch_and_add(&v->count, 1);
}

/* What an NSS function's arguments say about the algorithm; see flavor 18.
 * Every read is of a structure in NSS's public interface. */
/* The arguments, read from the registers at constant offsets, and one of
 * them chosen by number (1 to 6, or 0 for none) with branches: older
 * verifiers refuse a stack array indexed by a value from the cookie more
 * than once in a program, and any verifier refuses a register read at an
 * offset from it. */
struct regs {
	__u64 a[6];
};

static __always_inline __u64 nth_arg(const struct regs *r, __u32 i)
{
	__u64 v = 0;
	if (i == 1) v = r->a[0];
	if (i == 2) v = r->a[1];
	if (i == 3) v = r->a[2];
	if (i == 4) v = r->a[3];
	if (i == 5) v = r->a[4];
	if (i == 6) v = r->a[5];
	return v;
}

/* An integer argument of a Go function (1 to 4), by Go's register ABI. */
static __always_inline __u64 go_arg(struct pt_regs *ctx, __u32 i)
{
#if defined(__TARGET_ARCH_x86)
	struct regs r = { { ctx->rax, ctx->rbx, ctx->rcx, ctx->rdi, 0, 0 } };
#else
	const struct user_pt_regs *u = (const void *)ctx;
	struct regs r = { { u->regs[0], u->regs[1], u->regs[2], u->regs[3], 0, 0 } };
#endif
	return i <= 4 ? nth_arg(&r, i) : 0;
}

static __always_inline void nss_args(struct call *n, __u64 cookie, struct pt_regs *ctx)
{
	__u32 mech_arg = (cookie >> 8) & 7, key_arg = (cookie >> 12) & 7;
	__u32 param_arg = (cookie >> 24) & 7, mode = (cookie >> 28) & 0xf;
	struct regs r = { { PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx),
			    PT_REGS_PARM4(ctx), PT_REGS_PARM5(ctx), PT_REGS_PARM6(ctx) } };
	if (mech_arg)
		n->nid = (__s32)nth_arg(&r, mech_arg);
	void *key = (void *)nth_arg(&r, key_arg);
	if (key) {
		__u32 t = 0;
		bpf_probe_read_user(&t, sizeof(t), key + 8);
		n->name[0] = t;
	}
	void *p = (void *)nth_arg(&r, param_arg);
	if (!p)
		return;
	__u64 data = 0;
	__u32 len = 0;
	if (mode == 1) {
		/* SECKEYPublicKey: arena, keyType, slot, handle, then the
		 * union: for EC, a SECItem of DER parameters; for Kyber, its
		 * parameter set. */
		__u32 t = 0;
		bpf_probe_read_user(&t, sizeof(t), p + 8);
		n->name[1] = t;
		if (t == NSS_EC_KEY) {
			bpf_probe_read_user(&data, sizeof(data), p + 40);
			bpf_probe_read_user(&len, sizeof(len), p + 48);
		} else if (t == NSS_KYBER_KEY) {
			__u32 params = 0;
			bpf_probe_read_user(&params, sizeof(params), p + 32);
			n->name[2] = params & 0xff;
			n->name[3] = (params >> 8) & 0xff;
		}
	} else if (mode == 2) {
		/* Only an EC key generation's parameters are a SECItem. */
		if (n->nid == CKM_EC_KEY_PAIR_GEN || n->nid == CKM_EC_EDWARDS_KEY_PAIR_GEN || n->nid == CKM_EC_MONTGOMERY_KEY_PAIR_GEN) {
			bpf_probe_read_user(&data, sizeof(data), p + 8);
			bpf_probe_read_user(&len, sizeof(len), p + 16);
		}
	} else if (mode == 3) {
		__u32 l = 0;
		bpf_probe_read_user(&l, sizeof(l), p + 16);
		n->name[2] = l & 0xff;
		n->name[3] = (l >> 8) & 0xff;
	}
	len &= 31;
	if (len > OID_MAX)
		len = OID_MAX;
	if (data && len) {
		n->name[4] = len;
		bpf_probe_read_user(&n->name[5], len, (void *)data);
	}
}

/* What a libgcrypt function's arguments say about the algorithm; see
 * flavor 19. An S-expression is stored as tokens: ST_OPEN (3) for "(",
 * and ST_DATA (1) followed by a 16-bit length, in host order, and the
 * bytes. */
static __always_inline void gcrypt_args(struct call *n, __u64 cookie, struct pt_regs *ctx)
{
	__u32 sexp_arg = (cookie >> 8) & 7, num_arg = (cookie >> 12) & 7, point_arg = (cookie >> 24) & 7;
	struct regs r = { { PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx),
			    PT_REGS_PARM4(ctx), PT_REGS_PARM5(ctx), PT_REGS_PARM6(ctx) } };
	if (num_arg)
		n->nid = ((__u32)nth_arg(&r, num_arg) & 0xffff) | (__u32)((cookie >> 32) & 0xff) << 16;
	if (point_arg && !nth_arg(&r, point_arg))
		n->op = OP_KEYGEN;
	void *s = (void *)nth_arg(&r, sexp_arg);
	if (!s)
		return;
	/* "(private-key", "(public-key" or "(genkey". */
	__u8 h[4] = {};
	if (bpf_probe_read_user(h, sizeof(h), s) || h[0] != SEXP_OPEN || h[1] != SEXP_DATA)
		return;
	__u32 len = h[2] | (__u32)h[3] << 8;
	if (len > 32)
		return;
	/* "(rsa", "(ecc", ... */
	void *a = s + 4 + len;
	if (bpf_probe_read_user(h, sizeof(h), a) || h[0] != SEXP_OPEN || h[1] != SEXP_DATA)
		return;
	len = h[2] | (__u32)h[3] << 8;
	if (len == 0 || len > 8)
		return;
	bpf_probe_read_user(n->name, len, a + 4);
	/* "(curve" and the curve's name. */
	__u8 c[12] = {};
	if (bpf_probe_read_user(c, sizeof(c), a + 4 + len))
		return;
	if (c[0] != SEXP_OPEN || c[1] != SEXP_DATA || c[2] != 5 || c[3] != 0 || c[4] != 'c' || c[5] != 'u' ||
	    c[6] != 'r' || c[7] != 'v' || c[8] != 'e' || c[9] != SEXP_DATA)
		return;
	len = c[10] | (__u32)c[11] << 8;
	if (len > CURVE_MAX)
		len = CURVE_MAX;
	if (len)
		bpf_probe_read_user(&n->name[8], len, a + 4 + (h[2] | (__u32)h[3] << 8) + 12);
}

/* What a symmetric setup's arguments say; see flavor 20. */
static __always_inline void sym_args(struct call *n, __u64 cookie, struct pt_regs *ctx, __u32 tgid)
{
	struct regs r = { { PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx),
			    PT_REGS_PARM4(ctx), PT_REGS_PARM5(ctx), PT_REGS_PARM6(ctx) } };
	__u32 key_arg = (cookie >> 8) & 7, alg_arg = (cookie >> 11) & 7;
	n->name[0] = (cookie >> 24) & 0xff;
	n->name[1] = (cookie >> 32) & 0xff;
	n->name[2] = (cookie >> 15) & 1;
	if (key_arg && !nth_arg(&r, key_arg)) {
		n->skip = 1; /* no key: an IV or a nonce is being set */
		return;
	}
	__u64 alg = nth_arg(&r, alg_arg);
	if (cookie >> 63) {
		__u32 a = alg, b = 0;
		if (((cookie >> 14) & 1) && alg) {
			void *at = (void *)(alg + ((cookie >> 40) & 0xff));
			a = 0;
			if ((cookie >> 61) & 1) {
				__u8 byte = 0;
				bpf_probe_read_user(&byte, sizeof(byte), at);
				a = byte;
			} else {
				bpf_probe_read_user(&a, sizeof(a), at);
			}
		} else if ((cookie >> 62) & 1) {
			/* An address: the number the loader listed it with. */
			struct group_key gk = { .tgid = tgid, .addr = alg };
			__u32 *v = alg ? bpf_map_lookup_elem(&groups, &gk) : 0;
			a = v ? *v : 0;
		}
		__u64 bv = nth_arg(&r, (cookie >> 48) & 7);
		b = bv;
		if (((cookie >> 51) & 1) && bv) {
			b = 0;
			bpf_probe_read_user(&b, sizeof(b), (void *)(bv + ((cookie >> 52) & 0xff)));
		}
		n->nid = (a & 0xffff) | (b << 16);
		return;
	}
	if (!alg && r.a[0])
		bpf_probe_read_user(&alg, sizeof(alg), (void *)(r.a[0] + ((cookie >> 40) & 0xff)));
	if (!alg)
		return;
	if ((cookie >> 14) & 1) {
		struct group_key gk = { .tgid = tgid, .addr = alg };
		__u32 *v = bpf_map_lookup_elem(&groups, &gk);
		if (v)
			n->nid = *v;
	} else {
		bpf_probe_read_user(&n->nid, sizeof(n->nid), (void *)alg);
	}
}

/* A Go function: the loader knows the algorithm from which function this
 * is. The call is counted; there is no return probe. */
static __always_inline int go_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (hit(tgid, (cookie >> 15) & 1))
		return 0;

	struct agg_key k = { .tgid = tgid, .op = cookie & 0xff, .nid = (cookie >> 24) & 0xffff, .flavor = FLAVOR_GO };
	__u32 arg = (cookie >> 40) & 0xf;
	if (arg) {
		__u64 v = go_arg(ctx, arg);
		if ((cookie >> 44) & 1) {
			__u8 b = 0;
			if (v && bpf_probe_read_user(&b, sizeof(b), (void *)(v + ((cookie >> 48) & 0xfff))) == 0)
				v = b | 0x100;
			else
				v = 0;
		}
		k.nid |= (__s32)((v & 0x7fff) << 16);
	}
	count_call(&k);
	return 0;
}

/* A function whose name says what it does; see flavor 17. */
static __always_inline int named_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	__u32 windowed = (cookie >> 15) & 1;
	if (hit(id >> 32, windowed))
		return 0;

	struct call *c = bpf_map_lookup_elem(&calls, &id);
	if ((cookie >> 42) & 1) {
		if (inside(c, now)) {
			if (!c->mark)
				c->mark = (cookie >> 24) & 0x7fff;
			/* One hit inside the timed call, charged as a nested
			 * call's two: the overhead estimate errs high. */
			c->nested += 1;
		}
		return 0;
	}
	if ((cookie >> 43) & 1) {
		if (inside(c, now)) {
			c->nested += 1; /* part of the operation being timed */
			return 0;
		}
		struct agg_key k = { .tgid = id >> 32, .op = cookie & 0xff, .flavor = FLAVOR_NAMED };
		k.nid = ((cookie >> 24) & 0xffff) | (__s32)((cookie >> 48) << 16);
		count_call(&k);
		/* Entered, so that what it calls is not counted again (an
		 * AEAD's mode and key schedule); its return only leaves. */
		struct call u = { .start_ns = now, .depth = 1, .skip = 1, .wdepth = windowed };
		bpf_map_update_elem(&calls, &id, &u, BPF_ANY);
		return 0;
	}
	if (nest(c, now, windowed))
		return 0;

	struct call n = { .start_ns = now, .depth = 1, .op = cookie & 0xff, .wdepth = windowed, .flavor = FLAVOR_NAMED };
	n.nid = (cookie >> 24) & 0xffff;
	n.mark = cookie >> 48;
	/* Every argument is copied out first: indexing the registers
	 * by a value from the cookie is not something the verifier
	 * accepts. */
	__u64 args[8] = { 0, PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx),
			  PT_REGS_PARM4(ctx), PT_REGS_PARM5(ctx), PT_REGS_PARM6(ctx), 0 };
	__u64 fields[2] = {};
	__u32 set = 0;
	if ((cookie >> 44) & 1) {
		/* EC_POINT_mul(group, r, n, q, m, ctx): the generator
		 * times a secret is a public key, another point times
		 * one an agreement (the next target). Both at once is
		 * neither. */
		if (args[3] && args[4]) {
			if (c)
				c->depth = 0; /* stale, if anything */
			return 0;
		}
		if (args[4])
			n.nid += 1;
		fields[0] = args[1];
	} else {
		/* The key's curve is its first field (AWS-LC, older
		 * BoringSSL) or its second, after a reference count
		 * (BoringSSL in C++). */
		__u64 key = args[(cookie >> 8) & 7];
		if ((cookie >> 46) & 1) {
			set = (__u32)key;
		} else if ((cookie >> 45) & 1) {
			__u64 p = key;
			__u32 ptr = (cookie >> 57) & 0x3f;
			if (ptr && key) {
				p = 0;
				bpf_probe_read_user(&p, sizeof(p), (void *)(key + ptr * 8));
			}
			void *at = (void *)(p + ((cookie >> 48) & 0xff));
			if (p && ((cookie >> 56) & 1)) {
				__u8 b = 0;
				bpf_probe_read_user(&b, sizeof(b), at);
				set = b;
			} else if (p) {
				bpf_probe_read_user(&set, sizeof(set), at);
			}
		} else if (key) {
			bpf_probe_read_user(fields, sizeof(fields), (void *)key);
		}
	}
	if ((cookie >> 45) & 3) {
		n.mark = (set & 0x7fff) | 0x8000;
	} else {
#pragma unroll
		for (int i = 0; i < 2; i++) {
			struct group_key gk = { .tgid = id >> 32, .addr = fields[i] };
			__u32 *mark = fields[i] ? bpf_map_lookup_elem(&groups, &gk) : 0;
			if (mark) {
				n.mark = *mark;
				break;
			}
		}
	}
	bpf_map_update_elem(&calls, &id, &n, BPF_ANY);
	return 0;
}

/* What the entry programs of NSS, libgcrypt and the symmetric setups share:
 * the hit, the nesting, and a call to fill in from the arguments. Returns
 * whether there is one to fill in. */
static __always_inline int timed_enter(struct call *n, __u64 id, __u64 cookie, __u32 flavor, __u32 windowed)
{
	__u64 now = bpf_ktime_get_ns();
	if (hit(id >> 32, windowed))
		return 0;
	if (nest(bpf_map_lookup_elem(&calls, &id), now, windowed))
		return 0;
	n->start_ns = now;
	n->depth = 1;
	n->op = cookie & 0xff;
	n->wdepth = windowed;
	n->flavor = flavor;
	return 1;
}

static __always_inline int nss_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u64 id = bpf_get_current_pid_tgid();
	struct call n = {};
	if (!timed_enter(&n, id, cookie, FLAVOR_NSS, 0))
		return 0;
	nss_args(&n, cookie, ctx);
	bpf_map_update_elem(&calls, &id, &n, BPF_ANY);
	return 0;
}

static __always_inline int gcrypt_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u64 id = bpf_get_current_pid_tgid();
	struct call n = {};
	if (!timed_enter(&n, id, cookie, FLAVOR_GCRYPT, 0))
		return 0;
	gcrypt_args(&n, cookie, ctx);
	bpf_map_update_elem(&calls, &id, &n, BPF_ANY);
	return 0;
}

static __always_inline int sym_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u64 id = bpf_get_current_pid_tgid();
	struct call n = {};
	if (!timed_enter(&n, id, cookie, FLAVOR_SYM, (cookie >> 15) & 1))
		return 0;
	sym_args(&n, cookie, ctx, id >> 32);
	bpf_map_update_elem(&calls, &id, &n, BPF_ANY);
	return 0;
}

/* An OpenSSL EVP function: flavors 1, 3 and 4. Also the probe the loader
 * measures the cost of a hit with. */
static __always_inline int ossl_enter(struct pt_regs *ctx)
{
	__u64 cookie = bpf_get_attach_cookie(ctx);
	if ((cookie & 0xff) == OP_CALIBRATE)
		return 0;

	__u64 id = bpf_get_current_pid_tgid();
	struct call n = {};
	if (!timed_enter(&n, id, cookie, (cookie >> 16) & 0xff, 0))
		return 0;
	__u32 md_pctx_off = (cookie >> 24) & 0xff;
	__u32 keytype_off = (cookie >> 32) & 0xff;

	void *pctx = (void *)PT_REGS_PARM1(ctx);
	if (((cookie >> 40) & 1) && PT_REGS_PARM2(ctx) == 0)
		n.skip = 1; /* length query */
	if (((cookie >> 8) & 0xff) == 1 && pctx)
		bpf_probe_read_user(&pctx, sizeof(pctx), pctx + md_pctx_off);
	if (pctx && ((cookie >> 41) & 1)) {
		/* EVP_PKEY_CTX.operation is the first field in OpenSSL 3 and 4. */
		__s32 operation = 0;
		bpf_probe_read_user(&operation, sizeof(operation), pctx);
		if (operation != EVP_PKEY_OP_KEYGEN)
			n.skip = 1;
	}
	if (pctx && !n.skip) {
		void *p = 0;
		if (n.flavor >= 3) {
			/* EVP_PKEY_CTX.keytype: the key management's name. */
			if (bpf_probe_read_user(&p, sizeof(p), pctx + keytype_off) == 0 && p)
				bpf_probe_read_user_str(n.name, sizeof(n.name), p);
		} else {
			/* EVP_PKEY_CTX.pmeth->pkey_id: the first field of each. */
			if (bpf_probe_read_user(&p, sizeof(p), pctx) == 0 && p)
				bpf_probe_read_user(&n.nid, sizeof(n.nid), p);
		}
	}
	bpf_map_update_elem(&calls, &id, &n, BPF_ANY);
	return 0;
}

static __always_inline int ret(struct pt_regs *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u32 windowed = is_windowed(cookie);
	hit(id >> 32, windowed); /* counted even with the window shut */

	struct call *c = bpf_map_lookup_elem(&calls, &id);
	if (!c || c->depth == 0)
		return 0;
	/* A window probe's return is only one to follow if its entry was
	 * seen: that is, one of the calls is through a window probe. */
	if (windowed && c->wdepth == 0)
		return 0;
	if (c->depth > 1) {
		c->depth -= 1;
		if (windowed && c->wdepth > 0)
			c->wdepth -= 1;
		return 0;
	}

	if (c->skip) {
		bpf_map_delete_elem(&calls, &id);
		return 0;
	}
	__u64 dur = now - c->start_ns;
	__u64 nested = c->nested;
	struct agg_key k = { .tgid = id >> 32, .op = c->op, .nid = c->nid, .flavor = c->flavor };
	if (c->flavor == FLAVOR_NAMED)
		k.nid |= c->mark << 16;
	__builtin_memcpy(k.name, c->name, NAME_LEN);
	bpf_map_delete_elem(&calls, &id);

	struct agg_val *v = bpf_map_lookup_elem(&aggs, &k);
	if (!v) {
		static const struct agg_val zero;
		bpf_map_update_elem(&aggs, &k, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&aggs, &k);
		if (!v)
			return 0;
	}
	/* Integer log2, bounded for the verifier. */
	__u32 slot = 0;
	__u64 d = dur;
	for (int i = 0; i < 63; i++) {
		if (d <= 1)
			break;
		d >>= 1;
		slot++;
	}
	if (slot >= HIST_SLOTS)
		slot = HIST_SLOTS - 1;
	__sync_fetch_and_add(&v->count, 1);
	__sync_fetch_and_add(&v->total_ns, dur);
	__sync_fetch_and_add(&v->nested, nested);
	__sync_fetch_and_add(&v->hist[slot & (HIST_SLOTS - 1)], 1);
	return 0;
}

/* Each program twice: attached to one function at a time, and, for kernels
 * with multi-uprobe links (6.6), to every function of its kind in a process
 * with one link, where the first needs a perf event and a link for each. */
#define PROGRAMS(name, section, fn)                    \
	SEC(section)                                   \
	int name(struct pt_regs *ctx)                  \
	{                                              \
		return fn(ctx);                        \
	}                                              \
	SEC(section ".multi")                          \
	int name##_multi(struct pt_regs *ctx)          \
	{                                              \
		return fn(ctx);                        \
	}

PROGRAMS(ossl_entry, "uprobe", ossl_enter)
PROGRAMS(go_entry, "uprobe", go_enter)
PROGRAMS(named_entry, "uprobe", named_enter)
PROGRAMS(nss_entry, "uprobe", nss_enter)
PROGRAMS(gcrypt_entry, "uprobe", gcrypt_enter)
PROGRAMS(sym_entry, "uprobe", sym_enter)
PROGRAMS(ossl_return, "uretprobe", ret)

char LICENSE[] SEC("license") = "Dual BSD/GPL";
