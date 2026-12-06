//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Kernel crypto source: counts kernel crypto API transform allocations by
// algorithm name, and calls to a few functions that mark a subsystem as being
// in use. Allocation is the cold path (per key, socket, mount or SA), so
// nothing here runs per packet or per block.
//
// Both programs are loaded once per target function, with attach target and
// the constant below set by the loader. Only names and counts are recorded;
// no key or data argument is read.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define NAME_LEN 64

/* Set per load: allocation kind, or marker index. */
volatile const __u32 target_id = 0;

struct alloc_key {
	char name[NAME_LEN];
	char comm[16];
	__u32 kind;
};

struct marker_key {
	char comm[16];
	__u32 marker;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct alloc_key);
	__type(value, __u64);
} allocs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct marker_key);
	__type(value, __u64);
} markers SEC(".maps");

static __always_inline void count(void *map, void *key)
{
	__u64 *v = bpf_map_lookup_elem(map, key);
	if (!v) {
		/* Looked up again whether or not this put it there: another
		 * CPU may have, at the same moment, and the call still counts. */
		__u64 zero = 0;
		bpf_map_update_elem(map, key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(map, key);
	}
	if (v)
		__sync_fetch_and_add(v, 1);
}

/* crypto_alloc_<kind>(const char *alg_name, ...) */
SEC("fentry")
int on_alloc(__u64 *ctx)
{
	struct alloc_key k = {};
	const char *name = (const char *)ctx[0];

	if (bpf_probe_read_kernel_str(k.name, sizeof(k.name), name) < 0)
		return 0;
	bpf_get_current_comm(k.comm, sizeof(k.comm));
	k.kind = target_id;
	count(&allocs, &k);
	return 0;
}

/* Any function whose being called marks a subsystem as in use. */
SEC("fentry")
int on_marker(__u64 *ctx)
{
	struct marker_key k = {};

	bpf_get_current_comm(k.comm, sizeof(k.comm));
	k.marker = target_id;
	count(&markers, &k);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
