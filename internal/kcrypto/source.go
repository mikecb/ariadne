// Package kcrypto observes cryptography used inside the kernel: crypto API
// allocations (events) and configured objects such as IPsec SAs, WireGuard
// interfaces and dm-crypt devices (snapshots).
package kcrypto

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mikecb/ariadne/internal/inventory"
)

// allocTargets are the typed crypto API allocation functions. Each takes the
// algorithm name as its first argument. The generic crypto_alloc_tfm* they
// call into is deliberately not listed, to avoid counting twice.
var allocTargets = []struct{ fn, use string }{
	{"crypto_alloc_skcipher", "cipher"},
	{"crypto_alloc_sync_skcipher", "cipher"},
	{"crypto_alloc_lskcipher", "cipher"},
	{"crypto_alloc_base", "cipher"}, // single-block ciphers and legacy compression
	{"crypto_alloc_aead", "aead"},
	{"crypto_alloc_shash", "hash"},
	{"crypto_alloc_ahash", "hash"},
	{"crypto_alloc_akcipher", "public-key-encryption"},
	{"crypto_alloc_sig", "signature"},
	{"crypto_alloc_kpp", "key-agreement"},
	{"crypto_alloc_rng", "rng"},
	{"crypto_alloc_acomp", "compression"},
}

// markerTargets are functions whose being called shows a subsystem is in use.
// They only exist when the subsystem is built in or its module is loaded.
var markerTargets = []struct{ fn, subsystem string }{
	{"tls_set_sw_offload", "ktls"},
	{"tls_set_device_offload", "ktls"},
	{"alg_bind", "af-alg"},
	{"crypt_ctr", "dm-crypt"},
	{"xfrm_state_add", "ipsec"},
	{"wg_noise_handshake_create_initiation", "wireguard"},
	{"wg_noise_handshake_consume_initiation", "wireguard"},
}

// Events is the attached kernel-event half of the source.
type Events struct {
	maps  *ebpf.Collection
	progs []*ebpf.Program
	links []link.Link
	// Attached and Missing list target functions by outcome. A missing
	// function usually means the subsystem is not present on this kernel.
	Attached, Missing []string
	// Errors holds the reason for each missing target.
	Errors map[string]error
}

// OpenEvents loads and attaches the fentry programs. Targets that do not
// exist on this kernel are skipped; it fails only if none attach.
func OpenEvents() (*Events, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}
	base, err := loadKcrypto()
	if err != nil {
		return nil, err
	}
	// Create the shared maps once; every per-target load reuses them.
	mapSpec := base.Copy()
	mapSpec.Programs = nil
	maps, err := ebpf.NewCollection(mapSpec)
	if err != nil {
		return nil, fmt.Errorf("create maps: %w", err)
	}
	e := &Events{maps: maps, Errors: map[string]error{}}
	attach := func(prog, fn string, id uint32) {
		spec := base.Copy()
		ps := spec.Programs[prog]
		ps.AttachTo = fn
		spec.Programs = map[string]*ebpf.ProgramSpec{prog: ps}
		if v, ok := spec.Variables["target_id"]; ok {
			if err := v.Set(id); err != nil {
				e.Missing, e.Errors[fn] = append(e.Missing, fn), err
				return
			}
		}
		coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			MapReplacements: map[string]*ebpf.Map{"allocs": maps.Maps["allocs"], "markers": maps.Maps["markers"]},
		})
		if err != nil {
			e.Missing, e.Errors[fn] = append(e.Missing, fn), err
			return
		}
		p := coll.DetachProgram(prog)
		coll.Close()
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			p.Close()
			e.Missing, e.Errors[fn] = append(e.Missing, fn), err
			return
		}
		e.progs, e.links = append(e.progs, p), append(e.links, l)
		e.Attached = append(e.Attached, fn)
	}
	for i, t := range allocTargets {
		attach("on_alloc", t.fn, uint32(i))
	}
	nAlloc := len(e.Attached)
	for i, t := range markerTargets {
		attach("on_marker", t.fn, uint32(i))
	}
	if nAlloc == 0 {
		e.Close()
		// Report the underlying errno, not the loader's wrapping.
		err := e.Errors[allocTargets[0].fn]
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return nil, fmt.Errorf("this kernel or environment does not allow fentry programs: %w", errno)
		}
		return nil, fmt.Errorf("cannot attach to crypto API allocation functions: %w", err)
	}
	return e, nil
}

// Close detaches everything.
func (e *Events) Close() {
	for _, l := range e.links {
		l.Close()
	}
	for _, p := range e.progs {
		p.Close()
	}
	e.maps.Close()
}

// Read returns everything counted since the programs were attached.
// Counts are cumulative; callers that poll should keep the latest result.
func (e *Events) Read(now time.Time) ([]inventory.KernelUse, error) {
	var out []inventory.KernelUse

	var ak kcryptoAllocKey
	var n uint64
	it := e.maps.Maps["allocs"].Iterate()
	for it.Next(&ak, &n) {
		name := cstr(ak.Name[:])
		use := "unknown"
		if int(ak.Kind) < len(allocTargets) {
			use = allocTargets[ak.Kind].use
		}
		out = append(out, inventory.KernelUse{
			Time: now, Subsystem: "crypto-api", Source: "event", Comm: cstr(ak.Comm[:]), Count: n,
			Algorithms: []inventory.KernelAlg{{Use: use, Name: name, Quantum: Quantum(name)}},
		})
	}
	if err := it.Err(); err != nil {
		return nil, err
	}

	// Several marker functions can map to one subsystem; merge by comm.
	type mk struct{ subsystem, comm string }
	merged := map[mk]uint64{}
	var k kcryptoMarkerKey
	it = e.maps.Maps["markers"].Iterate()
	for it.Next(&k, &n) {
		if int(k.Marker) < len(markerTargets) {
			merged[mk{markerTargets[k.Marker].subsystem, cstr(k.Comm[:])}] += n
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	for m, n := range merged {
		out = append(out, inventory.KernelUse{Time: now, Subsystem: m.subsystem, Source: "event", Comm: m.comm, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return Key(out[i]) < Key(out[j]) })
	return out, nil
}

// Key identifies a kernel use for merging repeated observations of the same thing.
func Key(u inventory.KernelUse) string {
	k := u.Subsystem + "\x00" + u.Object + "\x00" + u.Comm
	for _, a := range u.Algorithms {
		k += "\x00" + a.Use + "\x00" + a.Name
	}
	return k
}

func cstr[T int8 | uint8](b []T) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

// Quantum classifies a kernel algorithm name: "vulnerable" for classical
// public-key algorithms, "pq" for post-quantum ones, "" for everything else.
// Kernel names nest, e.g. "pkcs1(rsa,sha256)" or "ecdsa-nist-p256".
func Quantum(name string) string {
	for _, tok := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '(' || r == ')' || r == ',' || r == '-' || r == '_'
	}) {
		switch tok {
		case "mldsa", "mldsa44", "mldsa65", "mldsa87", "mlkem", "slhdsa":
			return "pq"
		case "rsa", "dh", "ecdh", "ecdsa", "ecrdsa", "curve25519", "x25519", "ed25519", "sm2", "ffdhe2048", "ffdhe3072", "ffdhe4096":
			return "vulnerable"
		}
	}
	return ""
}
