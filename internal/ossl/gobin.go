package ossl

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"sort"
	"strings"
)

// Go programs carry their own crypto, compiled in. The probes for them differ
// from the OpenSSL ones in three ways:
//
//   - the algorithm comes from which function was called, so nothing at all
//     is read from the process;
//   - only function entry is probed. A return probe rewrites the return
//     address on the stack, and the Go runtime moves and inspects stacks; a
//     Go program with return probes crashes. So operations are counted and
//     not timed;
//   - function names are the compiler's, not an API. They have changed
//     between Go releases and will again, and a function the compiler inlined
//     everywhere has no entry to probe. Each operation therefore lists the
//     functions that have implemented it, newest first, and the first one a
//     binary has is used. One that has none is not counted in that binary.

// flavorGo marks a Go target in an attach cookie; the kernel side counts the
// call and does nothing else.
const flavorGo = 16

// goTarget is one operation on one algorithm.
type goTarget struct {
	algorithm string
	op        uint64
	// funcs are alternatives, in order of preference. One ending in "["
	// matches every instantiation of a generic function with those leading
	// type arguments.
	funcs []string
	// fallback names a family ("ecdh") this target stands in for: it is
	// used only in a binary where no target of that family was found.
	family, fallback string
}

var goTargets = buildGoTargets()

func buildGoTargets() []goTarget {
	const fips, nistec = "crypto/internal/fips140/", "nistec."
	// How a curve appears among a generic function's type arguments.
	// Go 1.24 and later, then 1.20 to 1.23.
	shape := func(curve string) string { return "[go.shape.*" + fips + nistec + curve + "Point" }
	old := func(curve string) string { return "[*crypto/internal/" + nistec + curve + "Point]" }
	t := []goTarget{
		{algorithm: "X25519", op: opDerive, funcs: []string{"crypto/ecdh.(*x25519Curve).ecdh", "golang.org/x/crypto/curve25519.X25519", "vendor/golang.org/x/crypto/curve25519.X25519"}},
		{algorithm: "X25519", op: opKeygen, funcs: []string{"crypto/ecdh.(*x25519Curve).GenerateKey"}},
		{algorithm: "ED25519", op: opSign, funcs: []string{fips + "ed25519.signWithDom", fips + "ed25519.sign", "crypto/ed25519.sign"}},
		{algorithm: "ED25519", op: opVerify, funcs: []string{fips + "ed25519.verifyWithDom", fips + "ed25519.verify", "crypto/ed25519.verify"}},
		{algorithm: "ED25519", op: opKeygen, funcs: []string{fips + "ed25519.generateKey", "crypto/ed25519.GenerateKey"}},
		{algorithm: "RSA", op: opSign, funcs: []string{fips + "rsa.signPKCS1v15", fips + "rsa.SignPKCS1v15", "crypto/rsa.SignPKCS1v15"}},
		{algorithm: "RSA", op: opSign, funcs: []string{fips + "rsa.SignPSS", "crypto/rsa.signPSSWithSalt", "crypto/rsa.SignPSS"}},
		{algorithm: "RSA", op: opVerify, funcs: []string{fips + "rsa.verifyPKCS1v15", fips + "rsa.VerifyPKCS1v15", "crypto/rsa.VerifyPKCS1v15"}},
		{algorithm: "RSA", op: opVerify, funcs: []string{fips + "rsa.verifyPSS", fips + "rsa.VerifyPSS", "crypto/rsa.VerifyPSS"}},
		{algorithm: "RSA", op: opEncrypt, funcs: []string{fips + "rsa.EncryptOAEP", "crypto/rsa.EncryptOAEP"}},
		{algorithm: "RSA", op: opEncrypt, funcs: []string{"crypto/rsa.EncryptPKCS1v15"}},
		{algorithm: "RSA", op: opDecrypt, funcs: []string{fips + "rsa.DecryptOAEP", "crypto/rsa.decryptOAEP", "crypto/rsa.DecryptOAEP"}},
		{algorithm: "RSA", op: opDecrypt, funcs: []string{"crypto/rsa.decryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15"}},
		{algorithm: "RSA", op: opKeygen, funcs: []string{fips + "rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey", "crypto/rsa.GenerateKey"}},
		// Before Go 1.24 one function body served every NIST curve, so the
		// curve is not known there.
		{algorithm: "ECDSA", op: opSign, funcs: []string{"crypto/ecdsa.signNISTEC["}},
		{algorithm: "ECDSA", op: opVerify, funcs: []string{"crypto/ecdsa.verifyNISTEC["}},
		{algorithm: "ECDSA", op: opKeygen, funcs: []string{"crypto/ecdsa.generateNISTEC["}},
		// Curves outside the standard library's own implementations.
		{algorithm: "ECDSA", op: opSign, funcs: []string{"crypto/ecdsa.signLegacy"}},
		{algorithm: "ECDSA", op: opVerify, funcs: []string{"crypto/ecdsa.verifyLegacy"}},
		// Neither says which parameter set the key is.
		{algorithm: "ML-DSA", op: opSign, funcs: []string{fips + "mldsa.Sign"}},
		{algorithm: "ML-DSA", op: opSign, funcs: []string{fips + "mldsa.SignDeterministic"}},
		{algorithm: "ML-DSA", op: opVerify, funcs: []string{fips + "mldsa.Verify"}},
		// Go 1.23's unexported ML-KEM-768, used only by its TLS stack.
		{algorithm: "ML-KEM-768", op: opEncapsulate, funcs: []string{"crypto/internal/mlkem768.Encapsulate"}},
		{algorithm: "ML-KEM-768", op: opDecapsulate, funcs: []string{"crypto/internal/mlkem768.Decapsulate"}},
		{algorithm: "ML-KEM-768", op: opKeygen, funcs: []string{"crypto/internal/mlkem768.GenerateKey"}},
	}
	for _, c := range []string{"P224", "P256", "P384", "P521"} {
		name := "ECDSA-P-" + c[1:]
		t = append(t,
			goTarget{algorithm: name, op: opSign, funcs: []string{fips + "ecdsa.Sign" + shape(c) + ","}},
			goTarget{algorithm: name, op: opSign, funcs: []string{fips + "ecdsa.SignDeterministic" + shape(c) + ","}},
			goTarget{algorithm: name, op: opVerify, funcs: []string{fips + "ecdsa.Verify" + shape(c) + "]"}},
			goTarget{algorithm: name, op: opKeygen, funcs: []string{fips + "ecdsa.GenerateKey" + shape(c) + "]"}})
		if c == "P224" {
			continue // not offered for key agreement
		}
		name = "ECDH-P-" + c[1:]
		t = append(t,
			goTarget{algorithm: name, op: opDerive, family: "ecdh", funcs: []string{fips + "ecdh.ECDH" + shape(c) + "]", "crypto/ecdh.(*nistCurve" + old(c) + ").ecdh"}},
			goTarget{algorithm: name, op: opKeygen, family: "ecdh-keygen", funcs: []string{fips + "ecdh.GenerateKey" + shape(c) + "]", "crypto/ecdh.(*nistCurve" + old(c) + ").GenerateKey"}})
	}
	// The inner functions first: the exported ones are small enough to be
	// inlined into their callers. The 768 variants carry no number.
	for n, suffix := range map[string]string{"768": "", "1024": "1024"} {
		t = append(t,
			goTarget{algorithm: "ML-KEM-" + n, op: opEncapsulate, funcs: []string{fips + "mlkem.kemEncaps" + suffix, fips + "mlkem.(*EncapsulationKey" + n + ").Encapsulate"}},
			goTarget{algorithm: "ML-KEM-" + n, op: opDecapsulate, funcs: []string{fips + "mlkem.kemDecaps" + suffix, fips + "mlkem.(*DecapsulationKey" + n + ").Decapsulate"}},
			goTarget{algorithm: "ML-KEM-" + n, op: opKeygen, funcs: []string{fips + "mlkem.generateKey" + suffix, fips + "mlkem.GenerateKey" + n}})
	}
	// A stripped binary from Go 1.20 or 1.21 names every instantiation
	// "nistCurve[...]", so the curve is not known there.
	t = append(t,
		goTarget{algorithm: "ECDH", op: opDerive, fallback: "ecdh", funcs: []string{"crypto/ecdh.(*nistCurve[...]).ecdh"}},
		goTarget{algorithm: "ECDH", op: opKeygen, fallback: "ecdh-keygen", funcs: []string{"crypto/ecdh.(*nistCurve[...]).GenerateKey"}})
	for _, n := range []string{"44", "65", "87"} {
		t = append(t, goTarget{algorithm: "ML-DSA-" + n, op: opKeygen, funcs: []string{fips + "mldsa.GenerateKey" + n}})
	}
	return t
}

// goCookie packs a Go target for the kernel side: the operation, the Go
// marker, and the target's index where the OpenSSL probes put an algorithm ID.
func goCookie(target int) uint64 {
	return goTargets[target].op | flavorGo<<16 | uint64(target)<<24
}

// goFunctions lists a Go executable's functions with their addresses, from
// the table the runtime itself uses, which stripping does not remove.
func goFunctions(f *elf.File) map[string]uint64 {
	out := map[string]uint64{}
	if pcln, text := f.Section(".gopclntab"), f.Section(".text"); pcln != nil && text != nil {
		if data, err := pcln.Data(); err == nil {
			if tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, goTextStart(f, data, text.Addr))); err == nil {
				for _, fn := range tab.Funcs {
					out[fn.Name] = fn.Entry
				}
			}
		}
	}
	// The symbol table, where there is one, spells out type arguments that
	// older runtime tables abbreviate.
	syms, _ := f.Symbols()
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Section != elf.SHN_UNDEF {
			out[s.Name] = s.Value
		}
	}
	return out
}

// goTextStart returns the address the runtime's table counts function
// addresses from: where Go's own code starts. That is the start of .text
// only when Go linked the program itself. An external linker, used for cgo
// programs such as k3s, can put C code first, and addresses counted from
// .text then land inside other functions, where a probe crashes the
// program. Since Go 1.18 the table's header records the start, but it may be
// left for a relocation to fill, and read 0 from the file. The runtime's
// module record also holds it, and points at the table, so it is found by
// that pointer.
func goTextStart(f *elf.File, pcln []byte, text uint64) uint64 {
	if len(pcln) < 8 {
		return text
	}
	switch f.ByteOrder.Uint32(pcln) {
	case 0xfffffff0, 0xfffffff1: // Go 1.18 and 1.20 onwards
	default:
		return text // older tables hold whole addresses
	}
	ptr := int(pcln[7])
	if ptr != 8 && ptr != 4 {
		return text
	}
	word := func(b []byte) uint64 {
		if ptr == 8 {
			return f.ByteOrder.Uint64(b)
		}
		return uint64(f.ByteOrder.Uint32(b))
	}
	executable := func(addr uint64) bool {
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && addr >= p.Vaddr && addr < p.Vaddr+p.Memsz {
				return true
			}
		}
		return false
	}
	if at := 8 + 2*ptr; len(pcln) >= at+ptr {
		if start := word(pcln[at:]); start != 0 && executable(start) {
			return start
		}
	}
	// The module record begins with a pointer to the table, then six slices
	// (three words each), findfunctab, minpc, maxpc and text. It is in
	// .noptrdata, or since Go 1.26 a section of its own, .go.module.
	tab := f.Section(".gopclntab")
	if tab == nil {
		return text
	}
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_WRITE == 0 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		for i := 0; i+23*ptr <= len(data); i += ptr {
			if word(data[i:]) != tab.Addr {
				continue
			}
			minpc, start := word(data[i+20*ptr:]), word(data[i+22*ptr:])
			if start != 0 && start == minpc && executable(start) {
				return start
			}
		}
	}
	return text
}

// detectGo describes a Go executable's crypto functions, or returns a zero
// library for anything else.
func detectGo(path string, f *elf.File, offset func(addr uint64) (uint64, bool)) (lib library) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return lib
	}
	funcs := goFunctions(f)
	names := make([]string, 0, len(funcs))
	for name := range funcs {
		names = append(names, name)
	}
	sort.Strings(names)
	families, taken := map[string]bool{}, map[uint64]bool{}
	candidates := 0
	for _, fallbacks := range []bool{false, true} {
		for i, t := range goTargets {
			if (t.fallback != "") != fallbacks || (fallbacks && families[t.fallback]) {
				continue
			}
			for _, want := range t.funcs {
				found := false
				for _, name := range names {
					if !goMatch(name, want) {
						continue
					}
					// One function can go by two spellings of its name.
					if off, ok := offset(funcs[name]); ok && !taken[off] {
						taken[off] = true
						candidates++
						// A probe goes only where a Go function's
						// prologue is: one placed inside an instruction
						// would crash the program.
						past := pastStackCheck(f, off)
						if past == 0 {
							continue
						}
						off += past
						lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, name), append(lib.offsets, off), append(lib.cookies, goCookie(i))
						found = true
					}
				}
				if found {
					if t.family != "" {
						families[t.family] = true
					}
					break
				}
			}
		}
	}
	// Bytes inside a function can look like a prologue by chance. Where most
	// addresses show none, they are wrong, and so may be the rest: the
	// program is not probed.
	if len(lib.offsets) == 0 || len(lib.offsets)*2 < candidates {
		return library{}
	}
	lib.flavor, lib.version = flavorGo, info.GoVersion
	return lib
}

// goMatch reports whether a function is the one a target names: the same
// name, or, for a name left open after its first type arguments, an
// instantiation of it (and not a closure or method inside one).
func goMatch(name, want string) bool {
	if name == want {
		return true
	}
	if !strings.HasSuffix(want, "[") && !strings.HasSuffix(want, ",") {
		return false
	}
	rest, ok := strings.CutPrefix(name, want)
	return ok && strings.HasSuffix(rest, "]") && !strings.Contains(rest, "].")
}

// pastStackCheck returns how many bytes into a Go function its stack check
// ends. A Go function begins by comparing the stack pointer with the stack's
// limit; if there is too little room it calls the runtime to grow the stack
// and then starts again from its first instruction. A probe on that first
// instruction would count such a call twice, and a goroutine's first calls
// are exactly where stacks grow. So the probe goes after the check. Where the
// prologue is not one of the forms known here, 0 is returned and the
// function is not probed: the address may not be a function's start at all.
func pastStackCheck(f *elf.File, off uint64) uint64 {
	var b [32]byte
	n := 0
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && off >= p.Off && off < p.Off+p.Filesz {
			n, _ = p.ReadAt(b[:], int64(off-p.Off))
		}
	}
	code := b[:n]
	switch f.Machine {
	case elf.EM_X86_64:
		i := 0
		switch {
		case bytes.HasPrefix(code, []byte{0x49, 0x3b, 0x66, 0x10}): // cmp 0x10(%r14),%rsp
			i = 4
		case bytes.HasPrefix(code, []byte{0x4c, 0x8d, 0x64, 0x24}) && bytes.HasPrefix(code[min(5, n):], []byte{0x4d, 0x3b, 0x66, 0x10}):
			i = 9 // lea disp8(%rsp),%r12; cmp 0x10(%r14),%r12
		case bytes.HasPrefix(code, []byte{0x4c, 0x8d, 0xa4, 0x24}) && bytes.HasPrefix(code[min(8, n):], []byte{0x4d, 0x3b, 0x66, 0x10}):
			i = 12 // the same with a 32-bit displacement
		default:
			return 0
		}
		switch {
		case i+2 <= n && code[i] == 0x76: // jbe, short
			return uint64(i + 2)
		case i+6 <= n && code[i] == 0x0f && code[i+1] == 0x86: // jbe, near
			return uint64(i + 6)
		}
	case elf.EM_AARCH64:
		// ldr x16, [x28, #16]; (sub x17, sp, #frame;) cmp; b.ls
		if n < 16 || binary.LittleEndian.Uint32(code) != 0xf9400b90 {
			return 0
		}
		for i := 4; i+4 <= 20 && i+4 <= n; i += 4 {
			if ins := binary.LittleEndian.Uint32(code[i:]); ins&0xff00001f == 0x54000009 { // b.ls
				return uint64(i + 4)
			}
		}
	}
	return 0
}
