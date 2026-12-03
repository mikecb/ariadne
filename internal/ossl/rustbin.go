package ossl

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Rust programs carry their crypto compiled in, like Go programs, but from
// one of several libraries: aws-lc-rs (AWS-LC, a C library, behind a Rust
// API), ring (C and assembly primitives under Rust), or the pure-Rust
// RustCrypto crates. The probes for them:
//
//   - name the algorithm by which function was called, as the Go probes do,
//     so nothing is read from the process;
//   - have return probes, which Rust code tolerates, so operations are timed.
//     As with OpenSSL only the outermost probed call on a thread is recorded,
//     which lets one operation list every function that can implement it;
//   - find functions through the ELF symbol table, the only place they are
//     named. A stripped executable cannot be probed at all.
//
// Where one function serves several curves, the curve comes from a marker:
// a function reached only for that curve, probed at entry, which labels the
// operation it is called from.

// flavorNamed marks such a target in an attach cookie.
const flavorNamed = 17

// markerBit marks a marker's cookie.
const markerBit = 1 << 42

// namedTarget is one operation on one algorithm in one library.
type namedTarget struct {
	library   string
	algorithm string
	op        uint64
	// curve: the algorithm is completed by a marker, "ECDSA" to
	// "ECDSA-P-256". Without one it is reported as it stands.
	curve bool
	// funcs are all probed. A C function is named without the prefix its
	// library's build adds, and can be followed by ":" and the number of
	// the argument that is the EC_KEY whose curve completes the algorithm.
	// A Rust function is named by its path, as "a::b::f", "<a::b::Type>::f"
	// or "<a::b::Type as c::Trait>::f".
	funcs []string
}

// namedMarker completes an algorithm: for the call one of its functions is
// reached from, or for a key that points at its object.
type namedMarker struct {
	library, name string
	funcs         []string
	// object is a variable's symbol: AWS-LC keeps each built-in curve in
	// one, and every key on that curve points at it.
	object string
}

// The libraries, and the prefix each puts on its C symbols, which carries
// the version of the crate that built it.
var namedPrefixes = []struct {
	library string
	re      *regexp.Regexp
}{
	{"aws-lc", regexp.MustCompile(`^aws_lc_(?:fips_)?(\d+)_(\d+)_(\d+)_`)},
	{"ring", regexp.MustCompile(`^ring_core_(\d+)_(\d+)_(\d+)_+`)},
}

var namedTargets, namedMarkers = buildNamedTargets()

func buildNamedTargets() (t []namedTarget, m []namedMarker) {
	// AWS-LC, as aws-lc-rs builds it. The functions are the lowest ones
	// that still say which operation this is; the EVP layer above them
	// would need the library's struct layouts to name the algorithm.
	const lc = "aws-lc"
	t = append(t,
		namedTarget{lc, "X25519", opKeygen, false, []string{"X25519_keypair"}},
		namedTarget{lc, "X25519", opDerive, false, []string{"X25519"}},
		namedTarget{lc, "ED25519", opKeygen, false, []string{"ED25519_keypair", "ED25519_keypair_from_seed"}},
		namedTarget{lc, "ED25519", opSign, false, []string{"ED25519_sign", "ED25519ctx_sign", "ED25519ph_sign", "ED25519ph_sign_digest"}},
		namedTarget{lc, "ED25519", opVerify, false, []string{"ED25519_verify", "ED25519ctx_verify", "ED25519ph_verify", "ED25519ph_verify_digest"}},
		// Only functions whose arguments are part of the library's public
		// interface, since the curve is found through one of them.
		namedTarget{lc, "EC", opKeygen, true, []string{"EC_KEY_generate_key:1", "EC_KEY_generate_key_fips:1"}},
		namedTarget{lc, "ECDH", opDerive, true, []string{"ECDH_compute_key:4", "ECDH_compute_key_fips:4", "ECDH_compute_shared_secret:4"}},
		namedTarget{lc, "ECDSA", opSign, true, []string{"ECDSA_sign:6", "ECDSA_do_sign:3"}},
		namedTarget{lc, "ECDSA", opVerify, true, []string{"ECDSA_verify:6", "ECDSA_do_verify:4"}},
		namedTarget{lc, "RSA", opKeygen, false, []string{"RSA_generate_key_ex", "RSA_generate_key_fips"}},
		namedTarget{lc, "RSA", opSign, false, []string{"RSA_sign", "RSA_sign_pss_mgf1", "RSA_sign_raw", "rsa_digestsign_no_self_test"}},
		namedTarget{lc, "RSA", opVerify, false, []string{"RSA_verify", "RSA_verify_pss_mgf1", "RSA_verify_raw", "rsa_digestverify_no_self_test"}},
		namedTarget{lc, "RSA", opEncrypt, false, []string{"RSA_encrypt", "RSA_public_encrypt"}},
		namedTarget{lc, "RSA", opDecrypt, false, []string{"RSA_decrypt", "RSA_private_decrypt"}},
	)
	for _, k := range []string{"512", "768", "1024"} {
		f := "ml_kem_" + k + "_"
		t = append(t,
			namedTarget{lc, "ML-KEM-" + k, opKeygen, false, []string{f + "keypair", f + "keypair_deterministic", f + "keypair_deterministic_no_self_test"}},
			namedTarget{lc, "ML-KEM-" + k, opEncapsulate, false, []string{f + "encapsulate", f + "encapsulate_deterministic", f + "encapsulate_deterministic_no_self_test"}},
			namedTarget{lc, "ML-KEM-" + k, opDecapsulate, false, []string{f + "decapsulate", f + "decapsulate_no_self_test"}})
	}
	for _, k := range []string{"44", "65", "87"} {
		f := "ml_dsa_" + k + "_"
		t = append(t,
			namedTarget{lc, "ML-DSA-" + k, opKeygen, false, []string{f + "keypair", f + "keypair_internal"}},
			namedTarget{lc, "ML-DSA-" + k, opSign, false, []string{f + "sign", f + "sign_internal", f + "extmu_sign"}},
			namedTarget{lc, "ML-DSA-" + k, opVerify, false, []string{f + "verify", f + "verify_internal", f + "extmu_verify"}})
	}

	// ring. Its algorithms are tables of function pointers, so the
	// functions in them cannot have been inlined away.
	const r, suiteB, ed = "ring", "ring::ec::suite_b::", "ring::ec::curve25519::ed25519::"
	t = append(t,
		namedTarget{r, "X25519", opKeygen, false, []string{"ring::ec::curve25519::x25519::x25519_generate_private_key"}},
		namedTarget{r, "X25519", opDerive, false, []string{"ring::ec::curve25519::x25519::x25519_ecdh"}},
		namedTarget{r, "EC-P-256", opKeygen, false, []string{suiteB + "curve::p256_generate_private_key"}},
		namedTarget{r, "EC-P-384", opKeygen, false, []string{suiteB + "curve::p384_generate_private_key"}},
		namedTarget{r, "ECDH-P-256", opDerive, false, []string{suiteB + "ecdh::p256_ecdh"}},
		namedTarget{r, "ECDH-P-384", opDerive, false, []string{suiteB + "ecdh::p384_ecdh"}},
		namedTarget{r, "ECDSA", opKeygen, true, []string{"<" + suiteB + "ecdsa::signing::EcdsaKeyPair>::generate_pkcs8"}},
		namedTarget{r, "ECDSA", opSign, true, []string{"<" + suiteB + "ecdsa::signing::EcdsaKeyPair>::sign", "<" + suiteB + "ecdsa::signing::EcdsaKeyPair>::sign_digest"}},
		namedTarget{r, "ECDSA", opVerify, true, []string{"<" + suiteB + "ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			"<" + suiteB + "ecdsa::verification::EcdsaVerificationAlgorithm>::verify_digest"}},
		namedTarget{r, "ED25519", opKeygen, false, []string{"<" + ed + "signing::Ed25519KeyPair>::generate_pkcs8"}},
		namedTarget{r, "ED25519", opSign, false, []string{"<" + ed + "signing::Ed25519KeyPair>::sign"}},
		namedTarget{r, "ED25519", opVerify, false, []string{"<" + ed + "verification::EdDSAParameters as ring::signature::VerificationAlgorithm>::verify"}},
		namedTarget{r, "RSA", opSign, false, []string{"<ring::rsa::keypair::KeyPair>::sign", "<ring::rsa::keypair::KeyPair>::rsa_private_in_place"}},
		namedTarget{r, "RSA", opVerify, false, []string{"<ring::rsa::RsaParameters as ring::signature::VerificationAlgorithm>::verify", "ring::rsa::verification::verify_rsa_"}},
	)
	m = append(m,
		namedMarker{library: r, name: "P-256", funcs: []string{suiteB + "ops::p256::p256_point_mul_base_impl", suiteB + "ops::p256::twin_mul_nistz256", suiteB + "ops::p256::p256_scalar_inv_to_mont", "p256_point_mul", "p256_point_mul_base", "p256_point_mul_base_vartime"}},
		namedMarker{library: r, name: "P-384", funcs: []string{suiteB + "ops::p384::p384_point_mul_base_impl", suiteB + "ops::p384::p384_scalar_inv_to_mont", "p384_point_mul"}},
		namedMarker{library: lc, name: "P-224", object: "EC_group_p224_storage"},
		namedMarker{library: lc, name: "P-256", object: "EC_group_p256_storage"},
		namedMarker{library: lc, name: "P-384", object: "EC_group_p384_storage"},
		namedMarker{library: lc, name: "P-521", object: "EC_group_p521_storage"},
		namedMarker{library: lc, name: "secp256k1", object: "EC_group_secp256k1_storage"},
	)
	return t, m
}

// namedCookie packs a target, or a marker, for the kernel side.
func namedCookie(target int, keyArg uint64) uint64 {
	return namedTargets[target].op | keyArg<<8 | flavorNamed<<16 | uint64(target)<<24
}

func markerCookie(marker int) uint64 {
	return flavorNamed<<16 | uint64(marker+1)<<24 | markerBit
}

// namedAlgorithm turns the kernel side's key back into a library and an
// algorithm.
func namedAlgorithm(nid int32) (library, algorithm string, op uint32, ok bool) {
	target, mark := int(nid&0xffff), int(nid>>16)
	if nid < 0 || target >= len(namedTargets) {
		return "", "", 0, false
	}
	t := namedTargets[target]
	algorithm = t.algorithm
	if t.curve && mark >= 1 && mark <= len(namedMarkers) && namedMarkers[mark-1].library == t.library {
		algorithm += "-" + namedMarkers[mark-1].name
	}
	return t.library, algorithm, uint32(t.op), true
}

// detectNamed describes the Rust crypto in an executable, or returns a zero
// library where there is none or the symbols have been stripped.
func detectNamed(f *elf.File, offset func(addr uint64) (uint64, bool)) (lib library) {
	syms, _ := f.Symbols()
	// Each library's functions, by the name a target would use.
	type fn struct {
		addr uint64
		name string
	}
	c := map[string]map[string]fn{} // C symbols, prefix removed
	var rust []elf.Symbol
	versions := map[string]string{}
	objects := map[string]uint64{}
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) == elf.STT_OBJECT && s.Value != 0 {
			for _, p := range namedPrefixes {
				if m := p.re.FindString(s.Name); m != "" {
					objects[p.library+" "+s.Name[len(m):]] = s.Value
				}
			}
		}
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || s.Value == 0 {
			continue
		}
		if strings.HasPrefix(s.Name, "_R") || strings.HasPrefix(s.Name, "_ZN") {
			rust = append(rust, s)
			continue
		}
		for _, p := range namedPrefixes {
			if m := p.re.FindStringSubmatch(s.Name); m != nil {
				if c[p.library] == nil {
					c[p.library] = map[string]fn{}
				}
				c[p.library][s.Name[len(m[0]):]] = fn{s.Value, s.Name}
				versions[p.library] = m[1] + "." + m[2] + "." + m[3]
			}
		}
	}
	if len(versions) == 0 {
		return lib
	}
	taken := map[uint64]bool{}
	find := func(library string, funcs []string, add func(name string, off, keyArg uint64)) {
		for _, want := range funcs {
			if !strings.Contains(want, "::") {
				want, arg, _ := strings.Cut(want, ":")
				keyArg, _ := strconv.ParseUint(arg, 10, 8)
				if s, ok := c[library][want]; ok {
					if off, ok := offset(s.addr); ok && !taken[off] {
						taken[off] = true
						add(s.name, off, keyArg)
					}
				}
				continue
			}
			spec := parseRustPath(want)
			for _, s := range rust {
				if !spec.match(s.Name) {
					continue
				}
				if off, ok := offset(s.Value); ok && !taken[off] {
					taken[off] = true
					add(s.Name, off, 0)
				}
			}
		}
	}
	for i, t := range namedTargets {
		if versions[t.library] == "" {
			continue
		}
		find(t.library, t.funcs, func(name string, off, keyArg uint64) {
			lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, name), append(lib.offsets, off), append(lib.cookies, namedCookie(i, keyArg))
		})
	}
	if len(lib.offsets) == 0 {
		return library{}
	}
	for i, mk := range namedMarkers {
		if versions[mk.library] == "" {
			continue
		}
		find(mk.library, mk.funcs, func(name string, off, _ uint64) {
			lib.markSymbols, lib.markOffsets, lib.markCookies = append(lib.markSymbols, name), append(lib.markOffsets, off), append(lib.markCookies, markerCookie(i))
		})
		if addr, ok := objects[mk.library+" "+mk.object]; ok && mk.object != "" {
			if lib.objects == nil {
				lib.objects = map[uint64]uint32{}
			}
			lib.objects[addr] = uint32(i + 1)
		}
	}
	lib.flavor, lib.versions, lib.entry = flavorNamed, versions, f.Entry
	return lib
}

// rustPath is a Rust function's path, taken apart for comparison with
// mangled symbol names. Both manglings spell a path as its identifiers, each
// preceded by its length, so a function can be recognised without
// demangling: by its identifiers appearing in order and its own name coming
// last. That also leaves out closures and nested items, whose names follow
// their parent's.
type rustPath struct {
	idents []string // of the function's own path, or of its type's
	trait  []string // of the trait, for "<T as Trait>::f"
	name   string
	method bool
}

func parseRustPath(s string) rustPath {
	var p rustPath
	if rest, ok := strings.CutPrefix(s, "<"); ok {
		inner, name, _ := strings.Cut(rest, ">::")
		typ, trait, _ := strings.Cut(inner, " as ")
		p.idents, p.name, p.method = strings.Split(typ, "::"), name, true
		if trait != "" {
			p.trait = strings.Split(trait, "::")
		}
		return p
	}
	parts := strings.Split(s, "::")
	p.idents, p.name = parts[:len(parts)-1], parts[len(parts)-1]
	return p
}

var (
	legacyHash = regexp.MustCompile(`17h[0-9a-f]{16}E$`)
	llvmSuffix = regexp.MustCompile(`\.llvm\.\d+$`)
)

func lenPrefixed(ident string) string { return strconv.Itoa(len(ident)) + ident }

func (p rustPath) match(sym string) bool {
	sym = llvmSuffix.ReplaceAllString(sym, "")
	tail := lenPrefixed(p.name)
	if strings.HasPrefix(sym, "_ZN") {
		// Legacy: _ZN4ring2ec7suite_b4ecdh9p256_ecdh17h<hash>E, and for a
		// trait method _ZN<n>_$LT$a..b..Type$u20$as$u20$c..Trait$GT$1f17h<hash>E.
		loc := legacyHash.FindStringIndex(sym)
		if loc == nil {
			return false
		}
		body := sym[3:loc[0]]
		if p.trait != nil {
			return strings.HasSuffix(body, "$LT$"+strings.Join(p.idents, "..")+"$u20$as$u20$"+strings.Join(p.trait, "..")+"$GT$"+tail)
		}
		want := ""
		for _, id := range p.idents {
			want += lenPrefixed(id)
		}
		return body == want+tail
	}
	// v0: _RNvNtNtNtCs<hash>_4ring2ec7suite_b4ecdh9p256_ecdh. A value
	// (Nv) that is not generic; the crate's name follows its hash.
	if !strings.HasPrefix(sym, "_RNv") || !strings.HasSuffix(sym, tail) {
		return false
	}
	rest := sym[:len(sym)-len(tail)]
	for i, id := range p.idents {
		want := lenPrefixed(id)
		if i == 0 {
			want = "_" + want
		}
		at := strings.Index(rest, want)
		if at < 0 {
			return false
		}
		rest = rest[at+len(want):]
	}
	if p.trait != nil {
		return strings.HasSuffix(rest, lenPrefixed(p.trait[len(p.trait)-1]))
	}
	return rest == ""
}

// loadBias returns the difference between where a process's executable runs
// and the addresses in its file, from the entry point the kernel gave it.
func loadBias(proc string, pid int, entry uint64) (uint64, bool) {
	raw, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "auxv"))
	if err != nil {
		return 0, false
	}
	const atEntry = 9
	for ; len(raw) >= 16; raw = raw[16:] {
		if binary.NativeEndian.Uint64(raw) == atEntry {
			return binary.NativeEndian.Uint64(raw[8:]) - entry, true
		}
	}
	return 0, false
}
