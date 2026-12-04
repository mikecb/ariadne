package ossl

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// GnuTLS and NSS are shared libraries whose public-key operations can be
// probed through functions they export, so unlike Rust programs and
// BoringSSL they are probed even when stripped, as distributions ship them.
//
// GnuTLS does its public-key arithmetic with Nettle (libhogweed), whose
// exported functions each name an operation and algorithm, as BoringSSL's
// do. The probes are on Nettle, so they also count other programs that use
// Nettle directly; operations are reported as Nettle's. Where one function
// serves several curves, the key passed to it points at the curve, one of
// the curve objects Nettle exports.
//
// NSS does its arithmetic in a library (freebl) that exports nothing to
// probe, behind a PKCS#11 module (softokn) that exports only its function
// table. What NSS exports is its PK11 interface, which NSS's own TLS uses
// and through which every NSS application reaches a key. Those functions
// take a PKCS#11 mechanism number, or a key whose type says the algorithm,
// and a public key carries its curve. They are read from NSS's public
// structures, which keep their layout across releases.

// nettleTargets are Nettle's public-key functions, by their exported names.
func nettleTargets() (t []namedTarget) {
	const n = "nettle"
	var rsaSign, rsaVerify []string
	for _, h := range []string{"md5", "sha1", "sha256", "sha512"} {
		rsaSign = append(rsaSign, "nettle_rsa_"+h+"_sign", "nettle_rsa_"+h+"_sign_tr", "nettle_rsa_"+h+"_sign_digest", "nettle_rsa_"+h+"_sign_digest_tr")
		rsaVerify = append(rsaVerify, "nettle_rsa_"+h+"_verify", "nettle_rsa_"+h+"_verify_digest")
	}
	var oaepEnc, oaepDec []string
	for _, h := range []string{"sha256", "sha384", "sha512"} {
		rsaSign = append(rsaSign, "nettle_rsa_pss_"+h+"_sign_digest_tr")
		rsaVerify = append(rsaVerify, "nettle_rsa_pss_"+h+"_verify_digest")
		oaepEnc = append(oaepEnc, "nettle_rsa_oaep_"+h+"_encrypt")
		oaepDec = append(oaepDec, "nettle_rsa_oaep_"+h+"_decrypt")
	}
	return []namedTarget{
		nt(n, "RSA", opKeygen, false, []string{"nettle_rsa_generate_keypair"}),
		nt(n, "RSA", opSign, false, append([]string{"nettle_rsa_pkcs1_sign", "nettle_rsa_pkcs1_sign_tr"}, rsaSign...)),
		nt(n, "RSA", opVerify, false, append([]string{"nettle_rsa_pkcs1_verify"}, rsaVerify...)),
		nt(n, "RSA", opEncrypt, false, append([]string{"nettle_rsa_encrypt"}, oaepEnc...)),
		nt(n, "RSA", opDecrypt, false, append([]string{"nettle_rsa_decrypt", "nettle_rsa_decrypt_tr", "nettle_rsa_sec_decrypt"}, oaepDec...)),
		nt(n, "DSA", opKeygen, false, []string{"nettle_dsa_generate_keypair"}),
		nt(n, "DSA", opSign, false, []string{"nettle_dsa_sign", "nettle_dsa_sha1_sign", "nettle_dsa_sha1_sign_digest", "nettle_dsa_sha256_sign", "nettle_dsa_sha256_sign_digest"}),
		nt(n, "DSA", opVerify, false, []string{"nettle_dsa_verify", "nettle_dsa_sha1_verify", "nettle_dsa_sha1_verify_digest", "nettle_dsa_sha256_verify", "nettle_dsa_sha256_verify_digest"}),
		// The first argument of each is a key or point, whose first field
		// is its curve.
		nt(n, "EC", opKeygen, true, []string{"nettle_ecdsa_generate_keypair:1"}),
		nt(n, "ECDSA", opSign, true, []string{"nettle_ecdsa_sign:1"}),
		nt(n, "ECDSA", opVerify, true, []string{"nettle_ecdsa_verify:1"}),
		nt(n, "ECDH", opDerive, true, []string{"nettle_ecc_point_mul:1"}),
		nt(n, "X25519", opKeygen, false, []string{"nettle_curve25519_mul_g"}),
		nt(n, "X25519", opDerive, false, []string{"nettle_curve25519_mul"}),
		nt(n, "X448", opKeygen, false, []string{"nettle_curve448_mul_g"}),
		nt(n, "X448", opDerive, false, []string{"nettle_curve448_mul"}),
		// Deriving the public key is the step of an EdDSA key generation
		// that is public-key work; GnuTLS also does it when it loads a key.
		nt(n, "ED25519", opKeygen, false, []string{"nettle_ed25519_sha512_public_key"}),
		nt(n, "ED25519", opSign, false, []string{"nettle_ed25519_sha512_sign"}),
		nt(n, "ED25519", opVerify, false, []string{"nettle_ed25519_sha512_verify"}),
		nt(n, "ED448", opKeygen, false, []string{"nettle_ed448_shake256_public_key"}),
		nt(n, "ED448", opSign, false, []string{"nettle_ed448_shake256_sign"}),
		nt(n, "ED448", opVerify, false, []string{"nettle_ed448_shake256_verify"}),
	}
}

// nettleMarkers are Nettle's curve objects.
func nettleMarkers() (m []namedMarker) {
	for _, c := range [][2]string{{"192r1", "P-192"}, {"224r1", "P-224"}, {"256r1", "P-256"}, {"384r1", "P-384"}, {"521r1", "P-521"}} {
		m = append(m, namedMarker{library: "nettle", name: c[1], object: "_nettle_secp_" + c[0]})
	}
	return m
}

// leancryptoTargets are leancrypto's ML-KEM and ML-DSA functions, which
// GnuTLS uses where it is built with leancrypto. GnuTLS calls the generic
// ones, which take the parameter set as an argument (key generation) or
// in the first field of a key, ciphertext or signature; the per-set ones
// are named by it.
func leancryptoTargets() (t []namedTarget) {
	const lc = "leancrypto"
	set := func(alg string, op uint64, value bool, funcs ...string) namedTarget {
		return namedTarget{library: lc, algorithm: alg, op: op, set: "lc-" + alg, setValue: value, funcs: funcs}
	}
	t = append(t,
		set("ML-KEM", opKeygen, true, "lc_kyber_keypair:4", "lc_kyber_keypair_from_seed:5"),
		set("ML-KEM", opEncapsulate, false, "lc_kyber_enc:3", "lc_kyber_enc_kdf:4"),
		set("ML-KEM", opDecapsulate, false, "lc_kyber_dec:3", "lc_kyber_dec_kdf:4"),
		set("ML-DSA", opKeygen, true, "lc_dilithium_keypair:4", "lc_dilithium_keypair_from_seed:5"),
		set("ML-DSA", opSign, false, "lc_dilithium_sign:4", "lc_dilithium_sign_ctx:5", "lc_dilithium_sign_final:3"),
		set("ML-DSA", opVerify, false, "lc_dilithium_verify:4", "lc_dilithium_verify_ctx:5", "lc_dilithium_verify_final:3"),
	)
	for _, k := range []string{"512", "768", "1024"} {
		t = append(t, nt(lc, "ML-KEM-"+k, opKeygen, false, []string{"lc_kyber_" + k + "_keypair"}))
	}
	for _, k := range []string{"44", "65", "87"} {
		f := "lc_dilithium_" + k + "_"
		t = append(t,
			nt(lc, "ML-DSA-"+k, opKeygen, false, []string{f + "keypair"}),
			nt(lc, "ML-DSA-"+k, opSign, false, []string{f + "sign", f + "sign_ctx", f + "sign_final"}),
			nt(lc, "ML-DSA-"+k, opVerify, false, []string{f + "verify", f + "verify_ctx", f + "verify_final"}))
	}
	return t
}

// setNames name the variants a set target reads (see namedTarget.set), by
// their numbers in each library's enum.
var setNames = map[string]map[uint32]string{
	// lc_kyber_type, lc_dilithium_type.
	"lc-ML-KEM": {1: "1024", 2: "768", 3: "512"},
	"lc-ML-DSA": {1: "87", 2: "65", 3: "44"},
	// mbedtls_ecp_group_id.
	"mbedtls-ec": {1: "P-192", 2: "P-224", 3: "P-256", 4: "P-384", 5: "P-521",
		6: "brainpoolP256r1", 7: "brainpoolP384r1", 8: "brainpoolP512r1", 9: "X25519",
		10: "secp192k1", 11: "secp224k1", 12: "secp256k1", 13: "X448"},
	// ecc_curve_id.
	"wolfssl-ec": {1: "P-192", 7: "P-256", 14: "P-224", 15: "P-384", 16: "P-521",
		20: "secp256k1", 24: "brainpoolP256r1", 26: "brainpoolP384r1", 27: "brainpoolP512r1",
		28: "SM2", 29: "X25519", 30: "X448"},
	// MlKemKey.type; before 5.8 the KyberKey functions' 0 to 2 may be
	// round 3 Kyber or ML-KEM.
	"wolfssl-mlkem": {0: "512", 1: "768", 2: "1024", 0x10: "KYBER512", 0x11: "KYBER768", 0x12: "KYBER1024"},
	"wolfssl-kyber": {0: "512", 1: "768", 2: "1024"},
	// dilithium_key.level.
	"wolfssl-mldsa": {2: "44", 3: "65", 5: "87"},
}

// withVariant completes an algorithm with its variant: "ECDSA" and "P-256"
// are "ECDSA-P-256". A variant that is an algorithm of its own, as X25519
// is of "ECDH", replaces it; so does a full name.
func withVariant(alg, variant string) string {
	switch {
	case variant == "X25519" || variant == "X448" || variant == "SM2" || strings.HasPrefix(variant, "KYBER"):
		return variant
	case alg == "KYBER":
		return "KYBER" + variant + "/ML-KEM-" + variant
	}
	return alg + "-" + variant
}

// detectShared describes Nettle's libhogweed, leancrypto, NSS's libnss3,
// libgcrypt, libsodium, Mbed TLS's libmbedcrypto or libwolfssl, or returns
// a zero library for any other file.
func detectShared(f *elf.File, path string, offset func(addr uint64) (uint64, bool)) library {
	names, _ := f.DynString(elf.DT_SONAME)
	if len(names) == 0 {
		return library{}
	}
	switch {
	case strings.HasPrefix(names[0], "libhogweed.so"):
		return detectExports(f, path, offset, "nettle", "libhogweed.so.")
	case strings.HasPrefix(names[0], "libnettle.so"):
		return detectNettle(f, path, offset)
	case strings.HasPrefix(names[0], "libleancrypto"):
		return detectExports(f, path, offset, "leancrypto", "")
	case names[0] == "libnss3.so":
		return detectNSS(f, offset)
	case strings.HasPrefix(names[0], "libgcrypt.so"):
		return detectGcrypt(f, offset)
	case strings.HasPrefix(names[0], "libsodium.so"):
		return detectExports(f, path, offset, "libsodium", "")
	case strings.HasPrefix(names[0], "libmbedcrypto.so"):
		return detectExports(f, path, offset, "mbedtls", "")
	case strings.HasPrefix(names[0], "libwolfssl.so"):
		return detectExports(f, path, offset, "wolfssl", "")
	}
	return library{}
}

// detectExports finds one library's named targets among a shared library's
// exports, and its markers' objects. Its version is taken from the file's
// name after prefix, or after ".so." without one.
func detectExports(f *elf.File, path string, offset func(addr uint64) (uint64, bool), name, prefix string) (lib library) {
	syms, _ := f.DynamicSymbols()
	funcs, objects := map[string]uint64{}, map[string]uint64{}
	for _, s := range syms {
		if s.Section == elf.SHN_UNDEF || s.Value == 0 {
			continue
		}
		switch elf.ST_TYPE(s.Info) {
		case elf.STT_FUNC:
			funcs[s.Name] = s.Value
		case elf.STT_OBJECT:
			objects[s.Name] = s.Value
		}
	}
	taken := map[uint64]bool{}
	for i, t := range namedTargets {
		if t.library != name {
			continue
		}
		for _, want := range t.funcs {
			fn, arg, _ := strings.Cut(want, ":")
			keyArg, _ := strconv.ParseUint(arg, 10, 8)
			if addr, ok := funcs[fn]; ok {
				if off, ok := offset(addr); ok && !taken[off] {
					taken[off] = true
					lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, fn), append(lib.offsets, off), append(lib.cookies, namedCookie(i, keyArg, 0))
				}
			}
		}
	}
	if len(lib.offsets) == 0 {
		return library{}
	}
	for i, mk := range namedMarkers {
		if addr, ok := objects[mk.object]; ok && mk.library == name && mk.object != "" {
			if lib.objects == nil {
				lib.objects = map[uint64]uint32{}
			}
			lib.objects[addr] = uint32(i + 1)
		}
	}
	// The file's name carries the library's version: libhogweed's own,
	// which moves with Nettle's (6.8 is Nettle 3.9), and leancrypto's
	// release. The soname carries only the ABI. A process's maps name the
	// file itself, not the link to it; a path given by hand may be the
	// link. (Not resolved whole: under /proc/PID/root that would leave the
	// process's root.)
	base := filepath.Base(path)
	if target, err := os.Readlink(path); err == nil {
		base = filepath.Base(target)
	}
	version := ""
	if prefix != "" {
		version = strings.TrimPrefix(base, prefix)
	} else if _, v, ok := strings.Cut(base, ".so."); ok {
		version = v
	}
	if !regexp.MustCompile(`^\d+(\.\d+)*$`).MatchString(version) {
		version = ""
	}
	// Where the file's name carries only the ABI, the release is in the
	// library's read-only data.
	if re := otherVersions[name]; re != nil {
		version = ""
		if sec := f.Section(".rodata"); sec != nil {
			if data, err := sec.Data(); err == nil {
				for _, str := range bytes.Split(data, []byte{0}) {
					if m := re.FindSubmatch(str); m != nil {
						version = string(m[1])
						break
					}
				}
			}
		}
	}
	lib.flavor, lib.versions, lib.shared = flavorNamed, map[string]string{name: version}, true
	lib.base = firstLoad(f)
	if code, ok := map[string]byte{"libsodium": symSodium, "mbedtls": symMbedTLS, "wolfssl": symWolfSSL}[name]; ok {
		lib.addLibSym(code, funcs, offset, version)
	}
	return lib
}

// detectNettle describes libnettle, where Nettle keeps its ciphers and
// digests (and libhogweed its public-key algorithms). Its version is
// reported as libhogweed's, whose major number is always two less: both
// count Nettle's releases.
func detectNettle(f *elf.File, path string, offset func(addr uint64) (uint64, bool)) (lib library) {
	lib.addLibSym(symNettle, exportedFuncs(f), offset, "")
	if len(lib.symOffsets)+len(lib.winOffsets) == 0 {
		return library{}
	}
	base := filepath.Base(path)
	if target, err := os.Readlink(path); err == nil {
		base = filepath.Base(target)
	}
	version := ""
	if _, v, ok := strings.Cut(base, "libnettle.so."); ok {
		major, rest, _ := strings.Cut(v, ".")
		if n, err := strconv.Atoi(major); err == nil && n > 2 && regexp.MustCompile(`^\d+(\.\d+)*$`).MatchString(rest) {
			version = strconv.Itoa(n-2) + "." + rest
		}
	}
	lib.flavor, lib.versions, lib.shared = flavorNamed, map[string]string{"nettle": version}, true
	lib.base = firstLoad(f)
	return lib
}

// exportedFuncs maps a shared library's exported functions to addresses.
func exportedFuncs(f *elf.File) map[string]uint64 {
	syms, _ := f.DynamicSymbols()
	funcs := map[string]uint64{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF && s.Value != 0 && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			// Versioned names come back without their version.
			funcs[s.Name] = s.Value
		}
	}
	return funcs
}

// firstLoad is the address in the file of its first loadable segment, which
// the start of its first mapping in a process corresponds to.
func firstLoad(f *elf.File) uint64 {
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Off == 0 {
			return p.Vaddr
		}
	}
	return 0
}

// sharedBias returns the difference between where a process has loaded a
// shared library and the addresses in its file, from its first mapping.
func sharedBias(proc string, pid int, mapped string, base uint64) (uint64, bool) {
	f, err := os.Open(filepath.Join(proc, strconv.Itoa(pid), "maps"))
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[5] != mapped || fields[2] != "00000000" {
			continue
		}
		start, _, _ := strings.Cut(fields[0], "-")
		addr, err := strconv.ParseUint(start, 16, 64)
		if err != nil {
			return 0, false
		}
		return addr - base, true
	}
	return 0, false
}

// flavorNSS marks an NSS target in an attach cookie.
const flavorNSS = 18

// nssTarget is one PK11 function and where in its arguments the algorithm
// is said.
type nssTarget struct {
	symbol string
	op     uint64
	// mech is the argument that is a mechanism; key one that is a
	// SECKEYPrivateKey or SECKEYPublicKey, whose type is read.
	mech, key uint64
	// param is an argument read as mode says: nssPublicKey, nssECParams or
	// nssLength.
	param, mode uint64
}

const (
	nssPublicKey = 1 // a SECKEYPublicKey: its type, curve or Kyber parameters
	nssECParams  = 2 // a SECItem of DER EC parameters, for key generation
	nssLength    = 3 // a SECItem whose length is wanted
)

// nssTargets are the lowest PK11 functions that still say which operation
// this is. Where one calls another, both are listed: only the outermost
// call is recorded.
var nssTargets = []nssTarget{
	{symbol: "PK11_Sign", op: opSign, key: 1},
	{symbol: "PK11_SignWithMechanism", op: opSign, mech: 2, key: 1},
	{symbol: "PK11_Verify", op: opVerify, param: 1, mode: nssPublicKey},
	{symbol: "PK11_VerifyWithMechanism", op: opVerify, mech: 2, param: 1, mode: nssPublicKey},
	{symbol: "PK11_PubDerive", op: opDerive, mech: 6, key: 1, param: 2, mode: nssPublicKey},
	{symbol: "PK11_PubDeriveWithKDF", op: opDerive, mech: 6, key: 1, param: 2, mode: nssPublicKey},
	{symbol: "PK11_GenerateKeyPair", op: opKeygen, mech: 2, param: 3, mode: nssECParams},
	{symbol: "PK11_GenerateKeyPairWithFlags", op: opKeygen, mech: 2, param: 3, mode: nssECParams},
	{symbol: "PK11_GenerateKeyPairWithOpFlags", op: opKeygen, mech: 2, param: 3, mode: nssECParams},
	{symbol: "PK11_Encapsulate", op: opEncapsulate, param: 1, mode: nssPublicKey},
	{symbol: "PK11_Decapsulate", op: opDecapsulate, key: 1, param: 2, mode: nssLength},
	{symbol: "PK11_PubEncrypt", op: opEncrypt, mech: 2, param: 1, mode: nssPublicKey},
	{symbol: "PK11_PubEncryptPKCS1", op: opEncrypt, param: 1, mode: nssPublicKey},
	{symbol: "PK11_PubEncryptRaw", op: opEncrypt, param: 1, mode: nssPublicKey},
	{symbol: "PK11_PrivDecrypt", op: opDecrypt, mech: 2, key: 1},
	{symbol: "PK11_PrivDecryptPKCS1", op: opDecrypt, key: 1},
	// RSA key transport, as TLS 1.2 and S/MIME use it.
	{symbol: "PK11_PubWrapSymKey", op: opEncrypt, mech: 1, param: 2, mode: nssPublicKey},
	{symbol: "PK11_PubWrapSymKeyWithMechanism", op: opEncrypt, mech: 2, param: 1, mode: nssPublicKey},
	{symbol: "PK11_PubUnwrapSymKey", op: opDecrypt, key: 1},
	{symbol: "PK11_PubUnwrapSymKeyWithFlags", op: opDecrypt, key: 1},
	{symbol: "PK11_PubUnwrapSymKeyWithFlagsPerm", op: opDecrypt, key: 1},
	{symbol: "PK11_PubUnwrapSymKeyWithMechanism", op: opDecrypt, mech: 2, key: 1},
}

func nssCookie(t nssTarget) uint64 {
	return t.op | t.mech<<8 | t.key<<12 | flavorNSS<<16 | t.param<<24 | t.mode<<28
}

// nssVersion finds NSS's version string, as NSS_VERSION puts it in the
// library: "3.98", or "3.98.1".
var nssVersionRe = regexp.MustCompile(`^3\.\d{2,3}(\.\d+){0,2}$`)

func detectNSS(f *elf.File, offset func(addr uint64) (uint64, bool)) (lib library) {
	syms, _ := f.DynamicSymbols()
	funcs := map[string]uint64{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF && s.Value != 0 && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			// Versioned names come back without their version.
			funcs[s.Name] = s.Value
		}
	}
	for _, t := range nssTargets {
		if addr, ok := funcs[t.symbol]; ok {
			if off, ok := offset(addr); ok {
				lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, t.symbol), append(lib.offsets, off), append(lib.cookies, nssCookie(t))
			}
		}
	}
	if len(lib.offsets) == 0 {
		return library{}
	}
	version := ""
	if s := f.Section(".rodata"); s != nil {
		if data, err := s.Data(); err == nil {
			for _, str := range bytes.Split(data, []byte{0}) {
				if nssVersionRe.Match(str) {
					version = string(str)
					break
				}
			}
		}
	}
	lib.flavor, lib.versions = flavorNSS, map[string]string{"nss": version}
	lib.addLibSym(symNSS, funcs, offset, version)
	return lib
}

// NSS key types (KeyType in keythi.h).
var nssKeyTypes = map[byte]string{1: "RSA", 2: "DSA", 4: "DH", 6: "EC", 7: "RSA-PSS", 8: "RSA", 9: "KYBER"}

// PKCS#11 mechanisms (pkcs11t.h, and pkcs11n.h for NSS's own).
const (
	ckmRSAKeyGen     = 0x0
	ckmRSAPKCS       = 0x1
	ckmRSAX509       = 0x3
	ckmRSAOAEP       = 0x9
	ckmRSAPSS        = 0xd
	ckmDSAKeyGen     = 0x10
	ckmDSA           = 0x11
	ckmDHKeyGen      = 0x20
	ckmDHDerive      = 0x21
	ckmECKeyGen      = 0x1040
	ckmECDSA         = 0x1041
	ckmECDH          = 0x1050
	ckmECDHCofactor  = 0x1051
	ckmEdwardsKeyGen = 0x1055
	ckmMontKeyGen    = 0x1056
	ckmEdDSA         = 0x1057
	ckmNSS           = 0x80000000 | 0x4E534350
	ckmKyberKeyGen   = ckmNSS + 45
	ckmKyber         = ckmNSS + 46
)

// Curves, by the DER encoding of their OIDs.
var nssCurves = map[string]string{
	"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07":     "P-256",
	"\x06\x05\x2b\x81\x04\x00\x22":                 "P-384",
	"\x06\x05\x2b\x81\x04\x00\x23":                 "P-521",
	"\x06\x09\x2b\x06\x01\x04\x01\xda\x47\x0f\x01": "X25519", // NSS's own OID for it
	"\x06\x03\x2b\x65\x6e":                         "X25519",
	"\x06\x03\x2b\x65\x6f":                         "X448",
	"\x06\x03\x2b\x65\x70":                         "ED25519",
	"\x06\x03\x2b\x65\x71":                         "ED448",
}

// nssAlgorithm names the algorithm of an NSS call from what the probe read
// (see bpf/ossl.bpf.c, flavor 18).
func nssAlgorithm(op uint32, mech uint32, raw [32]int8) string {
	var b [32]byte
	for i, v := range raw {
		b[i] = byte(v)
	}
	keyType, pubType := b[0], b[1]
	extra := uint16(b[2]) | uint16(b[3])<<8
	curve := ""
	if n := int(b[4]); n > 0 && n <= 24 {
		curve = nssCurves[string(b[5:5+n])]
	}
	ec := func(prefix string) string {
		switch curve {
		case "X25519", "X448", "ED25519", "ED448":
			return curve
		case "":
			return prefix
		}
		return prefix + "-" + curve
	}
	kyber := func() string {
		// NSS 3.98's parameter sets are Kyber768, round 3, and the same
		// in a test mode. Later ones are not known here.
		if extra == 1 || extra == 2 {
			return "KYBER768"
		}
		return "ML-KEM"
	}
	switch mech {
	case ckmRSAKeyGen:
		if op == opKeygen {
			return "RSA"
		}
		// Zero is also no mechanism argument: go by the key.
	case ckmRSAPKCS, ckmRSAX509, ckmRSAOAEP:
		return "RSA"
	case ckmRSAPSS:
		return "RSA-PSS"
	case ckmDSAKeyGen, ckmDSA:
		return "DSA"
	case ckmDHKeyGen, ckmDHDerive:
		return "DH"
	case ckmECKeyGen:
		return ec("EC")
	case ckmEdwardsKeyGen, ckmEdDSA:
		return ec("EdDSA")
	case ckmMontKeyGen:
		return ec("X25519")
	case ckmECDSA:
		return ec("ECDSA")
	case ckmECDH, ckmECDHCofactor:
		return ec("ECDH")
	case ckmKyberKeyGen, ckmKyber:
		return "KYBER768"
	default:
		return fmt.Sprintf("mechanism:0x%x", mech)
	}
	t := pubType
	if t == 0 {
		t = keyType
	}
	switch nssKeyTypes[t] {
	case "EC":
		switch op {
		case opSign, opVerify:
			if curve == "ED25519" || curve == "ED448" {
				return curve
			}
			return ec("ECDSA")
		case opDerive:
			return ec("ECDH")
		}
		return ec("EC")
	case "KYBER":
		if op == opDecapsulate {
			// A private key does not say its parameters; the ciphertext's
			// length (1088 bytes) narrows them to the 768 sets.
			if extra == 1088 {
				return "KYBER768/ML-KEM-768"
			}
			return "ML-KEM"
		}
		return kyber()
	case "":
		return "unidentified"
	default:
		return nssKeyTypes[t]
	}
}
