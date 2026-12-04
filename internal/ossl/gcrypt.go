package ossl

import (
	"debug/elf"
	"fmt"
	"regexp"
	"strings"
)

// libgcrypt does public-key operations on S-expressions: a key says its
// algorithm, and for an elliptic-curve key its curve, in its first list:
// (private-key (ecc (curve "NIST P-256") (q ...) (d ...))). The probes read
// those two names and nothing else (see bpf/ossl.bpf.c, flavor 19). Its
// KEM functions (1.11 and later) and gcry_ecc_mul_point take the algorithm
// as a number instead.
//
// GnuPG (gpg and gpg-agent), libssh's gcrypt flavor, cryptsetup and
// systemd's journal sealing use it.

// flavorGcrypt marks a libgcrypt target in an attach cookie.
const flavorGcrypt = 19

// What a gcrypt target's number argument is.
const (
	gcryptNumNone  = 0
	gcryptNumKEM   = 1 // an enum gcry_kem_algos
	gcryptNumCurve = 2 // an enum gcry_ecc_curves
)

type gcryptTarget struct {
	symbol string
	op     uint64
	// sexp is the argument that is a key or key-generation parameters;
	// num one that is an algorithm number, of kind numKind; point one that
	// is a point, NULL for the generator.
	sexp, num, point, numKind uint64
}

var gcryptTargets = []gcryptTarget{
	{symbol: "gcry_pk_genkey", op: opKeygen, sexp: 2},
	{symbol: "gcry_pk_sign", op: opSign, sexp: 3},
	{symbol: "gcry_pk_hash_sign", op: opSign, sexp: 3},
	{symbol: "gcry_pk_verify", op: opVerify, sexp: 3},
	{symbol: "gcry_pk_hash_verify", op: opVerify, sexp: 3},
	// With an elliptic-curve key, these are ECDH (as GnuPG uses it).
	{symbol: "gcry_pk_encrypt", op: opEncrypt, sexp: 3},
	{symbol: "gcry_pk_decrypt", op: opDecrypt, sexp: 3},
	{symbol: "gcry_kem_keypair", op: opKeygen, num: 1, numKind: gcryptNumKEM},
	{symbol: "gcry_kem_encap", op: opEncapsulate, num: 1, numKind: gcryptNumKEM},
	{symbol: "gcry_kem_decap", op: opDecapsulate, num: 1, numKind: gcryptNumKEM},
	// X25519 or X448: with no point, a public key from a secret.
	{symbol: "gcry_ecc_mul_point", op: opDerive, num: 1, point: 4, numKind: gcryptNumCurve},
}

func gcryptCookie(t gcryptTarget) uint64 {
	return t.op | t.sexp<<8 | t.num<<12 | flavorGcrypt<<16 | t.point<<24 | t.numKind<<32
}

// gcryptVersionRe finds the version in the banner libgcrypt carries.
var gcryptVersionRe = regexp.MustCompile(`This is Libgcrypt (\d+\.\d+\.\d+)`)

// detectGcrypt describes libgcrypt from its exports.
func detectGcrypt(f *elf.File, offset func(addr uint64) (uint64, bool)) (lib library) {
	syms, _ := f.DynamicSymbols()
	funcs := map[string]uint64{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF && s.Value != 0 && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			funcs[s.Name] = s.Value
		}
	}
	for _, t := range gcryptTargets {
		if addr, ok := funcs[t.symbol]; ok {
			if off, ok := offset(addr); ok {
				lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, t.symbol), append(lib.offsets, off), append(lib.cookies, gcryptCookie(t))
			}
		}
	}
	if len(lib.offsets) == 0 {
		return library{}
	}
	version := ""
	if s := f.Section(".rodata"); s != nil {
		if data, err := s.Data(); err == nil {
			if m := gcryptVersionRe.FindSubmatch(data); m != nil {
				version = string(m[1])
			}
		}
	}
	lib.flavor, lib.versions = flavorGcrypt, map[string]string{"libgcrypt": version}
	lib.addLibSym(symGcrypt, funcs, offset, version)
	return lib
}

// gcryptCurves are libgcrypt's names for curves (its own, and the aliases
// and OIDs it accepts), by the names used here.
var gcryptCurves = func() map[string]string {
	m := map[string]string{}
	for name, aliases := range map[string][]string{
		"P-192":   {"NIST P-192", "nistp192", "prime192v1", "secp192r1", "1.2.840.10045.3.1.1"},
		"P-224":   {"NIST P-224", "nistp224", "secp224r1", "1.3.132.0.33"},
		"P-256":   {"NIST P-256", "nistp256", "prime256v1", "secp256r1", "1.2.840.10045.3.1.7"},
		"P-384":   {"NIST P-384", "nistp384", "secp384r1", "1.3.132.0.34"},
		"P-521":   {"NIST P-521", "nistp521", "secp521r1", "1.3.132.0.35"},
		"ED25519": {"Ed25519", "1.3.6.1.4.1.11591.15.1", "1.3.101.112"},
		"ED448":   {"Ed448", "1.3.101.113"},
		"X25519":  {"Curve25519", "X25519", "cv25519", "1.3.6.1.4.1.3029.1.5.1", "1.3.101.110"},
		"X448":    {"X448", "Curve448", "cv448", "1.3.101.111"},
	} {
		for _, a := range aliases {
			m[strings.ToLower(a)] = name
		}
	}
	return m
}()

// gcryptKEMs are enum gcry_kem_algos.
var gcryptKEMs = map[int]string{
	1: "SNTRUP761", 2: "MCELIECE-6688128F",
	3: "ML-KEM-512", 4: "ML-KEM-768", 5: "ML-KEM-1024",
	31: "X25519", 32: "X448",
	33: "ECDH-brainpoolP256r1", 34: "ECDH-brainpoolP384r1", 35: "ECDH-brainpoolP512r1",
	36: "ECDH-P-256", 37: "ECDH-P-384", 38: "ECDH-P-521", 39: "ECDH-secp256k1",
	// DHKEM (RFC 9180).
	41: "X25519", 42: "X448", 43: "ECDH-P-256", 44: "ECDH-P-384", 45: "ECDH-P-521",
}

// gcryptAlgorithm names the operation and algorithm of a libgcrypt call
// from what the probe read.
func gcryptAlgorithm(op uint32, nid int32, raw [32]int8) (uint32, string) {
	switch num := int(nid & 0xffff); nid >> 16 {
	case gcryptNumKEM:
		if alg, ok := gcryptKEMs[num]; ok {
			return op, alg
		}
		return op, fmt.Sprintf("kem:%d", num)
	case gcryptNumCurve:
		switch num {
		case 1:
			return op, "X25519"
		case 2:
			return op, "X448"
		}
		return op, fmt.Sprintf("curve:%d", num)
	}
	alg, curve := strings.ToLower(cstr(raw[:8])), cstr(raw[8:])
	switch alg {
	case "":
		return op, "unidentified"
	case "rsa", "rsa-e", "rsa-s":
		return op, "RSA"
	case "dsa":
		return op, "DSA"
	case "elg", "elg-e", "elgamal":
		return op, "ELGAMAL"
	case "ecc", "ecdsa", "eddsa", "ecdh":
	default:
		return op, strings.ToUpper(alg)
	}
	c, known := gcryptCurves[strings.ToLower(curve)]
	if !known {
		c = curve
	}
	if strings.HasPrefix(strings.ToLower(curve), "sm2") {
		return op, "SM2"
	}
	// An elliptic-curve key used to encrypt or decrypt is ECDH.
	if op == opEncrypt || op == opDecrypt {
		op = opDerive
	}
	switch c {
	case "ED25519", "ED448", "X25519", "X448":
		return op, c
	}
	prefix := map[uint32]string{opKeygen: "EC", opSign: "ECDSA", opVerify: "ECDSA", opDerive: "ECDH"}[op]
	if prefix == "" {
		prefix = "EC"
	}
	if c == "" {
		return op, prefix
	}
	return op, prefix + "-" + c
}
