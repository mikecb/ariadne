package ossl

import (
	"fmt"
	"regexp"
	"strings"
)

// layout holds the struct offsets the probes depend on for one OpenSSL
// layout family. These are private structures, so every entry records where
// it was checked. A library that matches no family is not probed.
type layout struct {
	name string
	// mdPctx is the offset of EVP_MD_CTX.pctx.
	mdPctx uint64
	// keytype is the offset of EVP_PKEY_CTX.keytype (OpenSSL 3 and 4). The
	// 1.1 family instead reads EVP_PKEY_CTX.pmeth->pkey_id, both at offset 0.
	keytype uint64
}

var layouts = map[int]layout{
	// Each is checked on x86_64 and ARM64, by scripts/test-distro-openssl.sh.
	1: {name: "1.1", mdPctx: 32},            // checked on 1.1.1w and AlmaLinux 8's 1.1.1k
	3: {name: "3", mdPctx: 40, keytype: 24}, // checked on 3.0, 3.1, 3.4 and 3.5 builds
	// EVP_MD_CTX is smaller in OpenSSL 4, which moves pctx. The offset agrees
	// with the library's own EVP_MD_CTX_get_pkey_ctx.
	4: {name: "4", mdPctx: 24, keytype: 24}, // checked on Fedora's 4.0.3 and Arch Linux's 4.1.0
}

// Operations, as encoded in the attach cookie.
const (
	opKeygen = iota + 1
	opDerive
	opEncapsulate
	opDecapsulate
	opSign
	opVerify
	opEncrypt
	opDecrypt
	opCipher // a symmetric cipher's key setup (symmetric.go)
	opDigest // a digest's setup
)

var opNames = map[uint32]string{
	opKeygen: "keygen", opDerive: "key-agreement", opEncapsulate: "encapsulate", opDecapsulate: "decapsulate",
	opSign: "sign", opVerify: "verify", opEncrypt: "encrypt", opDecrypt: "decrypt",
	opCipher: "cipher", opDigest: "digest",
}

// targets are the probed functions.
//   - md: the first argument is an EVP_MD_CTX rather than an EVP_PKEY_CTX.
//   - out: the second argument is an output buffer, and OpenSSL's own callers
//     first call with NULL there to learn the output length. Those calls do no
//     cryptographic work and are not counted.
//   - keygenOnly: EVP_PKEY_generate also performs parameter generation, which
//     is not a key generation.
var targets = []struct {
	symbol          string
	op              uint64
	md, out, keygen bool
}{
	{symbol: "EVP_PKEY_keygen", op: opKeygen},
	{symbol: "EVP_PKEY_generate", op: opKeygen, keygen: true},
	{symbol: "EVP_PKEY_derive", op: opDerive, out: true},
	{symbol: "EVP_PKEY_encapsulate", op: opEncapsulate, out: true},
	{symbol: "EVP_PKEY_decapsulate", op: opDecapsulate, out: true},
	{symbol: "EVP_PKEY_sign", op: opSign, out: true},
	{symbol: "EVP_DigestSign", op: opSign, md: true, out: true},
	{symbol: "EVP_DigestSignFinal", op: opSign, md: true, out: true},
	{symbol: "EVP_PKEY_verify", op: opVerify},
	{symbol: "EVP_DigestVerify", op: opVerify, md: true},
	{symbol: "EVP_DigestVerifyFinal", op: opVerify, md: true},
	{symbol: "EVP_PKEY_encrypt", op: opEncrypt, out: true},
	{symbol: "EVP_PKEY_decrypt", op: opDecrypt, out: true},
}

// cookie packs what the kernel side needs to know about one target.
func cookie(t int, flavor int) uint64 {
	tg, lay := targets[t], layouts[flavor]
	c := tg.op | uint64(flavor)<<16 | lay.mdPctx<<24 | lay.keytype<<32
	if tg.md {
		c |= 1 << 8
	}
	if tg.out {
		c |= 1 << 40
	}
	if tg.keygen && flavor >= 3 {
		c |= 1 << 41
	}
	return c
}

// aliases maps the object names OpenSSL 3 sometimes reports for a key type to
// the short algorithm name.
var aliases = map[string]string{
	"rsaEncryption": "RSA", "RSASSA-PSS": "RSA-PSS", "id-ecPublicKey": "EC",
	"dhKeyAgreement": "DH", "dsaEncryption": "DSA", "X9.42 DH": "DHX",
}

// nidNames covers the EVP_PKEY method IDs OpenSSL 1.1.1 can report.
var nidNames = map[int32]string{
	6: "RSA", 912: "RSA-PSS", 116: "DSA", 28: "DH", 920: "DHX", 408: "EC", 1172: "SM2",
	1034: "X25519", 1035: "X448", 1087: "ED25519", 1088: "ED448",
	1036: "HKDF", 1021: "TLS1-PRF", 973: "SCRYPT",
	855: "HMAC", 894: "CMAC", 1061: "POLY1305", 1062: "SIPHASH",
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,30}$`)

// algorithm turns what the kernel side read into a name. Anything that does
// not look like an algorithm name is reported as unidentified rather than
// passed through: it means the layout assumption did not hold.
func algorithm(flavor uint32, nid int32, name string) string {
	if flavor >= 3 {
		if a, ok := aliases[name]; ok {
			return a
		}
		if !nameRe.MatchString(name) {
			return "unidentified"
		}
		// "id-ml-dsa-65" and friends are OID names for "ML-DSA-65".
		if rest, ok := strings.CutPrefix(name, "id-"); ok && (strings.HasPrefix(rest, "ml-") || strings.HasPrefix(rest, "slh-")) {
			return strings.ToUpper(rest)
		}
		return name
	}
	if n, ok := nidNames[nid]; ok {
		return n
	}
	if nid > 0 && nid < 100000 {
		return fmt.Sprintf("nid:%d", nid)
	}
	return "unidentified"
}

// classify returns the operation label and quantum status for an algorithm.
// OpenSSL routes KDFs and MACs through the same entry points as key
// agreement and signing, so the operation is relabelled for those.
func classify(op uint32, alg string) (label, quantum string) {
	label = opNames[op]
	u := strings.ToUpper(alg)
	switch {
	case u == "HKDF" || u == "TLS1-PRF" || u == "SCRYPT" || strings.HasSuffix(u, "KDF"):
		return "kdf", ""
	case u == "HMAC" || u == "CMAC" || u == "POLY1305" || u == "SIPHASH":
		return "mac", ""
	case strings.Contains(u, "MLKEM") && u != "MLKEM": // X25519MLKEM768, SecP256r1MLKEM768, ...
		return label, "pq-hybrid"
	case strings.HasPrefix(u, "ML-KEM"), strings.HasPrefix(u, "ML-DSA"), strings.HasPrefix(u, "SLH-DSA"), strings.HasPrefix(u, "KYBER"),
		strings.HasPrefix(u, "SNTRUP"), strings.HasPrefix(u, "MCELIECE"):
		return label, "pq"
	case strings.HasPrefix(u, "RSA"), strings.HasPrefix(u, "ECDSA"), strings.HasPrefix(u, "ECDH"), u == "EC", strings.HasPrefix(u, "EC-"), u == "DH", u == "DHX", u == "DSA", u == "SM2", u == "ELGAMAL",
		u == "EDDSA", u == "X25519", u == "X448", u == "ED25519", u == "ED448":
		return label, "vulnerable"
	}
	return label, ""
}
