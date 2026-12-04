package ossl

import (
	"debug/elf"
	"fmt"
	"strings"
)

// The setup of symmetric ciphers and digests in the other C libraries
// probed through their exports: Nettle (GnuTLS's), libgcrypt, NSS, Mbed
// TLS, wolfSSL and libsodium. As for OpenSSL (symmetric.go), only setup is
// probed, functions that a record layer or a random generator may call per
// record are probed in sampling windows only, and so is every digest.
//
// Most of these functions are named for their algorithm, and nothing is
// read. Where one serves several, the algorithm is a number in its
// arguments, or behind one (see flavor 20, bit 63, in bpf/ossl.bpf.c):
//
//   - Nettle's generic functions take the key's length;
//   - libgcrypt's take its cipher and mode numbers, or its digest's;
//   - NSS's take a PKCS#11 mechanism, and a key whose size NSS keeps in it
//     (PK11SymKey.size, at byte 88 since NSS 3.12, set for the keys its
//     TLS derives); or a SECOidTag for a digest;
//   - Mbed TLS's cipher setup takes its cipher's description, which holds
//     the cipher's type, a number;
//   - wolfSSL's take the key's length.
//
// Two gaps are known. GnuTLS does AES on hardware that has AES instructions
// with code of its own, which exports nothing, and so its TLS records' AES
// (on most x86 and Arm servers) is not seen; its ChaCha20-Poly1305 and its
// digests go through Nettle and are. Mbed TLS built to use PSA for TLS
// (MBEDTLS_USE_PSA_CRYPTO) sets its record ciphers up through PSA, which is
// not probed.

// The libraries, after symOpenSSL and symBoringSSL.
const (
	symNettle = iota + 3
	symGcrypt
	symNSS
	symMbedTLS
	symWolfSSL
	symSodium
	symAWSLC
	symRing
)

// libSymTarget is another library's setup function.
type libSymTarget struct {
	symbol string
	op     uint64
	// key is the argument (from 1) that is the key, if one: NULL there
	// sets something else up, and the call is not counted.
	key uint64
	// a and b are the arguments that are numbers, read as numbers, or
	// with aPtr or bPtr as pointers to a 4-byte number at aOff or bOff.
	// (Only what the library itself reads is read: a page of the process
	// that it has not touched cannot be read from a probe.)
	a, b       uint64
	aOff, bOff uint64
	aPtr, bPtr bool
	// aByte: the number behind A is one byte.
	aByte bool
	// aAddr: A is an address, of a variable the loader lists (as for
	// BoringSSL's AEADs), and the number is the one it is listed with.
	aAddr   bool
	sampled bool
	// machine, if set, is the architecture this target is for: where an
	// argument is can depend on it.
	machine elf.Machine
	// versions, if set, says which releases of the library this target is
	// for: a function's arguments can change between them.
	versions func(version string) bool
	// alg names the algorithm, or with name, the algorithm is named from
	// the numbers. "" for either: not a cipher or a
	// digest, and not recorded.
	alg  string
	name func(a, b uint32) string
}

func libSymCookie(t libSymTarget, library, index uint64) uint64 {
	c := t.op | t.key<<8 | t.a<<11 | flavorSym<<16 | library<<24 | index<<32 | t.aOff<<40 | t.b<<48 | t.bOff<<52 | 1<<63
	for _, f := range []struct {
		on  bool
		bit uint
	}{{t.aPtr, 14}, {t.sampled, 15}, {t.bPtr, 51}, {t.aByte, 61}, {t.aAddr, 62}} {
		if f.on {
			c |= 1 << f.bit
		}
	}
	return c
}

// fixed is a function named for its algorithm.
func fixed(op uint64, sampled bool, alg string, symbols ...string) (t []libSymTarget) {
	for _, s := range symbols {
		t = append(t, libSymTarget{symbol: s, op: op, sampled: sampled, alg: alg})
	}
	return t
}

// bitsName names an algorithm from a key length in bytes: "AES-%d-GCM".
func bitsName(format string, per uint32) func(a, b uint32) string {
	return func(a, _ uint32) string {
		if a == 0 || a > 128 {
			return ""
		}
		return fmt.Sprintf(format, a*per)
	}
}

// nettleSym are Nettle's, in libnettle. The modes' setup functions are
// probed continuously; GnuTLS calls them once per key. A bare block or
// stream cipher's key schedule is probed in windows: modes and random
// generators call them, GnuTLS's generator once per request. Weak ciphers'
// are probed continuously, to be counted.
func nettleSym() (t []libSymTarget) {
	n := func(s string) string { return "nettle_" + s }
	add := func(sampled bool, alg string, symbols ...string) {
		for i := range symbols {
			symbols[i] = n(symbols[i])
		}
		t = append(t, fixed(opCipher, sampled, alg, symbols...)...)
	}
	for _, b := range []string{"128", "192", "256"} {
		add(false, "AES-"+b+"-GCM", "gcm_aes"+b+"_set_key")
		add(false, "AES-"+b+"-CCM", "ccm_aes"+b+"_set_key")
		add(true, "AES-"+b, "aes"+b+"_set_encrypt_key", "aes"+b+"_set_decrypt_key")
		add(true, "CAMELLIA-"+b, "camellia"+b+"_set_encrypt_key", "camellia"+b+"_set_decrypt_key")
		add(true, "SERPENT-"+b, "serpent"+b+"_set_key")
		add(true, "TWOFISH-"+b, "twofish"+b+"_set_key")
	}
	t = append(t,
		libSymTarget{symbol: n("gcm_aes_set_key"), op: opCipher, a: 2, name: bitsName("AES-%d-GCM", 8)},
		libSymTarget{symbol: n("aes_set_encrypt_key"), op: opCipher, a: 2, sampled: true, name: bitsName("AES-%d", 8)},
		libSymTarget{symbol: n("aes_set_decrypt_key"), op: opCipher, a: 2, sampled: true, name: bitsName("AES-%d", 8)},
		libSymTarget{symbol: n("serpent_set_key"), op: opCipher, a: 2, sampled: true, name: bitsName("SERPENT-%d", 8)},
		libSymTarget{symbol: n("twofish_set_key"), op: opCipher, a: 2, sampled: true, name: bitsName("TWOFISH-%d", 8)},
	)
	add(false, "CAMELLIA-128-GCM", "gcm_camellia128_set_key")
	add(false, "CAMELLIA-256-GCM", "gcm_camellia256_set_key")
	add(false, "SM4-GCM", "gcm_sm4_set_key")
	add(false, "AES-128-EAX", "eax_aes128_set_key")
	add(false, "AES-128-OCB", "ocb_aes128_set_encrypt_key", "ocb_aes128_set_decrypt_key")
	add(false, "AES-128-SIV", "siv_cmac_aes128_set_key")
	add(false, "AES-256-SIV", "siv_cmac_aes256_set_key")
	add(false, "AES-128-XTS", "xts_aes128_set_encrypt_key", "xts_aes128_set_decrypt_key")
	add(false, "AES-256-XTS", "xts_aes256_set_encrypt_key", "xts_aes256_set_decrypt_key")
	add(false, "CHACHA20-POLY1305", "chacha_poly1305_set_key")
	add(true, "CHACHA20", "chacha_set_key")
	add(true, "SALSA20", "salsa20_set_key", "salsa20_128_set_key", "salsa20_256_set_key")
	add(true, "SM4", "sm4_set_encrypt_key", "sm4_set_decrypt_key")
	add(false, "DES", "des_set_key")
	add(false, "DES-EDE3", "des3_set_key")
	add(false, "RC4", "arcfour_set_key", "arcfour128_set_key")
	add(false, "RC2", "arctwo_set_key", "arctwo_set_key_ekb", "arctwo_set_key_gutmann", "arctwo40_set_key", "arctwo64_set_key",
		"arctwo128_set_key", "arctwo128_set_key_gutmann")
	add(false, "BF", "blowfish_set_key", "blowfish128_set_key")
	add(false, "CAST5", "cast5_set_key", "cast128_set_key")
	for _, d := range [][2]string{{"md2", "MD2"}, {"md4", "MD4"}, {"md5", "MD5"}, {"sha1", "SHA1"}, {"sha224", "SHA224"},
		{"sha256", "SHA256"}, {"sha384", "SHA384"}, {"sha512", "SHA512"}, {"sha512_224", "SHA512-224"}, {"sha512_256", "SHA512-256"},
		{"sha3_224", "SHA3-224"}, {"sha3_256", "SHA3-256"}, {"sha3_384", "SHA3-384"}, {"sha3_512", "SHA3-512"},
		{"sha3_128", "SHAKE128"}, {"ripemd160", "RIPEMD160"}, {"sm3", "SM3"}, {"streebog256", "STREEBOG256"},
		{"streebog512", "STREEBOG512"}, {"gosthash94", "GOSTHASH94"}, {"gosthash94cp", "GOSTHASH94"}} {
		t = append(t, fixed(opDigest, true, d[1], n(d[0]+"_init"))...)
	}
	return t
}

// gcryptCiphers and gcryptModes are enum gcry_cipher_algos and
// gcry_cipher_modes; gcryptDigests is enum gcry_md_algos.
var (
	gcryptCiphers = map[uint32]string{1: "IDEA", 2: "DES-EDE3", 3: "CAST5", 4: "BF", 7: "AES-128", 8: "AES-192", 9: "AES-256",
		10: "TWOFISH-256", 301: "RC4", 302: "DES", 303: "TWOFISH-128", 304: "SERPENT-128", 305: "SERPENT-192", 306: "SERPENT-256",
		307: "RC2-40", 308: "RC2-128", 309: "SEED", 310: "CAMELLIA-128", 311: "CAMELLIA-192", 312: "CAMELLIA-256", 313: "SALSA20",
		314: "SALSA20", 315: "GOST28147", 316: "CHACHA20", 317: "GOST28147", 318: "SM4", 319: "ARIA-128", 320: "ARIA-192", 321: "ARIA-256"}
	gcryptModes = map[uint32]string{1: "ECB", 2: "CFB", 3: "CBC", 5: "OFB", 6: "CTR", 7: "WRAP", 8: "CCM", 9: "GCM",
		10: "POLY1305", 11: "OCB", 12: "CFB8", 13: "XTS", 14: "EAX", 15: "SIV", 16: "GCM-SIV"}
	gcryptDigests = map[uint32]string{1: "MD5", 2: "SHA1", 3: "RIPEMD160", 5: "MD2", 6: "TIGER", 7: "HAVAL", 8: "SHA256",
		9: "SHA384", 10: "SHA512", 11: "SHA224", 301: "MD4", 305: "WHIRLPOOL", 306: "TIGER", 307: "TIGER2", 308: "GOSTHASH94",
		309: "STREEBOG256", 310: "STREEBOG512", 311: "GOSTHASH94", 312: "SHA3-224", 313: "SHA3-256", 314: "SHA3-384",
		315: "SHA3-512", 316: "SHAKE128", 317: "SHAKE256", 318: "BLAKE2B512", 319: "BLAKE2B384", 320: "BLAKE2B256",
		321: "BLAKE2B160", 322: "BLAKE2S256", 323: "BLAKE2S224", 324: "BLAKE2S160", 325: "BLAKE2S128", 326: "SM3",
		327: "SHA512-256", 328: "SHA512-224"}
)

// gcryptCipherName names a cipher handle's algorithm and mode. A stream
// cipher's mode adds nothing.
func gcryptCipherName(a, b uint32) string {
	c, ok := gcryptCiphers[a]
	if !ok {
		return ""
	}
	if b == 4 { // GCRY_CIPHER_MODE_STREAM
		return c
	}
	if m, ok := gcryptModes[b]; ok {
		return c + "-" + m
	}
	return c
}

func gcryptDigestName(a, _ uint32) string { return gcryptDigests[a] }

// gcryptSym are libgcrypt's. A cipher handle is opened once for each key,
// and its key set after; a digest handle is opened per hash, or a buffer
// hashed in one call. The exported functions are only called from outside
// libgcrypt: its own use goes to internal ones.
var gcryptSym = []libSymTarget{
	{symbol: "gcry_cipher_open", op: opCipher, a: 2, b: 3, name: gcryptCipherName},
	{symbol: "gcry_md_open", op: opDigest, a: 2, sampled: true, name: gcryptDigestName},
	{symbol: "gcry_md_enable", op: opDigest, a: 2, sampled: true, name: gcryptDigestName},
	{symbol: "gcry_md_hash_buffer", op: opDigest, a: 1, sampled: true, name: gcryptDigestName},
	{symbol: "gcry_md_hash_buffers", op: opDigest, a: 1, sampled: true, name: gcryptDigestName},
	{symbol: "gcry_md_hash_buffers_ext", op: opDigest, a: 1, sampled: true, name: gcryptDigestName},
}

// nssMechs are the PKCS#11 cipher mechanisms (pkcs11t.h, pkcs11n.h), by
// their low 16 bits: NSS's own are CKM_NSS (0xCE534350) plus a little, and
// do not collide with the standard ones.
var nssMechs = map[uint32][2]string{
	0x101: {"RC2", "ECB"}, 0x102: {"RC2", "CBC"}, 0x105: {"RC2", "CBC"}, 0x111: {"RC4", ""},
	0x121: {"DES", "ECB"}, 0x122: {"DES", "CBC"}, 0x125: {"DES", "CBC"},
	0x132: {"DES-EDE3", "ECB"}, 0x133: {"DES-EDE3", "CBC"}, 0x136: {"DES-EDE3", "CBC"},
	0x322: {"CAST5", "CBC"}, 0x342: {"IDEA", "CBC"},
	0x1081: {"AES", "ECB"}, 0x1082: {"AES", "CBC"}, 0x1085: {"AES", "CBC"}, 0x1086: {"AES", "CTR"}, 0x1087: {"AES", "GCM"},
	0x1088: {"AES", "CCM"}, 0x1089: {"AES", "CTS"}, 0x1071: {"AES", "XTS"},
	0x2109: {"AES", "WRAP"}, 0x210a: {"AES", "WRAP-PAD"}, 0x210b: {"AES", "WRAP-PAD"}, 0x4351: {"AES", "WRAP"}, 0x4352: {"AES", "WRAP-PAD"},
	0x551: {"CAMELLIA", "ECB"}, 0x552: {"CAMELLIA", "CBC"}, 0x555: {"CAMELLIA", "CBC"},
	0x651: {"SEED", "ECB"}, 0x652: {"SEED", "CBC"}, 0x655: {"SEED", "CBC"},
	0x1226: {"CHACHA20", ""}, 0x4371: {"CHACHA20", ""}, 0x4020: {"SALSA20", ""},
	0x4021: {"CHACHA20-POLY1305", ""}, 0x436c: {"CHACHA20-POLY1305", ""},
}

// nssCipherName names a mechanism with the key's size in bytes, where it
// is known and the cipher has sizes.
func nssCipherName(a, b uint32) string {
	m, ok := nssMechs[a]
	if !ok {
		return ""
	}
	name := m[0]
	if (name == "AES" || name == "CAMELLIA") && b > 0 && b <= 64 {
		bits := b * 8
		if m[1] == "XTS" {
			bits /= 2
		}
		name = fmt.Sprintf("%s-%d", name, bits)
	}
	if m[1] != "" {
		name += "-" + m[1]
	}
	return name
}

// nssDigests are SECOidTag's hashes.
var nssDigests = map[uint32]string{1: "MD2", 2: "MD4", 3: "MD5", 4: "SHA1", 191: "SHA256", 192: "SHA384", 193: "SHA512",
	309: "SHA224", 364: "SHA3-224", 365: "SHA3-256", 366: "SHA3-384", 367: "SHA3-512"}

// nssSymKeySize is where a PK11SymKey keeps its size, on 64-bit builds.
const nssSymKeySize = 88

// nssSym are NSS's. Its TLS makes a context once for each record key, and
// one for each handshake's transcript hash; PK11_Encrypt and PK11_Decrypt
// are one-shot, per message.
var nssSym = []libSymTarget{
	{symbol: "PK11_CreateContextBySymKey", op: opCipher, a: 1, b: 3, bPtr: true, bOff: nssSymKeySize, name: nssCipherName},
	{symbol: "PK11_Encrypt", op: opCipher, a: 2, b: 1, bPtr: true, bOff: nssSymKeySize, sampled: true, name: nssCipherName},
	{symbol: "PK11_Decrypt", op: opCipher, a: 2, b: 1, bPtr: true, bOff: nssSymKeySize, sampled: true, name: nssCipherName},
	{symbol: "PK11_CreateDigestContext", op: opDigest, a: 1, sampled: true, name: func(a, _ uint32) string { return nssDigests[a] }},
	{symbol: "PK11_HashBuf", op: opDigest, a: 1, sampled: true, name: func(a, _ uint32) string { return nssDigests[a] }},
}

// mbedtlsCiphers is enum mbedtls_cipher_type_t as of Mbed TLS 3.1, from 0.
// 3.0 lacked the CCM_STAR_NO_TAG ones; 2.x had Blowfish and ARC4 after
// DES_EDE3_CBC.
var mbedtlsCiphers = []string{
	"NONE", "NULL", "AES_128_ECB", "AES_192_ECB", "AES_256_ECB", "AES_128_CBC", "AES_192_CBC", "AES_256_CBC",
	"AES_128_CFB128", "AES_192_CFB128", "AES_256_CFB128", "AES_128_CTR", "AES_192_CTR", "AES_256_CTR",
	"AES_128_GCM", "AES_192_GCM", "AES_256_GCM", "CAMELLIA_128_ECB", "CAMELLIA_192_ECB", "CAMELLIA_256_ECB",
	"CAMELLIA_128_CBC", "CAMELLIA_192_CBC", "CAMELLIA_256_CBC", "CAMELLIA_128_CFB128", "CAMELLIA_192_CFB128",
	"CAMELLIA_256_CFB128", "CAMELLIA_128_CTR", "CAMELLIA_192_CTR", "CAMELLIA_256_CTR", "CAMELLIA_128_GCM",
	"CAMELLIA_192_GCM", "CAMELLIA_256_GCM", "DES_ECB", "DES_CBC", "DES_EDE_ECB", "DES_EDE_CBC", "DES_EDE3_ECB",
	"DES_EDE3_CBC", "AES_128_CCM", "AES_192_CCM", "AES_256_CCM", "AES_128_CCM_STAR_NO_TAG",
	"AES_192_CCM_STAR_NO_TAG", "AES_256_CCM_STAR_NO_TAG", "CAMELLIA_128_CCM", "CAMELLIA_192_CCM",
	"CAMELLIA_256_CCM", "CAMELLIA_128_CCM_STAR_NO_TAG", "CAMELLIA_192_CCM_STAR_NO_TAG",
	"CAMELLIA_256_CCM_STAR_NO_TAG", "ARIA_128_ECB", "ARIA_192_ECB", "ARIA_256_ECB", "ARIA_128_CBC",
	"ARIA_192_CBC", "ARIA_256_CBC", "ARIA_128_CFB128", "ARIA_192_CFB128", "ARIA_256_CFB128", "ARIA_128_CTR",
	"ARIA_192_CTR", "ARIA_256_CTR", "ARIA_128_GCM", "ARIA_192_GCM", "ARIA_256_GCM", "ARIA_128_CCM",
	"ARIA_192_CCM", "ARIA_256_CCM", "ARIA_128_CCM_STAR_NO_TAG", "ARIA_192_CCM_STAR_NO_TAG",
	"ARIA_256_CCM_STAR_NO_TAG", "AES_128_OFB", "AES_192_OFB", "AES_256_OFB", "AES_128_XTS", "AES_256_XTS",
	"CHACHA20", "CHACHA20_POLY1305", "AES_128_KW", "AES_192_KW", "AES_256_KW", "AES_128_KWP", "AES_192_KWP",
	"AES_256_KWP",
}

// mbedtlsCipherTypes are the enum's names in order, for a release: 2 for
// 2.x, 30 for 3.0, 31 for 3.1 and later.
func mbedtlsCipherTypes(release int) []string {
	var out []string
	for _, c := range mbedtlsCiphers {
		if release < 31 && strings.HasSuffix(c, "_CCM_STAR_NO_TAG") {
			continue
		}
		out = append(out, c)
		if release == 2 && c == "DES_EDE3_CBC" {
			out = append(out, "BLOWFISH_ECB", "BLOWFISH_CBC", "BLOWFISH_CFB64", "BLOWFISH_CTR", "ARC4_128")
		}
	}
	return out
}

// mbedtlsCipherName names an enum's entry as the names used here:
// AES_128_GCM is AES-128-GCM, ARC4_128 RC4, BLOWFISH_CBC BF-CBC.
func mbedtlsCipherName(release int) func(a, _ uint32) string {
	types := mbedtlsCipherTypes(release)
	return func(a, _ uint32) string {
		if a == 0 || int(a) >= len(types) {
			return ""
		}
		n := strings.ReplaceAll(types[a], "_", "-")
		switch {
		case n == "ARC4-128":
			return "RC4"
		case strings.HasPrefix(n, "BLOWFISH"):
			n = "BF" + strings.TrimPrefix(n, "BLOWFISH")
		case strings.HasSuffix(n, "-CCM-STAR-NO-TAG"):
			n = strings.TrimSuffix(n, "-STAR-NO-TAG")
		}
		n = strings.TrimSuffix(strings.TrimSuffix(n, "128"), "64") // CFB128, CFB64
		return strings.TrimSuffix(n, "-")
	}
}

// mbedtlsRelease reads a version as the generations above, and whether
// mbedtls_cipher_info_t packs its type into a byte (3.5 and later).
func mbedtlsRelease(version string) (release int, packed, ok bool) {
	var major, minor int
	if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil {
		return 0, false, false
	}
	switch {
	case major == 2 && minor >= 16:
		return 2, false, true
	case major == 3 && minor == 0:
		return 30, false, true
	case major == 3:
		return 31, minor >= 5, true
	}
	return 0, false, false
}

// mbedtlsSym are Mbed TLS's, in libmbedcrypto. Its TLS sets up each
// record cipher once with mbedtls_cipher_setup, whose description of the
// cipher starts with its type before 3.5, and has it in a bit field, the
// byte at 10, after. The digests' setup was named *_starts_ret before 3.0,
// which renamed them *_starts.
func mbedtlsSym() []libSymTarget {
	var t []libSymTarget
	for _, v := range []struct {
		release int
		packed  bool
	}{{2, false}, {30, false}, {31, false}, {31, true}} {
		c := libSymTarget{symbol: "mbedtls_cipher_setup", op: opCipher, a: 2, aPtr: true, name: mbedtlsCipherName(v.release)}
		if v.packed {
			c.aOff, c.aByte = 10, true
		}
		c.versions = func(version string) bool {
			r, p, ok := mbedtlsRelease(version)
			return ok && r == v.release && p == v.packed
		}
		t = append(t, c)
	}
	pair := func(a, b string) func(uint32, uint32) string {
		return func(_, v uint32) string {
			if v != 0 {
				return b
			}
			return a
		}
	}
	for _, s := range []string{"_starts", "_starts_ret"} {
		t = append(t,
			libSymTarget{symbol: "mbedtls_sha256" + s, op: opDigest, b: 2, sampled: true, name: pair("SHA256", "SHA224")},
			libSymTarget{symbol: "mbedtls_sha512" + s, op: opDigest, b: 2, sampled: true, name: pair("SHA512", "SHA384")})
		t = append(t, fixed(opDigest, true, "SHA1", "mbedtls_sha1"+s)...)
		t = append(t, fixed(opDigest, true, "MD5", "mbedtls_md5"+s)...)
		t = append(t, fixed(opDigest, true, "RIPEMD160", "mbedtls_ripemd160"+s)...)
	}
	sha3 := map[uint32]string{1: "SHA3-224", 2: "SHA3-256", 3: "SHA3-384", 4: "SHA3-512"}
	return append(t, libSymTarget{symbol: "mbedtls_sha3_starts", op: opDigest, b: 2, sampled: true,
		name: func(_, v uint32) string { return sha3[v] }})
}

// wolfsslSym are wolfCrypt's, in libwolfssl. Its TLS sets each record key
// once; ChaCha20-Poly1305 rekeys ChaCha20 for each record's Poly1305 key,
// and its random generator hashes with SHA-256 for each request, so
// ChaCha20's setup is probed in windows, as are the digests.
func wolfsslSym() (t []libSymTarget) {
	aes := func(symbol, format string, per uint32) libSymTarget {
		return libSymTarget{symbol: symbol, op: opCipher, a: 3, name: bitsName(format, per)}
	}
	t = append(t,
		aes("wc_AesGcmSetKey", "AES-%d-GCM", 8),
		aes("wc_AesCcmSetKey", "AES-%d-CCM", 8),
		aes("wc_AesSetKey", "AES-%d", 8),
		aes("wc_AesSetKeyDirect", "AES-%d", 8),
		aes("wc_AesCtrSetKey", "AES-%d-CTR", 8),
		aes("wc_AesXtsSetKey", "AES-%d-XTS", 4),
		aes("wc_AesXtsSetKeyNoInit", "AES-%d-XTS", 4),
		aes("wc_CamelliaSetKey", "CAMELLIA-%d", 8),
		libSymTarget{symbol: "wc_AesGcmInit", op: opCipher, key: 2, a: 3, name: bitsName("AES-%d-GCM", 8)},
	)
	t = append(t, fixed(opCipher, false, "DES", "wc_Des_SetKey")...)
	t = append(t, fixed(opCipher, false, "DES-EDE3", "wc_Des3_SetKey")...)
	t = append(t, fixed(opCipher, false, "RC4", "wc_Arc4SetKey")...)
	t = append(t, fixed(opCipher, true, "CHACHA20", "wc_Chacha_SetKey")...)
	t = append(t, fixed(opCipher, true, "CHACHA20-POLY1305", "wc_ChaCha20Poly1305_Init", "wc_ChaCha20Poly1305_Encrypt", "wc_ChaCha20Poly1305_Decrypt")...)
	t = append(t, fixed(opCipher, true, "XCHACHA20-POLY1305", "wc_XChaCha20Poly1305_Init", "wc_XChaCha20Poly1305_Encrypt", "wc_XChaCha20Poly1305_Decrypt")...)
	for _, d := range [][2]string{{"Sha", "SHA1"}, {"Sha224", "SHA224"}, {"Sha256", "SHA256"}, {"Sha384", "SHA384"}, {"Sha512", "SHA512"},
		{"Sha512_224", "SHA512-224"}, {"Sha512_256", "SHA512-256"}, {"Md5", "MD5"}} {
		t = append(t, fixed(opDigest, true, d[1], "wc_Init"+d[0], "wc_Init"+d[0]+"_ex")...)
	}
	for _, d := range [][2]string{{"Sha3_224", "SHA3-224"}, {"Sha3_256", "SHA3-256"}, {"Sha3_384", "SHA3-384"}, {"Sha3_512", "SHA3-512"},
		{"Shake128", "SHAKE128"}, {"Shake256", "SHAKE256"}, {"Md2", "MD2"}, {"Md4", "MD4"}, {"RipeMd", "RIPEMD160"},
		{"Blake2b", "BLAKE2B"}, {"Blake2s", "BLAKE2S"}} {
		t = append(t, fixed(opDigest, true, d[1], "wc_Init"+d[0])...)
	}
	return t
}

// sodiumSym are libsodium's. Its AEADs and secret boxes take the key with
// each message, so all are probed in windows, except a secret stream's
// start and an AES-GCM key's expansion, once per key.
func sodiumSym() (t []libSymTarget) {
	aead := func(alg, prefix string, afternm bool) {
		var s []string
		for _, f := range []string{"encrypt", "decrypt", "encrypt_detached", "decrypt_detached"} {
			s = append(s, prefix+f)
			if afternm {
				s = append(s, prefix+f+"_afternm")
			}
		}
		t = append(t, fixed(opCipher, true, alg, s...)...)
	}
	aead("AES-256-GCM", "crypto_aead_aes256gcm_", true)
	aead("CHACHA20-POLY1305", "crypto_aead_chacha20poly1305_", false)
	aead("CHACHA20-POLY1305", "crypto_aead_chacha20poly1305_ietf_", false)
	aead("XCHACHA20-POLY1305", "crypto_aead_xchacha20poly1305_ietf_", false)
	aead("AEGIS-128L", "crypto_aead_aegis128l_", false)
	aead("AEGIS-256", "crypto_aead_aegis256_", false)
	t = append(t, fixed(opCipher, false, "AES-256-GCM", "crypto_aead_aes256gcm_beforenm")...)
	t = append(t, fixed(opCipher, false, "XCHACHA20-POLY1305", "crypto_secretstream_xchacha20poly1305_init_push",
		"crypto_secretstream_xchacha20poly1305_init_pull")...)
	t = append(t, fixed(opCipher, true, "XSALSA20-POLY1305", "crypto_secretbox", "crypto_secretbox_open", "crypto_secretbox_easy",
		"crypto_secretbox_open_easy", "crypto_secretbox_detached", "crypto_secretbox_open_detached",
		"crypto_secretbox_xsalsa20poly1305", "crypto_secretbox_xsalsa20poly1305_open")...)
	t = append(t, fixed(opCipher, true, "XCHACHA20-POLY1305", "crypto_secretbox_xchacha20poly1305_easy",
		"crypto_secretbox_xchacha20poly1305_open_easy", "crypto_secretbox_xchacha20poly1305_detached",
		"crypto_secretbox_xchacha20poly1305_open_detached")...)
	t = append(t, fixed(opDigest, true, "BLAKE2B", "crypto_generichash", "crypto_generichash_init", "crypto_generichash_blake2b",
		"crypto_generichash_blake2b_init", "crypto_generichash_blake2b_init_salt_personal", "crypto_generichash_blake2b_salt_personal")...)
	t = append(t, fixed(opDigest, true, "SHA256", "crypto_hash_sha256", "crypto_hash_sha256_init")...)
	t = append(t, fixed(opDigest, true, "SHA512", "crypto_hash", "crypto_hash_sha512", "crypto_hash_sha512_init")...)
	return t
}

// libSyms are each library's setup functions, and its name in records.
var libSyms = map[byte]struct {
	name    string
	targets []libSymTarget
}{
	symNettle:  {"nettle", nettleSym()},
	symGcrypt:  {"libgcrypt", gcryptSym},
	symNSS:     {"nss", nssSym},
	symMbedTLS: {"mbedtls", mbedtlsSym()},
	symWolfSSL: {"wolfssl", wolfsslSym()},
	symSodium:  {"libsodium", sodiumSym()},
	symAWSLC:   {"aws-lc", awslcSym()},
	symRing:    {"ring", ringSym()},
}

// ringDigests are ring's digest algorithms, by the variable that is each;
// the loader lists where each process has them, as one more than the index
// here.
var ringDigests = []struct{ object, name string }{
	{"ring::digest::SHA1_FOR_LEGACY_USE_ONLY", "SHA1"}, {"ring::digest::SHA256", "SHA256"},
	{"ring::digest::SHA384", "SHA384"}, {"ring::digest::SHA512", "SHA512"}, {"ring::digest::SHA512_256", "SHA512-256"},
}

// ringSym are ring's digests' setup: a Context, or a one-shot digest. Each
// takes the algorithm, a &'static Algorithm, which is known by its address.
// Both return a large value, through a pointer that is the first argument
// on x86-64 and that goes in a register of its own on ARM64, so the
// algorithm is the second argument on one and the first on the other.
func ringSym() (t []libSymTarget) {
	name := func(a, _ uint32) string {
		if a >= 1 && int(a) <= len(ringDigests) {
			return ringDigests[a-1].name
		}
		return ""
	}
	for _, f := range []string{"ring::digest::Context::new", "ring::digest::digest"} {
		t = append(t,
			libSymTarget{symbol: f, op: opDigest, a: 2, aAddr: true, sampled: true, machine: elf.EM_X86_64, name: name},
			libSymTarget{symbol: f, op: opDigest, a: 1, aAddr: true, sampled: true, machine: elf.EM_AARCH64, name: name})
	}
	return t
}

// awslcSym are AWS-LC's one-shot digests, which aws-lc-rs's digest function
// calls; the rest of its setup is BoringSSL's (lcSym, in symmetric.go).
func awslcSym() (t []libSymTarget) {
	for _, d := range [][2]string{{"SHA1", "SHA1"}, {"SHA224", "SHA224"}, {"SHA256", "SHA256"}, {"SHA384", "SHA384"},
		{"SHA512", "SHA512"}, {"SHA512_256", "SHA512-256"}} {
		t = append(t, fixed(opDigest, true, d[1], d[0])...)
	}
	return t
}

// addLibSym adds a library's setup functions that a file exports, for its
// version. funcs maps exported functions to addresses.
func (lib *library) addLibSym(code byte, funcs map[string]uint64, offset func(addr uint64) (uint64, bool), version string) {
	lib.addLibSymFor(code, funcs, offset, version, 0)
}

// addLibSymFor is addLibSym for a file of one architecture, where targets
// differ by it.
func (lib *library) addLibSymFor(code byte, funcs map[string]uint64, offset func(addr uint64) (uint64, bool), version string, machine elf.Machine) {
	for i, t := range libSyms[code].targets {
		if t.machine != 0 && t.machine != machine {
			continue
		}
		addr, ok := funcs[t.symbol]
		if !ok {
			continue
		}
		off, ok := offset(addr)
		if !ok {
			continue
		}
		if t.versions != nil && !t.versions(version) {
			continue
		}
		c := libSymCookie(t, uint64(code), uint64(i))
		if t.sampled {
			lib.winSymbols, lib.winOffsets, lib.winCookies = append(lib.winSymbols, t.symbol), append(lib.winOffsets, off), append(lib.winCookies, c)
		} else {
			lib.symSymbols, lib.symOffsets, lib.symCookies = append(lib.symSymbols, t.symbol), append(lib.symOffsets, off), append(lib.symCookies, c)
		}
	}
}

// libSymAlgorithm names what another library's setup probe found: the
// library, and the algorithm, or "" for a record to leave out.
func libSymAlgorithm(code byte, index byte, nid int32) (string, string) {
	l, ok := libSyms[code]
	if !ok || int(index) >= len(l.targets) {
		return "", ""
	}
	t := l.targets[index]
	if t.name == nil {
		return l.name, t.alg
	}
	return l.name, t.name(uint32(nid)&0xffff, uint32(nid)>>16)
}
