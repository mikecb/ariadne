package tlswire

import "fmt"

var groupNames = map[uint16]string{
	23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
	256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
	0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
	0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
	0x6399: "X25519Kyber768Draft00",
}

// pqGroups lists groups that include a post-quantum KEM.
var pqGroups = map[uint16]bool{
	0x0200: true, 0x0201: true, 0x0202: true,
	0x11EB: true, 0x11EC: true, 0x11ED: true, 0x6399: true,
}

var suiteNames = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
	0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
	0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
	0x009C: "AES128-GCM-SHA256", 0x009D: "AES256-GCM-SHA384",
	0x002F: "AES128-SHA", 0x0035: "AES256-SHA", 0x000A: "DES-CBC3-SHA",
	0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
}

var sigAlgNames = map[uint16]string{
	0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
	0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519", 0x0808: "ed448",
	0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
	0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1",
	0x081A: "ecdsa_brainpoolP256r1tls13_sha256", 0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
	0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
	0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}

var versionNames = map[uint16]string{
	0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3",
}

func name(m map[uint16]string, v uint16) string {
	if s, ok := m[v]; ok {
		return s
	}
	return fmt.Sprintf("0x%04X", v)
}

// GroupName returns the IANA name of a TLS named group, or its hex code point.
func GroupName(g uint16) string { return name(groupNames, g) }

// IsPQGroup reports whether a named group includes a post-quantum KEM.
func IsPQGroup(g uint16) bool { return pqGroups[g] }

// IsPurePQGroup reports whether a named group is ML-KEM alone, with no
// classical exchange alongside it.
func IsPurePQGroup(g uint16) bool { return g >= 0x0200 && g <= 0x0202 }

// IsGREASE reports whether v is a GREASE placeholder value (RFC 8701).
func IsGREASE(v uint16) bool { return v&0x0F0F == 0x0A0A && v>>8 == v&0xFF }

// CipherSuiteName returns a cipher suite name, or its hex code point.
func CipherSuiteName(c uint16) string { return name(suiteNames, c) }

// SignatureAlgName returns a signature scheme name, or its hex code point.
func SignatureAlgName(s uint16) string { return name(sigAlgNames, s) }

// VersionName returns a protocol version name, or its hex code point.
func VersionName(v uint16) string { return name(versionNames, v) }
