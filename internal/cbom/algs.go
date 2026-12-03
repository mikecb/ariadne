package cbom

import (
	"regexp"
	"strings"
)

// alg is what the CBOM says about one algorithm.
type alg struct {
	name      string
	primitive string // CycloneDX primitive: ae, block-cipher, hash, kdf, kem, key-agree, mac, pke, signature, drbg, other, unknown
	paramSet  string
	// pqLevel is the NIST quantum security category: 0 for classical
	// public-key algorithms, 1-5 for post-quantum ones, -1 when Ariadne does
	// not assert one (symmetric algorithms, and anything unrecognised).
	pqLevel int
}

var mlkemRe = regexp.MustCompile(`(?i)ml-?kem-?(512|768|1024)`)
var mldsaRe = regexp.MustCompile(`(?i)ml-?dsa-?(44|65|87)`)

// publicKey classifies a public-key algorithm name from any source: TLS
// groups, SSH methods, certificate key types, library and kernel names.
// fallback is the primitive to use when the name itself does not decide it.
func publicKey(name, fallback string) alg {
	a := alg{name: name, primitive: fallback, pqLevel: -1}
	l := strings.ToLower(name)
	if m := mlkemRe.FindStringSubmatch(name); m != nil {
		a.primitive, a.paramSet = "kem", m[1]
		a.pqLevel = map[string]int{"512": 1, "768": 3, "1024": 5}[m[1]]
		return a
	}
	if m := mldsaRe.FindStringSubmatch(name); m != nil {
		a.primitive, a.paramSet = "signature", m[1]
		a.pqLevel = map[string]int{"44": 2, "65": 3, "87": 5}[m[1]]
		return a
	}
	switch {
	case strings.HasPrefix(l, "sntrup"):
		a.primitive = "kem" // hybrid with X25519; no NIST category asserted
	case strings.HasPrefix(l, "slh-dsa"):
		a.primitive = "signature"
	case l == "x25519", l == "x448", l == "curve25519", l == "dh", l == "dhx", l == "ecdh",
		strings.HasPrefix(l, "secp"), strings.HasPrefix(l, "ffdhe"), strings.HasPrefix(l, "curve25519-"),
		strings.HasPrefix(l, "modp"), strings.HasPrefix(l, "ecp"), strings.HasPrefix(l, "brainpool"), l == "curve448",
		strings.HasPrefix(l, "ecdh-"), strings.HasPrefix(l, "diffie-hellman"):
		a.primitive, a.pqLevel = "key-agree", 0
	case l == "rsa", l == "rsa-pss", l == "ecdsa", l == "dsa", l == "ed25519", l == "ed448", l == "sm2",
		strings.HasPrefix(l, "ssh-"), strings.HasPrefix(l, "rsa-sha2"), strings.HasPrefix(l, "ecdsa-"),
		strings.HasPrefix(l, "pkcs1"), strings.HasPrefix(l, "sk-"):
		if fallback != "pke" && fallback != "key-agree" {
			a.primitive = "signature"
		}
		a.pqLevel = 0
	case l == "ec":
		// A key type, not an operation: keep whatever the caller observed.
		a.pqLevel = 0
	}
	return a
}

var (
	aesRe  = regexp.MustCompile(`AES[_-]?(128|256)[_-](GCM|CCM|CBC)?`)
	hashRe = regexp.MustCompile(`SHA(256|384|512)?$`)
)

// suiteAlgs decomposes a TLS cipher suite name, in either IANA
// (TLS_AES_256_GCM_SHA384) or OpenSSL (ECDHE-RSA-AES256-GCM-SHA384) form,
// into its bulk cipher and hash. Unrecognised names yield nothing.
func suiteAlgs(suite string) []alg {
	var out []alg
	u := strings.ToUpper(suite)
	cbc := false
	switch {
	case strings.Contains(u, "CHACHA20"):
		out = append(out, alg{name: "ChaCha20-Poly1305", primitive: "ae", paramSet: "256", pqLevel: -1})
	case aesRe.MatchString(u):
		m := aesRe.FindStringSubmatch(u)
		mode := m[2]
		if mode == "" {
			mode = "CBC" // OpenSSL names CBC suites without saying so: AES256-SHA
		}
		prim := "ae"
		if mode == "CBC" {
			prim, cbc = "block-cipher", true
		}
		out = append(out, alg{name: "AES-" + m[1] + "-" + mode, primitive: prim, paramSet: m[1], pqLevel: -1})
	default:
		return nil
	}
	if m := hashRe.FindStringSubmatch(u); m != nil {
		h := "SHA-1"
		if m[1] != "" {
			h = "SHA-" + m[1]
		}
		if cbc {
			out = append(out, alg{name: "HMAC-" + h, primitive: "mac", pqLevel: -1})
		} else {
			out = append(out, alg{name: h, primitive: "hash", paramSet: m[1], pqLevel: -1})
		}
	}
	return out
}

// kernelPrimitive maps Ariadne's kernel "use" vocabulary to a CycloneDX
// primitive. An empty result means "not a cryptographic asset".
func kernelPrimitive(use string) string {
	switch use {
	case "cipher":
		return "block-cipher"
	case "aead":
		return "ae"
	case "hash":
		return "hash"
	case "kdf":
		return "kdf"
	case "integrity":
		return "mac"
	case "key-agreement":
		return "key-agree"
	case "signature":
		return "signature"
	case "public-key-encryption":
		return "pke"
	case "rng":
		return "drbg"
	case "compression":
		return ""
	}
	return "other"
}

// opPrimitive maps a library operation to a primitive.
func opPrimitive(op string) string {
	switch op {
	case "sign", "verify":
		return "signature"
	case "key-agreement":
		return "key-agree"
	case "encapsulate", "decapsulate":
		return "kem"
	case "encrypt", "decrypt":
		return "pke"
	case "kdf":
		return "kdf"
	case "mac":
		return "mac"
	// What a JVM reports is the kind of object asked for.
	case "signature":
		return "signature"
	case "kem":
		return "kem"
	case "cipher":
		return "block-cipher"
	case "digest":
		return "hash"
	}
	return "unknown" // keygen: decided by the algorithm name
}
