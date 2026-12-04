package ossl

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ianlancetaylor/demangle"
)

// Rust programs carry their crypto compiled in, like Go programs, but from
// one of several libraries: aws-lc-rs (AWS-LC, a C library, behind a Rust
// API), ring (C and assembly primitives under Rust), or pure-Rust crates
// (RustCrypto's, and the dalek ones). The probes for them:
//
//   - name the algorithm by which function was called, as the Go probes do;
//   - have return probes, which Rust code tolerates, so operations are timed.
//     As with OpenSSL only the outermost probed call on a thread is recorded,
//     which lets one operation list every function that can implement it;
//   - find functions through the ELF symbol table, the only place they are
//     named. A stripped executable cannot be probed at all.
//
// Where one function serves several curves, the curve comes from a marker:
//
//   - a function reached only for that curve (ring), probed at entry, which
//     labels the operation it is called from;
//   - the curve object a key points at (AWS-LC), read by the probe;
//   - or, in a pure-Rust crate, the function's own name: a generic function
//     is compiled once per curve, and the newer of Rust's two symbol
//     manglings spells out its type arguments. The older one does not, and
//     such operations are reported without their curve.

// flavorNamed marks such a target in an attach cookie.
const flavorNamed = 17

// Cookie bits beyond those of the OpenSSL probes.
const (
	markerBit   = 1 << 42 // a marker, not an operation
	untimedBit  = 1 << 43 // counted on entry only
	pointMulBit = 1 << 44 // EC_POINT_mul: keygen, or the next target
	setPtrBit   = 1 << 45 // the key argument points at a variant's number
	setValueBit = 1 << 46 // the key argument is a variant's number
	presetBit   = 48      // and up: a marker known from the function's name
	// With setPtrBit, bits 48 and up say where the number is instead.
	setByteBit  = 1 << 56
	setPtrShift = 57
	// setMark flags a mark that is a variant's number, not a marker.
	setMark = 0x8000
)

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
	// A Rust function is named by its path as rustName gives it, "a::b::f",
	// "a::b::Type::f" or "<a::b::Type as c::Trait>::f", where "*" stands for
	// any part of it, and can be followed by "|" and text that its full
	// name, with type arguments, must contain.
	funcs []string
	// untimed: the function is only part of the operation, so its calls are
	// counted and not timed.
	untimed bool
	// sampled: a cipher's or digest's setup only probed in sampling
	// windows (symmetric.go).
	sampled bool
	// pointMul: the function is EC_POINT_mul, a key generation or, by its
	// arguments, the agreement that is the next target.
	pointMul bool
	// set names a table in setNames: the argument after ":" says a
	// variant of the algorithm as a number, which the table names. With
	// setValue the argument is the number; otherwise it is in a structure
	// the argument points at, setOff bytes in (one byte wide with
	// setByte), and with setPtr not zero, in the structure that field
	// (counted in 8-byte fields) points at.
	set            string
	setValue       bool
	setOff, setPtr uint64
	setByte        bool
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

// The libraries, and the prefix each puts on its C symbols, which for the
// Rust crates carries the version of the crate that built it. BoringSSL
// linked into a C or C++ program has no prefix (see detectNamed).
var namedPrefixes = []struct {
	library string
	re      *regexp.Regexp
}{
	{"aws-lc", regexp.MustCompile(`^aws_lc_(?:fips_)?(\d+)_(\d+)_(\d+)_`)},
	{"ring", regexp.MustCompile(`^ring_core_(\d+)_(\d+)_(\d+)_+`)},
}

// cppStatic is how a C++ compiler names a file-local variable.
var cppStatic = regexp.MustCompile(`^_ZL\d+`)

// plainCNames are the C functions and variables of the named targets and
// markers, wanted from an executable whose library puts no prefix on them.
var plainCNames = func() map[string]bool {
	out := map[string]bool{}
	for _, t := range namedTargets {
		for _, f := range t.funcs {
			if !strings.Contains(f, "::") {
				name, _, _ := strings.Cut(f, ":")
				out[name] = true
			}
		}
	}
	for _, m := range namedMarkers {
		if m.object != "" {
			out[m.object] = true
		}
	}
	return out
}()

var namedTargets, namedMarkers = buildNamedTargets()

func buildNamedTargets() (t []namedTarget, m []namedMarker) {
	// AWS-LC, as aws-lc-rs builds it.
	const lc = "aws-lc"
	t = append(t, ossLegacyTargets(lc)...)
	t = append(t,
		nt(lc, "ED25519", opSign, false, []string{"ED25519ctx_sign", "ED25519ph_sign", "ED25519ph_sign_digest"}),
		nt(lc, "ED25519", opVerify, false, []string{"ED25519ctx_verify", "ED25519ph_verify", "ED25519ph_verify_digest"}),
		nt(lc, "ECDH", opDerive, true, []string{"ECDH_compute_shared_secret:4"}),
		nt(lc, "RSA", opSign, false, []string{"rsa_digestsign_no_self_test"}),
		nt(lc, "RSA", opVerify, false, []string{"rsa_digestverify_no_self_test"}),
	)
	for _, k := range []string{"512", "768", "1024"} {
		f := "ml_kem_" + k + "_"
		t = append(t,
			nt(lc, "ML-KEM-"+k, opKeygen, false, []string{f + "keypair", f + "keypair_deterministic", f + "keypair_deterministic_no_self_test"}),
			nt(lc, "ML-KEM-"+k, opEncapsulate, false, []string{f + "encapsulate", f + "encapsulate_deterministic", f + "encapsulate_deterministic_no_self_test"}),
			nt(lc, "ML-KEM-"+k, opDecapsulate, false, []string{f + "decapsulate", f + "decapsulate_no_self_test"}))
	}
	for _, k := range []string{"44", "65", "87"} {
		f := "ml_dsa_" + k + "_"
		t = append(t,
			nt(lc, "ML-DSA-"+k, opKeygen, false, []string{f + "keypair", f + "keypair_internal"}),
			nt(lc, "ML-DSA-"+k, opSign, false, []string{f + "sign", f + "sign_internal", f + "extmu_sign"}),
			nt(lc, "ML-DSA-"+k, opVerify, false, []string{f + "verify", f + "verify_internal", f + "extmu_verify"}))
	}

	// BoringSSL, linked into a C or C++ program. Its post-quantum
	// functions are named differently from AWS-LC's.
	const bs = "boringssl"
	t = append(t, ossLegacyTargets(bs)...)
	t = append(t,
		nt(bs, "ED25519", opSign, false, []string{"ED25519_sign_prehashed"}),
		nt(bs, "ED25519", opVerify, false, []string{"ED25519_verify_prehashed"}),
		nt(bs, "ECDSA", opSign, true, []string{"ECDSA_sign_p1363:6"}),
		nt(bs, "ECDSA", opVerify, true, []string{"ECDSA_verify_p1363:5"}),
		nt(bs, "RSA", opVerify, false, []string{"RSA_verify_PKCS1_PSS_mgf1"}),
		// BoringSSL's TLS stack does ECDH on these curves itself, with
		// EC_POINT_mul. In that order: the probe picks the second by the
		// call's arguments.
		namedTarget{library: bs, algorithm: "EC", op: opKeygen, curve: true, pointMul: true, funcs: []string{"EC_POINT_mul"}},
		nt(bs, "ECDH", opDerive, true, nil),
	)
	for _, k := range []string{"768", "1024"} {
		f := "MLKEM" + k + "_"
		t = append(t,
			nt(bs, "ML-KEM-"+k, opKeygen, false, []string{f + "generate_key", f + "private_key_from_seed"}),
			nt(bs, "ML-KEM-"+k, opEncapsulate, false, []string{f + "encap", f + "encap_external_entropy"}),
			nt(bs, "ML-KEM-"+k, opDecapsulate, false, []string{f + "decap"}))
	}
	for _, k := range []string{"44", "65", "87"} {
		f := "MLDSA" + k + "_"
		t = append(t,
			nt(bs, "ML-DSA-"+k, opKeygen, false, []string{f + "generate_key", f + "private_key_from_seed"}),
			nt(bs, "ML-DSA-"+k, opSign, false, []string{f + "sign", f + "sign_message_representative"}),
			nt(bs, "ML-DSA-"+k, opVerify, false, []string{f + "verify", f + "verify_message_representative"}))
	}
	for _, v := range [][2]string{{"SHA2_128S", "SHA2-128s"}, {"SHAKE_256F", "SHAKE-256f"}} {
		f, alg := "SLHDSA_"+v[0]+"_", "SLH-DSA-"+v[1]
		t = append(t,
			nt(bs, alg, opKeygen, false, []string{f + "generate_key", f + "generate_key_from_seed"}),
			nt(bs, alg, opSign, false, []string{f + "sign", f + "prehash_sign", f + "prehash_warning_nonstandard_sign"}),
			nt(bs, alg, opVerify, false, []string{f + "verify", f + "prehash_verify", f + "prehash_warning_nonstandard_verify"}))
	}

	// ring. Its algorithms are tables of function pointers, so the
	// functions in them cannot have been inlined away.
	const r, suiteB, ed = "ring", "ring::ec::suite_b::", "ring::ec::curve25519::ed25519::"
	t = append(t,
		nt(r, "X25519", opKeygen, false, []string{"ring::ec::curve25519::x25519::x25519_generate_private_key"}),
		nt(r, "X25519", opDerive, false, []string{"ring::ec::curve25519::x25519::x25519_ecdh"}),
		nt(r, "EC-P-256", opKeygen, false, []string{suiteB + "curve::p256_generate_private_key"}),
		nt(r, "EC-P-384", opKeygen, false, []string{suiteB + "curve::p384_generate_private_key"}),
		nt(r, "ECDH-P-256", opDerive, false, []string{suiteB + "ecdh::p256_ecdh"}),
		nt(r, "ECDH-P-384", opDerive, false, []string{suiteB + "ecdh::p384_ecdh"}),
		nt(r, "ECDSA", opKeygen, true, []string{suiteB + "ecdsa::signing::EcdsaKeyPair::generate_pkcs8"}),
		nt(r, "ECDSA", opSign, true, []string{suiteB + "ecdsa::signing::EcdsaKeyPair::sign", suiteB + "ecdsa::signing::EcdsaKeyPair::sign_digest"}),
		nt(r, "ECDSA", opVerify, true, []string{"<" + suiteB + "ecdsa::verification::EcdsaVerificationAlgorithm as ring::signature::VerificationAlgorithm>::verify",
			suiteB + "ecdsa::verification::EcdsaVerificationAlgorithm::verify_digest"}),
		nt(r, "ED25519", opKeygen, false, []string{ed + "signing::Ed25519KeyPair::generate_pkcs8"}),
		nt(r, "ED25519", opSign, false, []string{ed + "signing::Ed25519KeyPair::sign"}),
		nt(r, "ED25519", opVerify, false, []string{"<" + ed + "verification::EdDSAParameters as ring::signature::VerificationAlgorithm>::verify"}),
		nt(r, "RSA", opSign, false, []string{"ring::rsa::keypair::KeyPair::sign", "ring::rsa::keypair::KeyPair::rsa_private_in_place"}),
		nt(r, "RSA", opVerify, false, []string{"<ring::rsa::RsaParameters as ring::signature::VerificationAlgorithm>::verify", "ring::rsa::verification::verify_rsa_"}),
		// An AEAD's key setup, once per key (symmetric.go), through its
		// algorithm's table.
		namedTarget{library: r, algorithm: "AES-128-GCM", op: opCipher, untimed: true, funcs: []string{"ring::aead::algorithm::aes_gcm_init_128"}},
		namedTarget{library: r, algorithm: "AES-256-GCM", op: opCipher, untimed: true, funcs: []string{"ring::aead::algorithm::aes_gcm_init_256"}},
		namedTarget{library: r, algorithm: "CHACHA20-POLY1305", op: opCipher, untimed: true, funcs: []string{"ring::aead::algorithm::chacha20_poly1305_init"}},
	)
	t = append(t, pureRustTargets()...)
	t = append(t, rustCryptoSymTargets()...)
	t = append(t, nettleTargets()...)
	m = append(m, nettleMarkers()...)
	t = append(t, leancryptoTargets()...)
	t = append(t, sodiumTargets()...)
	t = append(t, mbedtlsTargets()...)
	t = append(t, wolfsslTargets()...)
	m = append(m,
		namedMarker{library: r, name: "P-256", funcs: []string{suiteB + "ops::p256::p256_point_mul_base_impl", suiteB + "ops::p256::twin_mul_nistz256", suiteB + "ops::p256::p256_scalar_inv_to_mont", "p256_point_mul", "p256_point_mul_base", "p256_point_mul_base_vartime"}},
		namedMarker{library: r, name: "P-384", funcs: []string{suiteB + "ops::p384::p384_point_mul_base_impl", suiteB + "ops::p384::p384_scalar_inv_to_mont", "p384_point_mul"}},
		namedMarker{library: lc, name: "P-224", object: "EC_group_p224_storage"},
		namedMarker{library: lc, name: "P-256", object: "EC_group_p256_storage"},
		namedMarker{library: lc, name: "P-384", object: "EC_group_p384_storage"},
		namedMarker{library: lc, name: "P-521", object: "EC_group_p521_storage"},
		namedMarker{library: lc, name: "secp256k1", object: "EC_group_secp256k1_storage"},
		namedMarker{library: bs, name: "P-224", object: "EC_group_p224_storage"},
		namedMarker{library: bs, name: "P-256", object: "EC_group_p256_storage"},
		namedMarker{library: bs, name: "P-384", object: "EC_group_p384_storage"},
		namedMarker{library: bs, name: "P-521", object: "EC_group_p521_storage"},
	)
	// Known from names, so for any library.
	for _, v := range rustVariants {
		m = append(m, namedMarker{name: v.marker})
	}
	return t, m
}

// ossLegacyTargets are the functions AWS-LC and BoringSSL share, from the
// OpenSSL interface they both started from: the lowest ones that still say
// which operation this is. The EVP layer above them would need the
// library's struct layouts to name the algorithm.
func ossLegacyTargets(lib string) []namedTarget {
	return []namedTarget{
		nt(lib, "X25519", opKeygen, false, []string{"X25519_keypair"}),
		nt(lib, "X25519", opDerive, false, []string{"X25519"}),
		nt(lib, "ED25519", opKeygen, false, []string{"ED25519_keypair", "ED25519_keypair_from_seed"}),
		nt(lib, "ED25519", opSign, false, []string{"ED25519_sign"}),
		nt(lib, "ED25519", opVerify, false, []string{"ED25519_verify"}),
		// Only functions whose arguments are part of the library's public
		// interface, since the curve is found through one of them.
		nt(lib, "EC", opKeygen, true, []string{"EC_KEY_generate_key:1", "EC_KEY_generate_key_fips:1"}),
		nt(lib, "ECDH", opDerive, true, []string{"ECDH_compute_key:4", "ECDH_compute_key_fips:4"}),
		nt(lib, "ECDSA", opSign, true, []string{"ECDSA_sign:6", "ECDSA_do_sign:3"}),
		nt(lib, "ECDSA", opVerify, true, []string{"ECDSA_verify:6", "ECDSA_do_verify:4"}),
		nt(lib, "RSA", opKeygen, false, []string{"RSA_generate_key_ex", "RSA_generate_key_fips"}),
		nt(lib, "RSA", opSign, false, []string{"RSA_sign", "RSA_sign_pss_mgf1", "RSA_sign_raw"}),
		nt(lib, "RSA", opVerify, false, []string{"RSA_verify", "RSA_verify_pss_mgf1", "RSA_verify_raw"}),
		nt(lib, "RSA", opEncrypt, false, []string{"RSA_encrypt", "RSA_public_encrypt"}),
		nt(lib, "RSA", opDecrypt, false, []string{"RSA_decrypt", "RSA_private_decrypt"}),
	}
}

// symmetric reports whether the target is a cipher's or a digest's setup.
func (t namedTarget) symmetric() bool { return t.op == opCipher || t.op == opDigest }

func nt(library, algorithm string, op uint64, curve bool, funcs []string) namedTarget {
	return namedTarget{library: library, algorithm: algorithm, op: op, curve: curve, funcs: funcs}
}

// pureRustTargets are the operations of the pure-Rust crates, by the crate
// the probed function is in. Each is a generic function, compiled into the
// program that uses it; where the compiler inlined one into its caller in
// a build, the next one listed may still be there.
func pureRustTargets() (t []namedTarget) {
	const ec, ecdsa = "elliptic-curve", "ecdsa"
	t = append(t,
		// A key is counted when its public key is computed, a scalar
		// multiplication of the curve's generator that survives inlining
		// where drawing the secret scalar does not. Inside an agreement or
		// a signature the multiplication is not counted.
		namedTarget{library: ec, algorithm: "EC", op: opKeygen, curve: true, funcs: []string{"elliptic_curve::public_key::PublicKey::from_secret_scalar",
			"ecdsa::signing::SigningKey::random", "<primeorder::projective::ProjectivePoint as core::ops::arith::Mul>::mul"}},
		namedTarget{library: ec, algorithm: "ECDH", op: opDerive, curve: true, funcs: []string{"elliptic_curve::ecdh::diffie_hellman"}},
		namedTarget{library: ecdsa, algorithm: "ECDSA", op: opSign, curve: true, funcs: []string{"ecdsa::hazmat::sign_prehashed",
			"<* as ecdsa::hazmat::SignPrimitive>::try_sign_prehashed_rfc6979", "ecdsa::hazmat::SignPrimitive::try_sign_prehashed_rfc6979",
			"<* as ecdsa::hazmat::SignPrimitive>::try_sign_prehashed", "ecdsa::hazmat::SignPrimitive::try_sign_prehashed"}},
		namedTarget{library: ecdsa, algorithm: "ECDSA", op: opVerify, curve: true, funcs: []string{"ecdsa::hazmat::verify_prehashed",
			"<* as ecdsa::hazmat::VerifyPrimitive>::verify_prehashed", "ecdsa::hazmat::VerifyPrimitive::verify_prehashed"}},
	)
	// The dalek crates. A key pair is counted when its public key is
	// computed from the secret one, which is also what loading one does.
	const ed, x = "ed25519-dalek", "x25519-dalek"
	t = append(t,
		namedTarget{library: ed, algorithm: "ED25519", op: opKeygen, funcs: []string{"<ed25519_dalek::verifying::VerifyingKey as core::convert::From>::from|ExpandedSecretKey"}},
		namedTarget{library: ed, algorithm: "ED25519", op: opSign, funcs: []string{"<ed25519_dalek::signing::SigningKey as signature::signer::Signer>::try_sign",
			"ed25519_dalek::signing::SigningKey::sign_prehashed"}},
		namedTarget{library: ed, algorithm: "ED25519", op: opVerify, funcs: []string{"<ed25519_dalek::verifying::VerifyingKey as signature::verifier::Verifier>::verify",
			"ed25519_dalek::verifying::VerifyingKey::verify_strict", "ed25519_dalek::verifying::VerifyingKey::verify_prehashed"}},
		namedTarget{library: x, algorithm: "X25519", op: opKeygen, funcs: []string{"<x25519_dalek::x25519::PublicKey as core::convert::From>::from|Secret"}},
		namedTarget{library: x, algorithm: "X25519", op: opDerive, funcs: []string{"x25519_dalek::x25519::StaticSecret::diffie_hellman",
			"x25519_dalek::x25519::EphemeralSecret::diffie_hellman", "x25519_dalek::x25519::ReusableSecret::diffie_hellman", "x25519_dalek::x25519::x25519"}},
	)
	// RSA. The padding schemes' own functions where the compiler kept
	// them, and the signing and verifying keys' trait methods.
	const rsa = "rsa"
	t = append(t,
		namedTarget{library: rsa, algorithm: "RSA", op: opKeygen, funcs: []string{"rsa::key::RsaPrivateKey::new", "rsa::algorithms::generate::generate_multi_prime_key_with_exp"}},
		namedTarget{library: rsa, algorithm: "RSA", op: opSign, funcs: []string{
			"<rsa::pkcs1v15::signing_key::SigningKey as signature::signer::RandomizedSigner>::try_sign_with_rng",
			"<rsa::pkcs1v15::signing_key::SigningKey as signature::signer::Signer>::try_sign",
			"<rsa::pss::signing_key::SigningKey as signature::signer::RandomizedSigner>::try_sign_with_rng",
			"<rsa::pss::blinded_signing_key::BlindedSigningKey as signature::signer::RandomizedSigner>::try_sign_with_rng",
			"rsa::pss::sign_digest"}},
		namedTarget{library: rsa, algorithm: "RSA", op: opVerify, funcs: []string{
			"<rsa::pkcs1v15::verifying_key::VerifyingKey as signature::verifier::Verifier>::verify",
			"<rsa::pss::verifying_key::VerifyingKey as signature::verifier::Verifier>::verify",
			"rsa::pss::verify_digest"}},
		namedTarget{library: rsa, algorithm: "RSA", op: opEncrypt, funcs: []string{
			"<rsa::oaep::Oaep as rsa::traits::padding::PaddingScheme>::encrypt",
			"<rsa::pkcs1v15::Pkcs1v15Encrypt as rsa::traits::padding::PaddingScheme>::encrypt"}},
		// PKCS #1 v1.5 encryption is often inlined whole, except for its
		// padding, which is then counted.
		namedTarget{library: rsa, algorithm: "RSA", op: opEncrypt, untimed: true, funcs: []string{"rsa::algorithms::pkcs1v15::pkcs1v15_encrypt_pad"}},
		namedTarget{library: rsa, algorithm: "RSA", op: opDecrypt, funcs: []string{
			"<rsa::oaep::Oaep as rsa::traits::padding::PaddingScheme>::decrypt",
			"<rsa::pkcs1v15::Pkcs1v15Encrypt as rsa::traits::padding::PaddingScheme>::decrypt"}},
	)
	// ML-KEM. The inner functions are the K-PKE scheme ML-KEM is built on,
	// reached for encapsulation when the outer function was inlined;
	// inside a decapsulation, which also encrypts, they are not counted.
	const kem = "ml-kem"
	t = append(t,
		namedTarget{library: kem, algorithm: "ML-KEM", op: opKeygen, curve: true, funcs: []string{"<ml_kem::kem::Kem as ml_kem::KemCore>::generate",
			"<ml_kem::kem::Kem as ml_kem::KemCore>::generate_deterministic", "ml_kem::pke::DecryptionKey::generate"}},
		namedTarget{library: kem, algorithm: "ML-KEM", op: opEncapsulate, curve: true, funcs: []string{"<ml_kem::kem::EncapsulationKey as kem::Encapsulate>::encapsulate",
			"ml_kem::pke::EncryptionKey::encrypt"}},
		namedTarget{library: kem, algorithm: "ML-KEM", op: opDecapsulate, curve: true, funcs: []string{"<ml_kem::kem::DecapsulationKey as kem::Decapsulate>::decapsulate",
			"ml_kem::pke::DecryptionKey::decrypt"}},
	)
	return t
}

// rustCryptoSymTargets are RustCrypto's ciphers and digests. Their setup is
// generic code inlined into its callers, so what is probed is what is
// left: an AEAD's encryption and decryption, per message, a block mode's
// AES calls, AES's key schedule, a stream cipher's keystream, and a
// digest's compression function, per batch of blocks (BLAKE2's setup
// survives), all only in sampling windows; and DES's key schedule,
// continuously. The newer symbol mangling names the generic arguments,
// and so the cipher, mode and key size; with the older one AES-GCM,
// AES-GCM-SIV and AES-CCM have no key size, and the modes and ChaCha20
// on its own are not seen.
func rustCryptoSymTargets() (t []namedTarget) {
	aead := func(library, alg, spec, token string) namedTarget {
		f := spec
		if token != "" {
			f += "|" + token
		}
		return namedTarget{library: library, algorithm: alg, op: opCipher, sampled: true, funcs: []string{f}}
	}
	const gcm, cc = "<aes_gcm::AesGcm as aead::*>::*crypt*", "<chacha20poly1305::ChaChaPoly1305 as aead::*>::*crypt*"
	for _, k := range []string{"128", "192", "256"} {
		t = append(t, aead("aes-gcm", "AES-"+k+"-GCM", gcm, "::Aes"+k+","))
	}
	t = append(t, aead("aes-gcm", "AES-GCM", gcm, ""),
		aead("chacha20poly1305", "CHACHA20-POLY1305", cc, "chacha20::ChaChaCore<"),
		aead("chacha20poly1305", "XCHACHA20-POLY1305", cc, "chacha20::xchacha::XChaChaCore<"))
	const siv, ccm = "<aes_gcm_siv::AesGcmSiv as aead::*>::*crypt*", "<ccm::Ccm as aead::*>::*crypt*"
	for _, k := range []string{"128", "192", "256"} {
		t = append(t, aead("aes-gcm-siv", "AES-"+k+"-GCM-SIV", siv, "::Aes"+k+">"),
			aead("ccm", "AES-"+k+"-CCM", ccm, "::Aes"+k+","))
	}
	t = append(t, aead("aes-gcm-siv", "AES-GCM-SIV", siv, ""), aead("ccm", "AES-CCM", ccm, ""))
	// The block modes are inlined into their callers, but the AES each
	// runs on calls back into them through a function compiled for the
	// CPU's AES instructions, named for both.
	for _, k := range []string{"128", "192", "256"} {
		mode := "<*aes::*::Aes" + k + " as cipher::block::Block*>::*crypt_with_backend*"
		t = append(t, aead("ctr", "AES-"+k+"-CTR", mode, "ctr::backend::Closure<"), aead("cbc", "AES-"+k+"-CBC", mode, "cbc::"),
			aead("cfb-mode", "AES-"+k+"-CFB", mode, "cfb_mode::"), aead("ofb", "AES-"+k+"-OFB", mode, "ofb::"),
			// XTS keeps its own function, per sector; its two keys are
			// each the cipher's size.
			aead("xts-mode", "AES-"+k+"-XTS", "xts_mode::Xts128::*crypt_*", "::Aes"+k+">"))
	}
	// AES's key schedule, which every mode runs (AES-GCM-SIV per message):
	// as with Nettle's, the algorithm has no mode.
	for _, k := range []string{"128", "192", "256"} {
		t = append(t, namedTarget{library: "aes", algorithm: "AES-" + k, op: opCipher, sampled: true, funcs: []string{
			"aes::ni::aes" + k + "::expand_key", "aes::soft::fixslice::aes" + k + "_key_schedule",
			"aes::armv8::expand::expand_key|expand_key::<" + map[string]string{"128": "16", "192": "24", "256": "32"}[k] + ",",
			"<aes::*::Aes" + k + "* as *KeyInit>::new"}})
	}
	// ChaCha20 on its own (20 rounds: ten double rounds, as a type).
	r10 := "<typenum::uint::UInt<typenum::uint::UInt<typenum::uint::UInt<typenum::uint::UInt<typenum::uint::UTerm, typenum::bit::B1>, typenum::bit::B0>, typenum::bit::B1>, typenum::bit::B0>"
	t = append(t, namedTarget{library: "chacha20", algorithm: "XCHACHA20", op: opCipher, sampled: true, funcs: []string{
		"<cipher::stream_wrapper::StreamCipherCoreWrapper as cipher::stream::StreamCipher>::*apply_keystream|chacha20::xchacha::XChaChaCore" + r10,
		"<chacha20::xchacha::XChaChaCore as *KeyIvInit>::new|XChaChaCore" + r10}},
		namedTarget{library: "chacha20", algorithm: "CHACHA20", op: opCipher, sampled: true, funcs: []string{
			"<cipher::stream_wrapper::StreamCipherCoreWrapper as cipher::stream::StreamCipher>::*apply_keystream|chacha20::ChaChaCore" + r10,
			"<chacha20::ChaChaCore as cipher::stream_core::StreamCipherCore>::process_with_backend|chacha20::ChaChaCore" + r10}},
		// DES's key schedule, which 3DES runs for each of its keys: both
		// weak, and set once per key, so counted continuously.
		namedTarget{library: "des", algorithm: "DES/DES-EDE3", op: opCipher, funcs: []string{"des::des::gen_keys"}})
	digest := func(library, alg string, funcs ...string) namedTarget {
		return namedTarget{library: library, algorithm: alg, op: opDigest, sampled: true, funcs: funcs}
	}
	return append(t,
		// One compression function serves each pair of SHA-2 sizes.
		digest("sha2", "SHA224/SHA256", "sha2::sha256::compress256"),
		digest("sha2", "SHA384/SHA512", "sha2::sha512::compress512"),
		digest("sha1", "SHA1", "sha1::compress::compress"),
		digest("md-5", "MD5", "md5::compress::soft::compress", "md5::compress::compress"),
		digest("keccak", "KECCAK", "keccak::p1600", "keccak::f1600"),
		digest("blake2", "BLAKE2B", "blake2::Blake2bVarCore::new_with_params"),
		digest("blake2", "BLAKE2S", "blake2::Blake2sVarCore::new_with_params"))
}

// rustVariants are type arguments that complete an algorithm's name.
var rustVariants = []struct{ token, marker string }{
	{"p224::NistP224", "P-224"}, {"p256::NistP256", "P-256"}, {"p384::NistP384", "P-384"}, {"p521::NistP521", "P-521"},
	{"k256::Secp256k1", "secp256k1"},
	{"ml_kem::MlKem512Params", "512"}, {"ml_kem::MlKem768Params", "768"}, {"ml_kem::MlKem1024Params", "1024"},
}

// variantMarker returns the marker for the first variant named in a
// function's full name, or 0.
func variantMarker(full string) uint64 {
	for i, v := range rustVariants {
		if strings.Contains(full, v.token) {
			for j, m := range namedMarkers {
				if m.library == "" && m.name == rustVariants[i].marker {
					return uint64(j + 1)
				}
			}
		}
	}
	return 0
}

// namedCookie packs a target, or a marker, for the kernel side.
func namedCookie(target int, keyArg, preset uint64) uint64 {
	c := namedTargets[target].op | keyArg<<8 | flavorNamed<<16 | uint64(target)<<24 | preset<<presetBit
	if namedTargets[target].untimed {
		c |= untimedBit
	}
	if namedTargets[target].sampled {
		c |= 1 << 15
	}
	if namedTargets[target].pointMul {
		c |= pointMulBit
	}
	if t := namedTargets[target]; t.set != "" {
		c &^= 0xffff << presetBit
		if t.setValue {
			c |= setValueBit
		} else {
			c |= setPtrBit | (t.setOff&0xff)<<presetBit | (t.setPtr&0x3f)<<setPtrShift
			if t.setByte {
				c |= setByteBit
			}
		}
	}
	return c
}

func markerCookie(marker int) uint64 {
	return flavorNamed<<16 | uint64(marker+1)<<24 | markerBit
}

// namedAlgorithm turns the kernel side's key back into a library and an
// algorithm.
func namedAlgorithm(nid int32) (library, algorithm string, op uint32, untimed, ok bool) {
	target, mark := int(nid&0xffff), int(uint32(nid)>>16)
	if target >= len(namedTargets) {
		return "", "", 0, false, false
	}
	t := namedTargets[target]
	algorithm = t.algorithm
	if t.set != "" {
		if name, ok := setNames[t.set][uint32(mark&^setMark)]; ok && mark&setMark != 0 {
			algorithm = withVariant(t.algorithm, name)
		}
	} else if t.curve && mark >= 1 && mark <= len(namedMarkers) {
		if m := namedMarkers[mark-1]; m.library == t.library || m.library == "" {
			algorithm += "-" + m.name
		}
	}
	return t.library, algorithm, uint32(t.op), t.untimed, true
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
	type rustFn struct {
		addr       uint64
		path, full string
		name       string
	}
	var rust []rustFn
	prefilter := rustCrateIdents()
	versions := map[string]string{}
	objects := map[string]uint64{}
	// Unprefixed, which is BoringSSL's if the program has it and nothing
	// says AWS-LC.
	plain, plainObjects := map[string]fn{}, map[string]uint64{}
	// BoringSSL's symmetric setup functions and AEADs (symmetric.go), and
	// AWS-LC's AEADs, which it names with its prefix where they are global.
	bsFuncs, bsObjects, lcObjects := map[string]uint64{}, map[uint64]int{}, map[uint64]int{}
	// ring's digest algorithms, by address, as one more than their index in
	// ringDigests.
	ringObjects := map[uint64]int{}
	var boring, awslc bool
	for _, s := range syms {
		switch s.Name {
		case "BORINGSSL_self_test":
			boring = boring || s.Section != elf.SHN_UNDEF
		case "AWSLC_version_string", "awslc_version_string":
			awslc = true
		}
		if elf.ST_TYPE(s.Info) == elf.STT_OBJECT && s.Value != 0 {
			name := cppStatic.ReplaceAllString(s.Name, "")
			if plainCNames[name] {
				plainObjects[name] = s.Value
			}
			if i, ok := bsAEADIndex[objectName(s.Name)]; ok {
				bsObjects[s.Value], lcObjects[s.Value] = i, i
			}
			if strings.Contains(s.Name, "4ring6digest") {
				if path, _, ok := rustName(s.Name); ok {
					for i, d := range ringDigests {
						if path == d.object {
							ringObjects[s.Value] = i + 1
						}
					}
				}
			}
			for _, p := range namedPrefixes {
				if m := p.re.FindString(name); m != "" {
					objects[p.library+" "+name[len(m):]] = s.Value
					if i, ok := bsAEADIndex[objectName(name[len(m):])]; ok && p.library == "aws-lc" {
						lcObjects[s.Value] = i
					}
				}
			}
		}
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || s.Value == 0 {
			continue
		}
		if strings.HasPrefix(s.Name, "_R") || strings.HasPrefix(s.Name, "_ZN") {
			if !containsAny(s.Name, prefilter) {
				continue
			}
			if path, full, ok := rustName(s.Name); ok {
				rust = append(rust, rustFn{s.Value, path, full, s.Name})
			}
			continue
		}
		if plainCNames[s.Name] {
			plain[s.Name] = fn{s.Value, s.Name}
		}
		if bsSymNames[s.Name] {
			bsFuncs[s.Name] = s.Value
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
	// Only in an executable: for a shared library the curves' addresses
	// would need its own load address.
	boringPlain := boring && !awslc && len(plain) > 0 && !sharedLibrary(f)
	if boringPlain {
		// BoringSSL keeps no version in the program.
		c["boringssl"], versions["boringssl"] = plain, ""
		for name, addr := range plainObjects {
			objects["boringssl "+name] = addr
		}
	}
	if len(versions) == 0 && len(rust) == 0 {
		return lib
	}
	prefixed := map[string]bool{}
	for l := range versions {
		prefixed[l] = true
	}
	taken := map[uint64]bool{}
	find := func(library string, funcs []string, add func(name string, off, keyArg, preset uint64)) {
		for _, want := range funcs {
			if !strings.Contains(want, "::") {
				want, arg, _ := strings.Cut(want, ":")
				keyArg, _ := strconv.ParseUint(arg, 10, 8)
				if s, ok := c[library][want]; ok {
					if off, ok := offset(s.addr); ok && !taken[off] {
						taken[off] = true
						add(s.name, off, keyArg, 0)
					}
				}
				continue
			}
			spec, token, _ := strings.Cut(want, "|")
			re := globRe(spec)
			for _, s := range rust {
				if !re.MatchString(s.path) || !strings.Contains(s.full, token) {
					continue
				}
				if off, ok := offset(s.addr); ok && !taken[off] {
					taken[off] = true
					add(s.name, off, 0, variantMarker(s.full))
				}
			}
		}
	}
	// found: libraries with public-key targets; used: with any.
	found, used := map[string]bool{}, map[string]bool{}
	for i, t := range namedTargets {
		find(t.library, t.funcs, func(name string, off, keyArg, preset uint64) {
			c := namedCookie(i, keyArg, preset)
			if t.sampled {
				lib.winSymbols, lib.winOffsets, lib.winCookies = append(lib.winSymbols, name), append(lib.winOffsets, off), append(lib.winCookies, c)
			} else {
				lib.symbols, lib.offsets, lib.cookies = append(lib.symbols, name), append(lib.offsets, off), append(lib.cookies, c)
			}
			used[t.library] = true
			if !t.symmetric() {
				found[t.library] = true
			}
		})
	}
	// The version of a pure-Rust crate, where its source paths are there
	// to say.
	var crates map[string]string
	for l := range used {
		if !prefixed[l] {
			if crates == nil {
				crates = crateVersions(f)
			}
			versions[l] = crates[l]
		}
	}
	for i, mk := range namedMarkers {
		if !found[mk.library] {
			continue
		}
		find(mk.library, mk.funcs, func(name string, off, _, _ uint64) {
			lib.markSymbols, lib.markOffsets, lib.markCookies = append(lib.markSymbols, name), append(lib.markOffsets, off), append(lib.markCookies, markerCookie(i))
		})
		if addr, ok := objects[mk.library+" "+mk.object]; ok && mk.object != "" {
			if lib.objects == nil {
				lib.objects = map[uint64]uint32{}
			}
			lib.objects[addr] = uint32(i + 1)
		}
	}
	if boringPlain && found["boringssl"] {
		lib.addSym(bsSym, symBoringSSL, 0, func(name string) (uint64, bool) {
			if addr, ok := bsFuncs[name]; ok {
				return offset(addr)
			}
			return 0, false
		})
		lib.addAEADs(bsObjects)
	} else if prefixed["aws-lc"] {
		// AWS-LC's interface is BoringSSL's; its EVP_MD_CTX keeps the
		// digest first.
		lib.addSym(lcSym, symBoringSSL, symLayoutAWSLC, func(name string) (uint64, bool) {
			if s, ok := c["aws-lc"][name]; ok {
				return offset(s.addr)
			}
			return 0, false
		})
		funcs := map[string]uint64{}
		for name, s := range c["aws-lc"] {
			funcs[name] = s.addr
		}
		lib.addLibSym(symAWSLC, funcs, offset, versions["aws-lc"])
		lib.addAEADs(lcObjects)
	}
	if prefixed["ring"] {
		funcs := map[string]uint64{}
		for _, s := range rust {
			for _, t := range libSyms[symRing].targets {
				if s.path == t.symbol {
					funcs[s.path] = s.addr
				}
			}
		}
		lib.addLibSymFor(symRing, funcs, offset, versions["ring"], f.Machine)
		for addr, i := range ringObjects {
			if lib.objects == nil {
				lib.objects = map[uint64]uint32{}
			}
			lib.objects[addr] = uint32(i)
		}
	}
	if len(lib.offsets)+len(lib.symOffsets)+len(lib.winOffsets) == 0 {
		return library{}
	}
	lib.flavor, lib.versions, lib.entry = flavorNamed, versions, f.Entry
	return lib
}

// addAEADs lists where BoringSSL's or AWS-LC's AEADs are, for the probe to
// know them by.
func (lib *library) addAEADs(objects map[uint64]int) {
	for addr, i := range objects {
		if lib.objects == nil {
			lib.objects = map[uint64]uint32{}
		}
		lib.objects[addr] = uint32(symAEAD + i)
	}
}

// sharedLibrary reports whether an ELF file is a shared library rather
// than an executable, by its having a soname.
func sharedLibrary(f *elf.File) bool {
	names, _ := f.DynString(elf.DT_SONAME)
	return len(names) > 0
}

// without returns the library with the named targets and markers of some
// libraries left out, or an empty one if nothing is left.
func (l library) without(drop func(library string) bool) library {
	return l.filter(drop, false)
}

// filter is without, and with noSym also leaves out every symmetric probe.
func (l library) filter(drop func(library string) bool, noSym bool) library {
	out := l
	out.symbols, out.offsets, out.cookies = nil, nil, nil
	for i, c := range l.cookies {
		if t := namedTargets[(c>>24)&0xffff]; !drop(t.library) && !(noSym && t.symmetric()) {
			out.symbols, out.offsets, out.cookies = append(out.symbols, l.symbols[i]), append(out.offsets, l.offsets[i]), append(out.cookies, c)
		}
	}
	out.symSymbols, out.symOffsets, out.symCookies = nil, nil, nil
	out.winSymbols, out.winOffsets, out.winCookies = nil, nil, nil
	if !noSym {
		for i, c := range l.symCookies {
			if !drop(cookieLibrary(c)) {
				out.symSymbols, out.symOffsets, out.symCookies = append(out.symSymbols, l.symSymbols[i]), append(out.symOffsets, l.symOffsets[i]), append(out.symCookies, c)
			}
		}
		for i, c := range l.winCookies {
			if !drop(cookieLibrary(c)) {
				out.winSymbols, out.winOffsets, out.winCookies = append(out.winSymbols, l.winSymbols[i]), append(out.winOffsets, l.winOffsets[i]), append(out.winCookies, c)
			}
		}
	}
	if len(out.offsets)+len(out.symOffsets)+len(out.winOffsets) == 0 {
		return library{}
	}
	out.markSymbols, out.markOffsets, out.markCookies = nil, nil, nil
	for i, c := range l.markCookies {
		if !drop(namedMarkers[(c>>24)&0xffff-1].library) {
			out.markSymbols, out.markOffsets, out.markCookies = append(out.markSymbols, l.markSymbols[i]), append(out.markOffsets, l.markOffsets[i]), append(out.markCookies, c)
		}
	}
	out.versions = map[string]string{}
	for lib, v := range l.versions {
		if !drop(lib) {
			out.versions[lib] = v
		}
	}
	return out
}

var (
	legacyHash   = regexp.MustCompile(`17h[0-9a-f]{16}E$`)
	legacySuffix = regexp.MustCompile(`::h[0-9a-f]{16}$`)
	llvmSuffix   = regexp.MustCompile(`\.llvm\.\d+$`)
)

// rustName demangles a Rust function's symbol. full is its whole name, with
// type arguments where the mangling keeps them; path is the name without
// any, and with an inherent method written as a plain path, so that both
// manglings of a function give the same one:
//
//	<ml_kem::pke::EncryptionKey<ml_kem::MlKem768Params>>::encrypt  (v0)
//	ml_kem::pke::EncryptionKey<P>::encrypt                         (legacy)
//	ml_kem::pke::EncryptionKey::encrypt                            (path)
func rustName(sym string) (path, full string, ok bool) {
	sym = llvmSuffix.ReplaceAllString(sym, "")
	if !strings.HasPrefix(sym, "_R") && !(strings.HasPrefix(sym, "_ZN") && legacyHash.MatchString(sym)) {
		return "", "", false
	}
	full, err := demangle.ToString(sym)
	if err != nil {
		return "", "", false
	}
	full = legacySuffix.ReplaceAllString(full, "")
	return stripGenerics(full), full, true
}

// stripGenerics removes type arguments from a demangled Rust name, and
// unwraps "<Type>::f" to "Type::f". The angle brackets of "<T as Trait>"
// stay: they are not arguments.
func stripGenerics(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '<' {
			b.WriteByte(s[i])
			continue
		}
		prev := byte(0)
		if i > 0 {
			prev = s[i-1]
		}
		turbofish := strings.HasSuffix(b.String(), "::") && i >= 2
		if !turbofish && !(prev == '_' || prev >= '0' && prev <= '9' || prev >= 'A' && prev <= 'Z' || prev >= 'a' && prev <= 'z') {
			b.WriteByte('<')
			continue
		}
		// Skip to the matching '>', not counting the one of "->".
		depth := 0
		for ; i < len(s); i++ {
			if s[i] == '<' {
				depth++
			} else if s[i] == '>' && s[i-1] != '-' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if turbofish {
			out := strings.TrimSuffix(b.String(), "::")
			b.Reset()
			b.WriteString(out)
		}
	}
	out := b.String()
	if rest, ok := strings.CutPrefix(out, "<"); ok {
		if inner, name, ok := strings.Cut(rest, ">::"); ok && !strings.Contains(inner, " as ") && !strings.Contains(inner, "<") {
			return inner + "::" + name
		}
	}
	return out
}

// globRe matches a name in which "*" stands for anything.
func globRe(spec string) *regexp.Regexp {
	parts := strings.Split(spec, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("^" + strings.Join(parts, ".*") + "$")
}

// rustCrateIdents are the crate names that probed Rust functions are in,
// as their symbols spell them: the name with "_" for "-", after its length
// or, in an older-style trait method's, before "..".
func rustCrateIdents() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, strconv.Itoa(len(id))+id, id+"..")
		}
	}
	for _, t := range namedTargets {
		for _, f := range t.funcs {
			if crate, _, ok := strings.Cut(f, "::"); ok {
				add(strings.ReplaceAll(t.library, "-", "_"))
				// A function of another crate's that does the operation.
				if crate = strings.TrimPrefix(crate, "<"); !strings.ContainsAny(crate, "* ") {
					add(crate)
				}
			}
		}
	}
	return out
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

var crateSourceRe = regexp.MustCompile(`/([a-z0-9_-]+)-(\d+\.\d+\.\d+[a-z0-9.+-]*)/src/`)

// crateVersions finds the crates whose source paths an executable's panic
// messages name, with their versions.
func crateVersions(f *elf.File) map[string]string {
	out := map[string]string{}
	sec := f.Section(".rodata")
	if sec == nil || sec.Size > 256<<20 {
		return out
	}
	data, err := sec.Data()
	if err != nil {
		return out
	}
	for _, m := range crateSourceRe.FindAllSubmatch(data, -1) {
		out[string(m[1])] = string(m[2])
	}
	return out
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
