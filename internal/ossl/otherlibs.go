package ossl

import "regexp"

// libsodium, Mbed TLS and wolfSSL are probed like Nettle: their exported
// functions are named targets (§5.6 of the design), found in the shared
// library's dynamic symbols.
//
// libsodium's functions name their operation and algorithm. Mbed TLS's and
// wolfSSL's elliptic-curve functions serve every curve, and the curve is a
// number in the group or key they are given, which the kernel side reads
// (see namedTarget.set): an Mbed TLS group, ECDSA or ECDH context starts
// with its curve's mbedtls_ecp_group_id, and a wolfSSL ecc_key points at
// its curve's parameters (dp), whose second field is its ecc_curve_id.
// wolfSSL's ML-KEM and ML-DSA keys carry their parameter set likewise.

// sodiumTargets are libsodium's public-key functions.
func sodiumTargets() []namedTarget {
	const n = "libsodium"
	box := []string{"crypto_box", "crypto_box_open", "crypto_box_easy", "crypto_box_open_easy", "crypto_box_detached",
		"crypto_box_open_detached", "crypto_box_seal", "crypto_box_seal_open", "crypto_box_beforenm",
		"crypto_box_curve25519xsalsa20poly1305", "crypto_box_curve25519xsalsa20poly1305_open", "crypto_box_curve25519xsalsa20poly1305_beforenm"}
	for _, f := range []string{"easy", "open_easy", "detached", "open_detached", "seal", "seal_open", "beforenm"} {
		box = append(box, "crypto_box_curve25519xchacha20poly1305_"+f)
	}
	return []namedTarget{
		nt(n, "X25519", opKeygen, false, []string{"crypto_box_keypair", "crypto_box_seed_keypair",
			"crypto_box_curve25519xsalsa20poly1305_keypair", "crypto_box_curve25519xsalsa20poly1305_seed_keypair",
			"crypto_box_curve25519xchacha20poly1305_keypair", "crypto_box_curve25519xchacha20poly1305_seed_keypair",
			"crypto_kx_keypair", "crypto_kx_seed_keypair", "crypto_scalarmult_base", "crypto_scalarmult_curve25519_base"}),
		// A box, sealed or not, is an X25519 agreement and a cipher; a
		// sealed box also makes an ephemeral key pair, inside the one call.
		nt(n, "X25519", opDerive, false, append([]string{"crypto_scalarmult", "crypto_scalarmult_curve25519",
			"crypto_kx_client_session_keys", "crypto_kx_server_session_keys"}, box...)),
		nt(n, "ED25519", opKeygen, false, []string{"crypto_sign_keypair", "crypto_sign_seed_keypair",
			"crypto_sign_ed25519_keypair", "crypto_sign_ed25519_seed_keypair"}),
		nt(n, "ED25519", opSign, false, []string{"crypto_sign", "crypto_sign_detached", "crypto_sign_ed25519",
			"crypto_sign_ed25519_detached", "crypto_sign_final_create", "crypto_sign_ed25519ph_final_create"}),
		nt(n, "ED25519", opVerify, false, []string{"crypto_sign_open", "crypto_sign_verify_detached", "crypto_sign_ed25519_open",
			"crypto_sign_ed25519_verify_detached", "crypto_sign_final_verify", "crypto_sign_ed25519ph_final_verify"}),
	}
}

// st is a target whose variant is a number read from its arguments (see
// namedTarget.set): at byte off of the structure the argument points at,
// through the pointer in field ptr if that is not zero, or with off < 0 the
// argument itself.
func st(library, algorithm string, op uint64, set string, off, ptr int, oneByte bool, funcs ...string) namedTarget {
	t := namedTarget{library: library, algorithm: algorithm, op: op, set: set, funcs: funcs, setByte: oneByte}
	if off < 0 {
		t.setValue = true
	} else {
		t.setOff, t.setPtr = uint64(off), uint64(ptr)
	}
	return t
}

// mbedtlsTargets are Mbed TLS's public-key functions in libmbedcrypto. Its
// TLS calls the ECDH context functions and the ECDSA ones; mbedtls_pk_*
// call these and are not probed.
func mbedtlsTargets() []namedTarget {
	const n, ec = "mbedtls", "mbedtls-ec"
	return []namedTarget{
		// The group, or the ECDSA or ECDH context, starts with the curve.
		st(n, "EC", opKeygen, ec, 0, 0, false, "mbedtls_ecp_gen_keypair:1", "mbedtls_ecdh_gen_public:1",
			"mbedtls_ecdh_make_params:1", "mbedtls_ecdh_make_public:1"),
		st(n, "EC", opKeygen, ec, -1, 0, false, "mbedtls_ecp_gen_key:1", "mbedtls_ecdsa_genkey:2"),
		st(n, "ECDSA", opSign, ec, 0, 0, false, "mbedtls_ecdsa_sign:1", "mbedtls_ecdsa_sign_det:1", "mbedtls_ecdsa_sign_det_ext:1",
			"mbedtls_ecdsa_write_signature:1", "mbedtls_ecdsa_write_signature_det:1", "mbedtls_ecdsa_write_signature_restartable:1"),
		st(n, "ECDSA", opVerify, ec, 0, 0, false, "mbedtls_ecdsa_verify:1", "mbedtls_ecdsa_read_signature:1",
			"mbedtls_ecdsa_read_signature_restartable:1"),
		st(n, "ECDH", opDerive, ec, 0, 0, false, "mbedtls_ecdh_compute_shared:1", "mbedtls_ecdh_calc_secret:1"),
		nt(n, "RSA", opKeygen, false, []string{"mbedtls_rsa_gen_key"}),
		nt(n, "RSA", opSign, false, []string{"mbedtls_rsa_pkcs1_sign", "mbedtls_rsa_rsassa_pkcs1_v15_sign",
			"mbedtls_rsa_rsassa_pss_sign", "mbedtls_rsa_rsassa_pss_sign_ext"}),
		nt(n, "RSA", opVerify, false, []string{"mbedtls_rsa_pkcs1_verify", "mbedtls_rsa_rsassa_pkcs1_v15_verify",
			"mbedtls_rsa_rsassa_pss_verify", "mbedtls_rsa_rsassa_pss_verify_ext"}),
		nt(n, "RSA", opEncrypt, false, []string{"mbedtls_rsa_pkcs1_encrypt", "mbedtls_rsa_rsaes_oaep_encrypt", "mbedtls_rsa_rsaes_pkcs1_v15_encrypt"}),
		nt(n, "RSA", opDecrypt, false, []string{"mbedtls_rsa_pkcs1_decrypt", "mbedtls_rsa_rsaes_oaep_decrypt", "mbedtls_rsa_rsaes_pkcs1_v15_decrypt"}),
		nt(n, "DH", opKeygen, false, []string{"mbedtls_dhm_make_params", "mbedtls_dhm_make_public"}),
		nt(n, "DH", opDerive, false, []string{"mbedtls_dhm_calc_secret"}),
	}
}

// wolfsslTargets are wolfCrypt's public-key functions in libwolfssl, which
// its TLS calls.
func wolfsslTargets() []namedTarget {
	const n, ec = "wolfssl", "wolfssl-ec"
	// An ecc_key's third 8-byte field points at its curve's parameters,
	// whose id is at byte 4.
	key := func(alg string, op uint64, funcs ...string) namedTarget {
		return st(n, alg, op, ec, 4, 2, false, funcs...)
	}
	var edSign, edVerify []string
	for _, c := range []string{"25519", "448"} {
		e := "wc_ed" + c
		edSign = append(edSign, e+"_sign_msg", e+"_sign_msg_ex", e+"ph_sign_hash", e+"ph_sign_msg", e+"ctx_sign_msg")
		edVerify = append(edVerify, e+"_verify_msg", e+"_verify_msg_ex", e+"_verify_msg_final", e+"ph_verify_hash", e+"ph_verify_msg", e+"ctx_verify_msg")
	}
	return []namedTarget{
		// Key generation takes the curve's id; 0 is the default for the
		// key size.
		st(n, "EC", opKeygen, ec, -1, 0, false, "wc_ecc_make_key_ex:4", "wc_ecc_make_key_ex2:4"),
		key("ECDSA", opSign, "wc_ecc_sign_hash:6", "wc_ecc_sign_hash_ex:4"),
		key("ECDSA", opVerify, "wc_ecc_verify_hash:6", "wc_ecc_verify_hash_ex:6"),
		key("ECDH", opDerive, "wc_ecc_shared_secret:1", "wc_ecc_shared_secret_ex:1"),
		nt(n, "X25519", opKeygen, false, []string{"wc_curve25519_make_key"}),
		nt(n, "X25519", opDerive, false, []string{"wc_curve25519_shared_secret", "wc_curve25519_shared_secret_ex"}),
		nt(n, "X448", opKeygen, false, []string{"wc_curve448_make_key"}),
		nt(n, "X448", opDerive, false, []string{"wc_curve448_shared_secret", "wc_curve448_shared_secret_ex"}),
		nt(n, "ED25519", opKeygen, false, []string{"wc_ed25519_make_key"}),
		nt(n, "ED25519", opSign, false, edSign[:5]),
		nt(n, "ED25519", opVerify, false, edVerify[:6]),
		nt(n, "ED448", opKeygen, false, []string{"wc_ed448_make_key"}),
		nt(n, "ED448", opSign, false, edSign[5:]),
		nt(n, "ED448", opVerify, false, edVerify[6:]),
		nt(n, "RSA", opKeygen, false, []string{"wc_MakeRsaKey"}),
		nt(n, "RSA", opSign, false, []string{"wc_RsaSSL_Sign", "wc_RsaPSS_Sign", "wc_RsaPSS_Sign_ex"}),
		nt(n, "RSA", opVerify, false, []string{"wc_RsaSSL_Verify", "wc_RsaSSL_Verify_ex", "wc_RsaSSL_Verify_ex2", "wc_RsaSSL_VerifyInline",
			"wc_RsaPSS_Verify", "wc_RsaPSS_Verify_ex", "wc_RsaPSS_VerifyInline", "wc_RsaPSS_VerifyInline_ex",
			"wc_RsaPSS_VerifyCheck", "wc_RsaPSS_VerifyCheckInline"}),
		nt(n, "RSA", opEncrypt, false, []string{"wc_RsaPublicEncrypt", "wc_RsaPublicEncrypt_ex"}),
		nt(n, "RSA", opDecrypt, false, []string{"wc_RsaPrivateDecrypt", "wc_RsaPrivateDecrypt_ex", "wc_RsaPrivateDecryptInline", "wc_RsaPrivateDecryptInline_ex"}),
		nt(n, "DH", opKeygen, false, []string{"wc_DhGenerateKeyPair"}),
		nt(n, "DH", opDerive, false, []string{"wc_DhAgree"}),
		// ML-KEM (5.8 and later): the key starts with its type.
		st(n, "ML-KEM", opKeygen, "wolfssl-mlkem", 0, 0, false, "wc_MlKemKey_MakeKey:1", "wc_MlKemKey_MakeKeyWithRandom:1"),
		st(n, "ML-KEM", opEncapsulate, "wolfssl-mlkem", 0, 0, false, "wc_MlKemKey_Encapsulate:1", "wc_MlKemKey_EncapsulateWithRandom:1"),
		st(n, "ML-KEM", opDecapsulate, "wolfssl-mlkem", 0, 0, false, "wc_MlKemKey_Decapsulate:1"),
		// Before 5.8 the same functions were wc_KyberKey_*.
		st(n, "KYBER", opKeygen, "wolfssl-kyber", 0, 0, false, "wc_KyberKey_MakeKey:1", "wc_KyberKey_MakeKeyWithRandom:1"),
		st(n, "KYBER", opEncapsulate, "wolfssl-kyber", 0, 0, false, "wc_KyberKey_Encapsulate:1", "wc_KyberKey_EncapsulateWithRandom:1"),
		st(n, "KYBER", opDecapsulate, "wolfssl-kyber", 0, 0, false, "wc_KyberKey_Decapsulate:1"),
		// ML-DSA: the key's third byte is its level. The functions with
		// a context take the key after the sixth argument, where it is
		// not read.
		st(n, "ML-DSA", opKeygen, "wolfssl-mldsa", 2, 0, true, "wc_dilithium_make_key:1", "wc_dilithium_make_key_from_seed:1"),
		st(n, "ML-DSA", opSign, "wolfssl-mldsa", 2, 0, true, "wc_dilithium_sign_msg:5"),
		st(n, "ML-DSA", opVerify, "wolfssl-mldsa", 2, 0, true, "wc_dilithium_verify_msg:6"),
		nt(n, "ML-DSA", opSign, false, []string{"wc_dilithium_sign_ctx_msg", "wc_dilithium_sign_ctx_hash", "wc_dilithium_sign_msg_with_seed",
			"wc_dilithium_sign_ctx_msg_with_seed"}),
		nt(n, "ML-DSA", opVerify, false, []string{"wc_dilithium_verify_ctx_msg", "wc_dilithium_verify_ctx_hash"}),
	}
}

// Each library's release, from a string in its read-only data.
var otherVersions = map[string]*regexp.Regexp{
	"libsodium": regexp.MustCompile(`^(1\.0\.\d+)$`),
	"mbedtls":   regexp.MustCompile(`(?i)mbed TLS (\d+\.\d+\.\d+)$`),
	// "wolfSSL 5.6.6" is there only with OpenSSL compatibility, as Ubuntu
	// builds it; every build has the bare version, as a string of its own.
	"wolfssl": regexp.MustCompile(`(?:^|wolfSSL )(\d+\.\d+\.\d+)$`),
}
