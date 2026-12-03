// Performs a known number of each public-key operation through libgcrypt,
// as GnuPG calls it, once told to on stdin. Given "kem", says whether this
// libgcrypt has its KEM interface (1.11) and exits; given "hash", whether it
// has gcry_pk_hash_sign (1.10).
#include <stdio.h>
#include <string.h>

#include <gcrypt.h>

#define HAVE_KEM (GCRYPT_VERSION_NUMBER >= 0x010b00)
#define HAVE_HASH_SIGN (GCRYPT_VERSION_NUMBER >= 0x010a00)

static int fail(const char *what, gcry_error_t err) {
	fprintf(stderr, "%s failed: %s\n", what, gcry_strerror(err));
	return 1;
}

#define CHECK(what, call)                         \
	do {                                      \
		gcry_error_t err_ = (call);       \
		if (err_)                         \
			return fail(what, err_);  \
	} while (0)

// genkey generates a key pair from parameters and splits it.
static int genkey(const char *params, gcry_sexp_t *pub, gcry_sexp_t *priv) {
	gcry_sexp_t p, pair;
	CHECK("gcry_sexp_new", gcry_sexp_new(&p, params, 0, 1));
	CHECK(params, gcry_pk_genkey(&pair, p));
	*pub = gcry_sexp_find_token(pair, "public-key", 0);
	*priv = gcry_sexp_find_token(pair, "private-key", 0);
	gcry_sexp_release(p);
	gcry_sexp_release(pair);
	return !*pub || !*priv;
}

// signs signs data n times and verifies each signature.
static int signs(gcry_sexp_t pub, gcry_sexp_t priv, gcry_sexp_t data, int n) {
	for (int i = 0; i < n; i++) {
		gcry_sexp_t sig;
		CHECK("gcry_pk_sign", gcry_pk_sign(&sig, data, priv));
		CHECK("gcry_pk_verify", gcry_pk_verify(sig, data, pub));
		gcry_sexp_release(sig);
	}
	return 0;
}

// ecdh encrypts to an elliptic-curve key, as GnuPG's ECDH does, and
// decrypts: two agreements.
static int ecdh(gcry_sexp_t pub, gcry_sexp_t priv) {
	gcry_mpi_t k = gcry_mpi_new(256);
	gcry_mpi_randomize(k, 250, GCRY_STRONG_RANDOM);
	gcry_sexp_t data, enc, e, dec;
	CHECK("gcry_sexp_build", gcry_sexp_build(&data, NULL, "%m", k));
	CHECK("gcry_pk_encrypt ECDH", gcry_pk_encrypt(&enc, data, pub));
	if (!(e = gcry_sexp_find_token(enc, "e", 0)))
		return fail("no e", 0);
	gcry_sexp_t in;
	CHECK("gcry_sexp_build", gcry_sexp_build(&in, NULL, "(enc-val(ecdh%S))", e));
	CHECK("gcry_pk_decrypt ECDH", gcry_pk_decrypt(&dec, in, priv));
	gcry_sexp_release(data), gcry_sexp_release(enc), gcry_sexp_release(e), gcry_sexp_release(in), gcry_sexp_release(dec);
	gcry_mpi_release(k);
	return 0;
}

static int run(void) {
	unsigned char hash[32] = {1};
	gcry_sexp_t pub, priv, data;

	// RSA: 1 keygen, 3 sign, 3 verify, 2 encrypt, 2 decrypt.
	if (genkey("(genkey(rsa(nbits 4:2048)))", &pub, &priv))
		return 1;
	CHECK("gcry_sexp_build", gcry_sexp_build(&data, NULL, "(data(flags pkcs1)(hash sha256 %b))", 32, hash));
	if (signs(pub, priv, data, 3))
		return 1;
	gcry_sexp_release(data);
	CHECK("gcry_sexp_build", gcry_sexp_build(&data, NULL, "(data(flags pkcs1)(value %b))", 16, hash));
	for (int i = 0; i < 2; i++) {
		gcry_sexp_t enc, dec;
		CHECK("gcry_pk_encrypt RSA", gcry_pk_encrypt(&enc, data, pub));
		CHECK("gcry_pk_decrypt RSA", gcry_pk_decrypt(&dec, enc, priv));
		gcry_sexp_release(enc), gcry_sexp_release(dec);
	}
	gcry_sexp_release(data), gcry_sexp_release(pub), gcry_sexp_release(priv);

	// P-256: 1 keygen, 3 sign, 3 verify (and 1 each through
	// gcry_pk_hash_sign), 2 agreements.
	if (genkey("(genkey(ecc(curve nistp256)))", &pub, &priv))
		return 1;
	CHECK("gcry_sexp_build", gcry_sexp_build(&data, NULL, "(data(flags raw)(value %b))", 32, hash));
	if (signs(pub, priv, data, 3))
		return 1;
	gcry_sexp_release(data);
#if HAVE_HASH_SIGN
	gcry_md_hd_t hd;
	CHECK("gcry_md_open", gcry_md_open(&hd, GCRY_MD_SHA256, 0));
	gcry_md_write(hd, "message", 7);
	gcry_sexp_t sig;
	CHECK("gcry_pk_hash_sign", gcry_pk_hash_sign(&sig, "(data(flags raw)(hash %s %b))", priv, hd, NULL));
	CHECK("gcry_pk_hash_verify", gcry_pk_hash_verify(sig, "(data(flags raw)(hash %s %b))", pub, hd, NULL));
	gcry_sexp_release(sig);
	gcry_md_close(hd);
#endif
	if (ecdh(pub, priv))
		return 1;
	gcry_sexp_release(pub), gcry_sexp_release(priv);

	// Ed25519: 1 keygen, 2 sign, 2 verify.
	if (genkey("(genkey(ecc(curve Ed25519)(flags eddsa)))", &pub, &priv))
		return 1;
	CHECK("gcry_sexp_build", gcry_sexp_build(&data, NULL, "(data(flags eddsa)(hash-algo sha512)(value %b))", 32, hash));
	if (signs(pub, priv, data, 2))
		return 1;
	gcry_sexp_release(data), gcry_sexp_release(pub), gcry_sexp_release(priv);

	// X25519: 1 + 2 keygen, 2 + 2 agreements.
	if (genkey("(genkey(ecc(curve Curve25519)(flags djb-tweak)))", &pub, &priv))
		return 1;
	if (ecdh(pub, priv))
		return 1;
	gcry_sexp_release(pub), gcry_sexp_release(priv);
	unsigned char a[32] = {9}, b[32] = {7}, pa[32], pb[32], s[32];
	CHECK("gcry_ecc_mul_point", gcry_ecc_mul_point(GCRY_ECC_CURVE25519, pa, a, NULL));
	CHECK("gcry_ecc_mul_point", gcry_ecc_mul_point(GCRY_ECC_CURVE25519, pb, b, NULL));
	CHECK("gcry_ecc_mul_point", gcry_ecc_mul_point(GCRY_ECC_CURVE25519, s, a, pb));
	CHECK("gcry_ecc_mul_point", gcry_ecc_mul_point(GCRY_ECC_CURVE25519, s, b, pa));

#if HAVE_KEM
	// ML-KEM-768: 1 keygen, 2 encapsulations, 2 decapsulations.
	static unsigned char pk[GCRY_KEM_MLKEM768_PUBKEY_LEN], sk[GCRY_KEM_MLKEM768_SECKEY_LEN],
		ct[GCRY_KEM_MLKEM768_CIPHER_LEN], ss[GCRY_KEM_MLKEM768_SHARED_LEN];
	CHECK("gcry_kem_keypair", gcry_kem_keypair(GCRY_KEM_MLKEM768, pk, sizeof pk, sk, sizeof sk));
	for (int i = 0; i < 2; i++) {
		CHECK("gcry_kem_encap", gcry_kem_encap(GCRY_KEM_MLKEM768, pk, sizeof pk, ct, sizeof ct, ss, sizeof ss, NULL, 0));
		CHECK("gcry_kem_decap", gcry_kem_decap(GCRY_KEM_MLKEM768, sk, sizeof sk, ct, sizeof ct, ss, sizeof ss, NULL, 0));
	}
#endif
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "kem") == 0) {
		puts(HAVE_KEM ? "yes" : "no");
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "hash") == 0) {
		puts(HAVE_HASH_SIGN ? "yes" : "no");
		return 0;
	}
	if (!gcry_check_version(GCRYPT_VERSION))
		return fail("gcry_check_version", 0);
	gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
	gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
