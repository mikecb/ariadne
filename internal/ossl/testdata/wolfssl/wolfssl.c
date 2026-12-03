// Performs a known number of each public-key operation through wolfCrypt,
// once told to on stdin. Given "pq", says whether this wolfSSL has ML-KEM
// and ML-DSA and exits.
#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rsa.h>
#if defined(WOLFSSL_HAVE_MLKEM) && defined(HAVE_DILITHIUM)
#include <wolfssl/wolfcrypt/mlkem.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#define HAVE_PQ 1
#else
#define HAVE_PQ 0
#endif

static WC_RNG rng;

static int fail(const char *what, int err) {
	fprintf(stderr, "%s failed: %d\n", what, err);
	return 1;
}

#define CHECK(what, call)                        \
	do {                                     \
		int err_ = (call);               \
		if (err_ < 0)                    \
			return fail(what, err_); \
	} while (0)

static int run(void) {
	byte hash[32] = {1}, sig[512], buf[512], out[512];
	word32 len;
	int res;

	// RSA: 1 keygen, 3 sign, 3 verify, 2 encrypt, 2 decrypt.
	RsaKey rsa;
	CHECK("wc_InitRsaKey", wc_InitRsaKey(&rsa, NULL));
	CHECK("wc_MakeRsaKey", wc_MakeRsaKey(&rsa, 2048, 65537, &rng));
	CHECK("wc_RsaSetRNG", wc_RsaSetRNG(&rsa, &rng));
	for (int i = 0; i < 3; i++) {
		int n;
		CHECK("wc_RsaSSL_Sign", n = wc_RsaSSL_Sign(hash, 32, sig, sizeof sig, &rsa, &rng));
		CHECK("wc_RsaSSL_Verify", wc_RsaSSL_Verify(sig, n, out, sizeof out, &rsa));
	}
	for (int i = 0; i < 2; i++) {
		int n;
		CHECK("wc_RsaPublicEncrypt", n = wc_RsaPublicEncrypt(hash, 16, buf, sizeof buf, &rsa, &rng));
		CHECK("wc_RsaPrivateDecrypt", wc_RsaPrivateDecrypt(buf, n, out, sizeof out, &rsa));
	}
	wc_FreeRsaKey(&rsa);

	// P-256: 2 keygen, 3 sign, 3 verify, 2 agreements. P-384: 1 keygen,
	// 1 sign. The default curve for a size: 1 keygen with no curve.
	ecc_key a, b, c, d;
	wc_ecc_init(&a), wc_ecc_init(&b), wc_ecc_init(&c), wc_ecc_init(&d);
	CHECK("wc_ecc_make_key_ex", wc_ecc_make_key_ex(&rng, 32, &a, ECC_SECP256R1));
	CHECK("wc_ecc_make_key_ex", wc_ecc_make_key_ex(&rng, 32, &b, ECC_SECP256R1));
	CHECK("wc_ecc_make_key_ex", wc_ecc_make_key_ex(&rng, 48, &c, ECC_SECP384R1));
	CHECK("wc_ecc_make_key", wc_ecc_make_key(&rng, 32, &d));
	wc_ecc_set_rng(&a, &rng), wc_ecc_set_rng(&b, &rng);
	for (int i = 0; i < 3; i++) {
		len = sizeof sig;
		CHECK("wc_ecc_sign_hash", wc_ecc_sign_hash(hash, 32, sig, &len, &rng, &a));
		CHECK("wc_ecc_verify_hash", wc_ecc_verify_hash(sig, len, hash, 32, &res, &a));
		if (!res)
			return fail("ECDSA verification", 0);
	}
	len = sizeof sig;
	CHECK("wc_ecc_sign_hash", wc_ecc_sign_hash(hash, 32, sig, &len, &rng, &c));
	len = sizeof out;
	CHECK("wc_ecc_shared_secret", wc_ecc_shared_secret(&a, &b, out, &len));
	len = sizeof out;
	CHECK("wc_ecc_shared_secret", wc_ecc_shared_secret(&b, &a, out, &len));
	wc_ecc_free(&a), wc_ecc_free(&b), wc_ecc_free(&c), wc_ecc_free(&d);

	// X25519: 2 keygen, 2 agreements. Ed25519: 1 keygen, 2 sign, 2 verify.
	curve25519_key x, y;
	wc_curve25519_init(&x), wc_curve25519_init(&y);
	CHECK("wc_curve25519_make_key", wc_curve25519_make_key(&rng, 32, &x));
	CHECK("wc_curve25519_make_key", wc_curve25519_make_key(&rng, 32, &y));
	len = sizeof out;
	CHECK("wc_curve25519_shared_secret", wc_curve25519_shared_secret(&x, &y, out, &len));
	len = sizeof out;
	CHECK("wc_curve25519_shared_secret", wc_curve25519_shared_secret(&y, &x, out, &len));
	ed25519_key e;
	wc_ed25519_init(&e);
	CHECK("wc_ed25519_make_key", wc_ed25519_make_key(&rng, 32, &e));
	for (int i = 0; i < 2; i++) {
		len = sizeof sig;
		CHECK("wc_ed25519_sign_msg", wc_ed25519_sign_msg(hash, 32, sig, &len, &e));
		CHECK("wc_ed25519_verify_msg", wc_ed25519_verify_msg(sig, len, hash, 32, &res, &e));
	}

#if HAVE_PQ
	// ML-KEM-768: 1 keygen, 2 encapsulations, 2 decapsulations. ML-DSA-65:
	// 1 keygen, 2 sign, 2 verify.
	static MlKemKey k;
	static byte ct[WC_ML_KEM_768_CIPHER_TEXT_SIZE], ss[WC_ML_KEM_SS_SZ];
	CHECK("wc_MlKemKey_Init", wc_MlKemKey_Init(&k, WC_ML_KEM_768, NULL, INVALID_DEVID));
	CHECK("wc_MlKemKey_MakeKey", wc_MlKemKey_MakeKey(&k, &rng));
	for (int i = 0; i < 2; i++) {
		CHECK("wc_MlKemKey_Encapsulate", wc_MlKemKey_Encapsulate(&k, ct, ss, &rng));
		CHECK("wc_MlKemKey_Decapsulate", wc_MlKemKey_Decapsulate(&k, ss, ct, sizeof ct));
	}
	static dilithium_key dk;
	static byte dsig[DILITHIUM_LEVEL3_SIG_SIZE];
	CHECK("wc_dilithium_init", wc_dilithium_init(&dk));
	CHECK("wc_dilithium_set_level", wc_dilithium_set_level(&dk, WC_ML_DSA_65));
	CHECK("wc_dilithium_make_key", wc_dilithium_make_key(&dk, &rng));
	for (int i = 0; i < 2; i++) {
		len = sizeof dsig;
		CHECK("wc_dilithium_sign_msg", wc_dilithium_sign_msg(hash, 32, dsig, &len, &dk, &rng));
		CHECK("wc_dilithium_verify_msg", wc_dilithium_verify_msg(dsig, len, hash, 32, &res, &dk));
		if (!res)
			return fail("ML-DSA verification", 0);
	}
#endif
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "pq") == 0) {
		puts(HAVE_PQ ? "yes" : "no");
		return 0;
	}
	CHECK("wc_InitRng", wc_InitRng(&rng));
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
