// Performs a known number of each public-key operation through Mbed TLS's
// libmbedcrypto, once told to on stdin.
#include <stdio.h>
#include <string.h>

#include <mbedtls/version.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/entropy.h>
#include <mbedtls/rsa.h>

// Mbed TLS 3 dropped the mode argument of the RSA functions.
#if MBEDTLS_VERSION_MAJOR >= 3
#define MODE(m)
#define SIGSIZE(n) (n),
#else
#define MODE(m) m,
#define SIGSIZE(n)
#endif

static mbedtls_ctr_drbg_context drbg;

static int fail(const char *what, int err) {
	fprintf(stderr, "%s failed: -0x%x\n", what, -err);
	return 1;
}

#define CHECK(what, call)                        \
	do {                                     \
		int err_ = (call);               \
		if (err_)                        \
			return fail(what, err_); \
	} while (0)

// agree makes two key pairs on a curve with mbedtls_ecdh_gen_public and an
// agreement from each side with mbedtls_ecdh_compute_shared.
static int agree(mbedtls_ecp_group_id id) {
	mbedtls_ecp_group grp;
	mbedtls_mpi da, db, z;
	mbedtls_ecp_point qa, qb;
	mbedtls_ecp_group_init(&grp), mbedtls_mpi_init(&da), mbedtls_mpi_init(&db), mbedtls_mpi_init(&z);
	mbedtls_ecp_point_init(&qa), mbedtls_ecp_point_init(&qb);
	CHECK("mbedtls_ecp_group_load", mbedtls_ecp_group_load(&grp, id));
	CHECK("mbedtls_ecdh_gen_public", mbedtls_ecdh_gen_public(&grp, &da, &qa, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_gen_public", mbedtls_ecdh_gen_public(&grp, &db, &qb, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_compute_shared", mbedtls_ecdh_compute_shared(&grp, &z, &qb, &da, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_compute_shared", mbedtls_ecdh_compute_shared(&grp, &z, &qa, &db, mbedtls_ctr_drbg_random, &drbg));
	mbedtls_ecp_group_free(&grp), mbedtls_mpi_free(&da), mbedtls_mpi_free(&db), mbedtls_mpi_free(&z);
	mbedtls_ecp_point_free(&qa), mbedtls_ecp_point_free(&qb);
	return 0;
}

static int run(void) {
	unsigned char hash[32] = {1}, sig[MBEDTLS_MPI_MAX_SIZE], buf[MBEDTLS_MPI_MAX_SIZE], out[64];
	size_t len;

	// RSA: 1 keygen, 3 sign, 3 verify, 2 encrypt, 2 decrypt.
	mbedtls_rsa_context rsa;
#if MBEDTLS_VERSION_MAJOR >= 3
	mbedtls_rsa_init(&rsa);
#else
	mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
#endif
	CHECK("mbedtls_rsa_gen_key", mbedtls_rsa_gen_key(&rsa, mbedtls_ctr_drbg_random, &drbg, 2048, 65537));
	for (int i = 0; i < 3; i++) {
		CHECK("mbedtls_rsa_pkcs1_sign", mbedtls_rsa_pkcs1_sign(&rsa, mbedtls_ctr_drbg_random, &drbg, MODE(MBEDTLS_RSA_PRIVATE)
			MBEDTLS_MD_SHA256, 32, hash, sig));
#if MBEDTLS_VERSION_MAJOR >= 3
		CHECK("mbedtls_rsa_pkcs1_verify", mbedtls_rsa_pkcs1_verify(&rsa, MBEDTLS_MD_SHA256, 32, hash, sig));
#else
		CHECK("mbedtls_rsa_pkcs1_verify", mbedtls_rsa_pkcs1_verify(&rsa, NULL, NULL, MBEDTLS_RSA_PUBLIC, MBEDTLS_MD_SHA256, 32, hash, sig));
#endif
	}
	for (int i = 0; i < 2; i++) {
		CHECK("mbedtls_rsa_pkcs1_encrypt", mbedtls_rsa_pkcs1_encrypt(&rsa, mbedtls_ctr_drbg_random, &drbg, MODE(MBEDTLS_RSA_PUBLIC) 16, hash, buf));
		CHECK("mbedtls_rsa_pkcs1_decrypt", mbedtls_rsa_pkcs1_decrypt(&rsa, mbedtls_ctr_drbg_random, &drbg, MODE(MBEDTLS_RSA_PRIVATE) &len, buf, out, sizeof out));
	}
	mbedtls_rsa_free(&rsa);

	// ECDSA on P-256: 1 keygen, 3 sign, 3 verify.
	mbedtls_ecdsa_context ec;
	mbedtls_ecdsa_init(&ec);
	CHECK("mbedtls_ecdsa_genkey", mbedtls_ecdsa_genkey(&ec, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &drbg));
	for (int i = 0; i < 3; i++) {
		CHECK("mbedtls_ecdsa_write_signature", mbedtls_ecdsa_write_signature(&ec, MBEDTLS_MD_SHA256, hash, 32, sig, SIGSIZE(sizeof sig) &len,
			mbedtls_ctr_drbg_random, &drbg));
		CHECK("mbedtls_ecdsa_read_signature", mbedtls_ecdsa_read_signature(&ec, hash, 32, sig, len));
	}
	mbedtls_ecdsa_free(&ec);

	// ECDH on P-256 and X25519: 2 keygen and 2 agreements each.
	if (agree(MBEDTLS_ECP_DP_SECP256R1) || agree(MBEDTLS_ECP_DP_CURVE25519))
		return 1;

	// ECDH contexts on P-384, as TLS uses them: 2 keygen, 2 agreements.
	mbedtls_ecdh_context a, b;
	mbedtls_ecdh_init(&a), mbedtls_ecdh_init(&b);
	CHECK("mbedtls_ecdh_setup", mbedtls_ecdh_setup(&a, MBEDTLS_ECP_DP_SECP384R1));
	CHECK("mbedtls_ecdh_setup", mbedtls_ecdh_setup(&b, MBEDTLS_ECP_DP_SECP384R1));
	CHECK("mbedtls_ecdh_make_public", mbedtls_ecdh_make_public(&a, &len, buf, sizeof buf, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_read_public", mbedtls_ecdh_read_public(&b, buf, len));
	CHECK("mbedtls_ecdh_make_public", mbedtls_ecdh_make_public(&b, &len, buf, sizeof buf, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_read_public", mbedtls_ecdh_read_public(&a, buf, len));
	CHECK("mbedtls_ecdh_calc_secret", mbedtls_ecdh_calc_secret(&a, &len, buf, sizeof buf, mbedtls_ctr_drbg_random, &drbg));
	CHECK("mbedtls_ecdh_calc_secret", mbedtls_ecdh_calc_secret(&b, &len, buf, sizeof buf, mbedtls_ctr_drbg_random, &drbg));
	mbedtls_ecdh_free(&a), mbedtls_ecdh_free(&b);
	return 0;
}

int main(void) {
	mbedtls_entropy_context entropy;
	mbedtls_entropy_init(&entropy);
	mbedtls_ctr_drbg_init(&drbg);
	CHECK("mbedtls_ctr_drbg_seed", mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0));
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
