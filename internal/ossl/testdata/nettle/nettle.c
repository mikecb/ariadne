// Performs a known number of each public-key operation through Nettle's
// public interface, as GnuTLS calls it, once told to on stdin.
#include <stdio.h>
#include <string.h>

#include <nettle/curve25519.h>
#include <nettle/ecc-curve.h>
#include <nettle/ecc.h>
#include <nettle/ecdsa.h>
#include <nettle/eddsa.h>
#include <nettle/knuth-lfib.h>
#include <nettle/rsa.h>
#include <nettle/sha2.h>

static struct knuth_lfib_ctx rng;

static void rnd(void *ctx, size_t n, uint8_t *dst) { knuth_lfib_random(ctx, n, dst); }

static int fail(const char *what) {
	fprintf(stderr, "%s failed\n", what);
	return 1;
}

static int ecdsa(const struct ecc_curve *curve, int keys, int signs) {
	uint8_t digest[32] = {1};
	struct ecc_point pub;
	struct ecc_scalar key;
	struct dsa_signature sig;
	ecc_point_init(&pub, curve);
	ecc_scalar_init(&key, curve);
	dsa_signature_init(&sig);
	for (int i = 0; i < keys; i++)
		ecdsa_generate_keypair(&pub, &key, &rng, rnd);
	for (int i = 0; i < signs; i++) {
		ecdsa_sign(&key, &rng, rnd, sizeof digest, digest, &sig);
		if (!ecdsa_verify(&pub, sizeof digest, digest, &sig))
			return fail("ecdsa_verify");
	}
	// Agreement: the peer's point times this side's scalar.
	struct ecc_point shared;
	ecc_point_init(&shared, curve);
	for (int i = 0; i < 2; i++)
		ecc_point_mul(&shared, &key, &pub);
	ecc_point_clear(&shared);
	dsa_signature_clear(&sig);
	ecc_scalar_clear(&key);
	ecc_point_clear(&pub);
	return 0;
}

static int run(void) {
	// RSA: 1 keygen, 3 sign, 3 verify, 2 encrypt, 2 decrypt.
	struct rsa_public_key pub;
	struct rsa_private_key key;
	rsa_public_key_init(&pub);
	rsa_private_key_init(&key);
	mpz_set_ui(pub.e, 65537);
	if (!rsa_generate_keypair(&pub, &key, &rng, rnd, NULL, NULL, 1024, 0))
		return fail("rsa_generate_keypair");
	uint8_t digest[SHA256_DIGEST_SIZE] = {2};
	mpz_t s;
	mpz_init(s);
	for (int i = 0; i < 3; i++) {
		if (!rsa_sha256_sign_digest_tr(&pub, &key, &rng, rnd, digest, s))
			return fail("rsa_sha256_sign_digest_tr");
		if (!rsa_sha256_verify_digest(&pub, digest, s))
			return fail("rsa_sha256_verify_digest");
	}
	uint8_t msg[16] = {3}, out[16];
	for (int i = 0; i < 2; i++) {
		size_t n = sizeof out;
		if (!rsa_encrypt(&pub, &rng, rnd, sizeof msg, msg, s))
			return fail("rsa_encrypt");
		if (!rsa_decrypt_tr(&pub, &key, &rng, rnd, &n, out, s))
			return fail("rsa_decrypt_tr");
	}
	mpz_clear(s);
	rsa_private_key_clear(&key);
	rsa_public_key_clear(&pub);

	// ECDSA and ECDH: P-256 1 keygen, 3 sign, 3 verify, 2 agreements;
	// P-384 1 keygen, 1 sign, 1 verify, 2 agreements.
	if (ecdsa(nettle_get_secp_256r1(), 1, 3) || ecdsa(nettle_get_secp_384r1(), 1, 1))
		return 1;

	// X25519: 2 keygen, 2 agreements.
	uint8_t a[CURVE25519_SIZE] = {4}, b[CURVE25519_SIZE] = {5}, pa[CURVE25519_SIZE], pb[CURVE25519_SIZE], z[CURVE25519_SIZE];
	curve25519_mul_g(pa, a);
	curve25519_mul_g(pb, b);
	curve25519_mul(z, a, pb);
	curve25519_mul(z, b, pa);

	// Ed25519: 1 keygen, 3 sign, 3 verify.
	uint8_t priv[ED25519_KEY_SIZE] = {6}, edpub[ED25519_KEY_SIZE], sig[ED25519_SIGNATURE_SIZE];
	ed25519_sha512_public_key(edpub, priv);
	for (int i = 0; i < 3; i++) {
		ed25519_sha512_sign(edpub, priv, sizeof msg, msg, sig);
		if (!ed25519_sha512_verify(edpub, sizeof msg, msg, sig))
			return fail("ed25519_sha512_verify");
	}
	return 0;
}

int main(void) {
	knuth_lfib_init(&rng, 42);
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
