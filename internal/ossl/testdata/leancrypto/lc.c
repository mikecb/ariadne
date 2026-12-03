// Performs a known number of ML-KEM and ML-DSA operations through
// leancrypto's generic interface, as GnuTLS calls it, once told to on
// stdin, and some through the per-set ML-DSA functions.
#include <stdio.h>
#include <string.h>

#include <leancrypto.h>

static struct lc_kyber_pk kpk;
static struct lc_kyber_sk ksk;
static struct lc_kyber_ct kct;
static struct lc_kyber_ss kss;
static struct lc_dilithium_pk dpk;
static struct lc_dilithium_sk dsk;
static struct lc_dilithium_sig dsig;
static struct lc_dilithium_65_pk pk65;
static struct lc_dilithium_65_sk sk65;
static struct lc_dilithium_65_sig sig65;

static int fail(const char *what, int ret) {
	fprintf(stderr, "%s failed: %d\n", what, ret);
	return 1;
}

#define CK(call) do { int r_ = (call); if (r_ < 0) return fail(#call, r_); } while (0)

// keys keygens, then encapsulations and decapsulations rounds times.
static int kem(enum lc_kyber_type type, int rounds) {
	CK(lc_kyber_keypair(&kpk, &ksk, lc_seeded_rng, type));
	for (int i = 0; i < rounds; i++) {
		CK(lc_kyber_enc(&kct, &kss, &kpk));
		CK(lc_kyber_dec(&kss, &kct, &ksk));
	}
	return 0;
}

static int dsa(enum lc_dilithium_type type, int rounds) {
	static const uint8_t msg[32] = {1}, seed[32] = {2};
	CK(lc_dilithium_keypair_from_seed(&dpk, &dsk, seed, sizeof seed, type));
	for (int i = 0; i < rounds; i++) {
		CK(lc_dilithium_sign(&dsig, msg, sizeof msg, &dsk, lc_seeded_rng));
		CK(lc_dilithium_verify(&dsig, msg, sizeof msg, &dpk));
	}
	return 0;
}

static int run(void) {
	static const uint8_t msg[32] = {3};
	// ML-KEM-768: 1 keygen, 2 each; ML-KEM-1024: 1 keygen, 1 each.
	if (kem(LC_KYBER_768, 2) || kem(LC_KYBER_1024, 1))
		return 1;
	// ML-DSA-65: 1 keygen, 3 each; ML-DSA-44: 1 keygen, 1 each.
	if (dsa(LC_DILITHIUM_65, 3) || dsa(LC_DILITHIUM_44, 1))
		return 1;
	// Per set, ML-DSA-65: 1 keygen, 2 sign, 2 verify.
	CK(lc_dilithium_65_keypair(&pk65, &sk65, lc_seeded_rng));
	for (int i = 0; i < 2; i++) {
		CK(lc_dilithium_65_sign(&sig65, msg, sizeof msg, &sk65, lc_seeded_rng));
		CK(lc_dilithium_65_verify(&sig65, msg, sizeof msg, &pk65));
	}
	return 0;
}

int main(void) {
	// Once before probing: leancrypto tests itself on first use.
	if (kem(LC_KYBER_768, 1) || dsa(LC_DILITHIUM_65, 1))
		return 1;
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
