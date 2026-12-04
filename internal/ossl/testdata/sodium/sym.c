// libsodium's secret-key encryption and hashing (see symtest.h).
#include <sodium.h>

#include "../sym/symtest.h"

static unsigned char key[32] = {1};

static void setup(void) { check(sodium_init() >= 0, "sodium_init"); }

static void continuous(void) {
	crypto_secretstream_xchacha20poly1305_state st;
	unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
	for (int i = 0; i < 2; i++)
		crypto_secretstream_xchacha20poly1305_init_push(&st, header, key); // XCHACHA20-POLY1305, 2
}

static void sampled(void) {
	unsigned char nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES] = {0}, m[16] = {0}, c[16 + 16], h[32];
	unsigned long long clen;
	crypto_aead_chacha20poly1305_ietf_encrypt(c, &clen, m, sizeof(m), NULL, 0, NULL, nonce, key); // CHACHA20-POLY1305
	crypto_generichash(h, sizeof(h), m, sizeof(m), NULL, 0); // BLAKE2B
	crypto_hash_sha256(h, m, sizeof(m)); // SHA256
}
