// Nettle's cipher and digest setup, as GnuTLS calls it (see symtest.h).
#include <nettle/aes.h>
#include <nettle/arcfour.h>
#include <nettle/ccm.h>
#include <nettle/chacha-poly1305.h>
#include <nettle/des.h>
#include <nettle/gcm.h>
#include <nettle/sha2.h>
#include <nettle/sha3.h>

#include "../sym/symtest.h"

static const uint8_t key[32] = {1};

static void setup(void) {}

static void continuous(void) {
	struct gcm_aes256_ctx gcm;
	for (int i = 0; i < 3; i++)
		gcm_aes256_set_key(&gcm, key); // AES-256-GCM, 3
	struct gcm_aes_ctx gcm_old;
	gcm_aes_set_key(&gcm_old, 16, key); // AES-128-GCM, 1, by its key's length
	struct chacha_poly1305_ctx cp;
	for (int i = 0; i < 2; i++)
		chacha_poly1305_set_key(&cp, key); // CHACHA20-POLY1305, 2
	struct ccm_aes128_ctx ccm;
	ccm_aes128_set_key(&ccm, key); // AES-128-CCM, 1
	struct des3_ctx des3;
	des3_set_key(&des3, key); // DES-EDE3, 1
	struct arcfour_ctx rc4;
	arcfour_set_key(&rc4, 16, key); // RC4, 1
}

static void sampled(void) {
	struct aes128_ctx aes;
	aes128_set_encrypt_key(&aes, key); // AES-128
	struct sha256_ctx sha256;
	sha256_init(&sha256); // SHA256
	struct sha3_384_ctx sha3;
	sha3_384_init(&sha3); // SHA3-384
}
