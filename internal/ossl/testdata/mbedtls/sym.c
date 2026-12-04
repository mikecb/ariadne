// Mbed TLS's cipher and digest setup, as its TLS calls it (see symtest.h).
#include <mbedtls/cipher.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#include <mbedtls/version.h>

#include "../sym/symtest.h"

static void cipher(mbedtls_cipher_type_t type) {
	mbedtls_cipher_context_t ctx;
	mbedtls_cipher_init(&ctx);
	check(mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(type)) == 0, "mbedtls_cipher_setup");
	mbedtls_cipher_free(&ctx);
}

static void setup(void) {}

static void continuous(void) {
	for (int i = 0; i < 3; i++)
		cipher(MBEDTLS_CIPHER_AES_256_GCM); // AES-256-GCM, 3
	for (int i = 0; i < 2; i++)
		cipher(MBEDTLS_CIPHER_DES_EDE3_CBC); // DES-EDE3-CBC, 2
	cipher(MBEDTLS_CIPHER_CHACHA20_POLY1305); // CHACHA20-POLY1305, 1
}

static void sampled(void) {
	mbedtls_sha256_context s256;
	mbedtls_sha512_context s512;
	mbedtls_sha256_init(&s256);
	mbedtls_sha512_init(&s512);
#if MBEDTLS_VERSION_NUMBER < 0x03000000
	mbedtls_sha256_starts_ret(&s256, 1); // SHA224
	mbedtls_sha512_starts_ret(&s512, 1); // SHA384
#else
	mbedtls_sha256_starts(&s256, 1);
	mbedtls_sha512_starts(&s512, 1);
#endif
	mbedtls_sha256_free(&s256);
	mbedtls_sha512_free(&s512);
}
