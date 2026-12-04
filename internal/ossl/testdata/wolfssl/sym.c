// wolfCrypt's cipher and digest setup, as wolfSSL's TLS calls it (see
// symtest.h).
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>

#include "../sym/symtest.h"

static const byte key[32] = {1}, iv[16] = {2};
static Aes aes;

static void setup(void) { check(wc_AesInit(&aes, NULL, INVALID_DEVID) == 0, "wc_AesInit"); }

static void continuous(void) {
	for (int i = 0; i < 3; i++)
		check(wc_AesGcmSetKey(&aes, key, 32) == 0, "wc_AesGcmSetKey"); // AES-256-GCM, 3
	check(wc_AesSetKey(&aes, key, 16, iv, AES_ENCRYPTION) == 0, "wc_AesSetKey"); // AES-128, 1
	Des3 des3;
	for (int i = 0; i < 2; i++)
		check(wc_Des3_SetKey(&des3, key, iv, DES_ENCRYPTION) == 0, "wc_Des3_SetKey"); // DES-EDE3, 2
}

static void sampled(void) {
	wc_Sha256 s256;
	wc_Sha384 s384;
	check(wc_InitSha256(&s256) == 0, "wc_InitSha256"); // SHA256
	check(wc_InitSha384(&s384) == 0, "wc_InitSha384"); // SHA384
	wc_Sha256Free(&s256);
	wc_Sha384Free(&s384);
	ChaCha chacha;
	check(wc_Chacha_SetKey(&chacha, key, 32) == 0, "wc_Chacha_SetKey"); // CHACHA20
}
