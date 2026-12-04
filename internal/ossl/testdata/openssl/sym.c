// Sets up a known number of symmetric ciphers through OpenSSL's
// continuously probed functions, once told to on stdin; then, told again,
// spends about three seconds setting up ciphers and digests through the functions
// only probed in sampling windows.
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

static void check(int ok, const char *what) {
	if (ok <= 0) {
		fprintf(stderr, "%s failed\n", what);
		exit(1);
	}
}

static void wait_line(void) {
	char line[64];
	if (!fgets(line, sizeof(line), stdin))
		exit(1);
}

int main(void) {
	unsigned char key[32] = {1}, iv[16] = {2};
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	check(ctx && md, "new");
	printf("ready\n");
	fflush(stdout);
	wait_line();

	// AES-256-GCM, 3: the cipher first, the key later, as for any AEAD
	// whose IV length is set in between. Then 5 IV changes with no key,
	// which are not counted.
	for (int i = 0; i < 3; i++) {
		check(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL), "EVP_EncryptInit_ex cipher");
		check(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv), "EVP_EncryptInit_ex key");
	}
	for (int i = 0; i < 5; i++)
		check(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv), "EVP_EncryptInit_ex iv");

	// DES-EDE3-CBC, 2, and AES-128-CBC, 1.
	for (int i = 0; i < 2; i++)
		check(EVP_DecryptInit(ctx, EVP_des_ede3_cbc(), key, iv), "EVP_DecryptInit");
	check(EVP_CipherInit(ctx, EVP_aes_128_cbc(), key, iv, 1), "EVP_CipherInit");

	// CHACHA20-POLY1305, 1: fetched from a provider where there are
	// providers.
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	EVP_CIPHER *chacha = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
	check(chacha != NULL, "EVP_CIPHER_fetch");
	check(EVP_EncryptInit_ex2(ctx, chacha, key, iv, NULL), "EVP_EncryptInit_ex2");
#else
	check(EVP_EncryptInit(ctx, EVP_chacha20_poly1305(), key, iv), "EVP_EncryptInit");
#endif
	printf("done\n");
	fflush(stdout);

	// The sampled functions, for about three seconds: AES-128-CTR and SHA-384.
	wait_line();
	time_t end = time(NULL) + 3;
	while (time(NULL) < end) {
		check(EVP_CipherInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv, 1), "EVP_CipherInit_ex");
		check(EVP_DigestInit_ex(md, EVP_sha384(), NULL), "EVP_DigestInit_ex");
		struct timespec ts = {0, 5 * 1000 * 1000};
		nanosleep(&ts, NULL);
	}
	printf("done\n");
	fflush(stdout);
	wait_line();
	return 0;
}
