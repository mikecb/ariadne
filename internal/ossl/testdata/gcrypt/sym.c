// libgcrypt's cipher and digest setup (see symtest.h).
#include <gcrypt.h>

#include "../sym/symtest.h"

static void open_cipher(int algo, int mode) {
	gcry_cipher_hd_t h;
	check(gcry_cipher_open(&h, algo, mode, 0) == 0, "gcry_cipher_open");
	gcry_cipher_close(h);
}

static void setup(void) {
	check(gcry_check_version(NULL) != NULL, "gcry_check_version");
	gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
	gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

static void continuous(void) {
	for (int i = 0; i < 3; i++)
		open_cipher(GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM); // AES-256-GCM, 3
	for (int i = 0; i < 2; i++)
		open_cipher(GCRY_CIPHER_3DES, GCRY_CIPHER_MODE_CBC); // DES-EDE3-CBC, 2
	open_cipher(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305); // CHACHA20-POLY1305, 1
	open_cipher(GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM); // RC4, 1
}

static void sampled(void) {
	gcry_md_hd_t md;
	check(gcry_md_open(&md, GCRY_MD_SHA384, 0) == 0, "gcry_md_open"); // SHA384
	gcry_md_close(md);
	// Opened with no digest, which is not recorded, and one enabled after.
	check(gcry_md_open(&md, 0, 0) == 0, "gcry_md_open");
	check(gcry_md_enable(md, GCRY_MD_SHA512) == 0, "gcry_md_enable"); // SHA512
	gcry_md_close(md);
	unsigned char out[32];
	gcry_md_hash_buffer(GCRY_MD_SHA256, out, "abc", 3); // SHA256
}
