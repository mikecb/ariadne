// Performs a known number of each public-key operation through libsodium,
// once told to on stdin.
#include <stdio.h>
#include <string.h>

#include <sodium.h>

static int fail(const char *what) {
	fprintf(stderr, "%s failed\n", what);
	return 1;
}

static int run(void) {
	unsigned char m[32] = {1}, c[sizeof m + crypto_box_MACBYTES + crypto_box_SEALBYTES], o[sizeof m];
	unsigned char n[crypto_box_NONCEBYTES] = {0};

	// X25519: 2 + 1 + 1 keygen; 2 + 2 boxes, 2 sealed boxes, 2 kx and
	// 1 scalarmult agreements.
	unsigned char apk[32], ask[32], bpk[32], bsk[32];
	if (crypto_box_keypair(apk, ask) || crypto_box_keypair(bpk, bsk))
		return fail("crypto_box_keypair");
	for (int i = 0; i < 2; i++) {
		if (crypto_box_easy(c, m, sizeof m, n, bpk, ask))
			return fail("crypto_box_easy");
		if (crypto_box_open_easy(o, c, sizeof m + crypto_box_MACBYTES, n, apk, bsk))
			return fail("crypto_box_open_easy");
	}
	if (crypto_box_seal(c, m, sizeof m, bpk))
		return fail("crypto_box_seal");
	if (crypto_box_seal_open(o, c, sizeof m + crypto_box_SEALBYTES, bpk, bsk))
		return fail("crypto_box_seal_open");
	unsigned char kpk[crypto_kx_PUBLICKEYBYTES], ksk[crypto_kx_SECRETKEYBYTES];
	unsigned char rx[crypto_kx_SESSIONKEYBYTES], tx[crypto_kx_SESSIONKEYBYTES];
	if (crypto_kx_keypair(kpk, ksk))
		return fail("crypto_kx_keypair");
	if (crypto_kx_client_session_keys(rx, tx, kpk, ksk, apk))
		return fail("crypto_kx_client_session_keys");
	if (crypto_kx_server_session_keys(rx, tx, kpk, ksk, bpk))
		return fail("crypto_kx_server_session_keys");
	unsigned char q[32];
	if (crypto_scalarmult_base(q, ask))
		return fail("crypto_scalarmult_base");
	if (crypto_scalarmult(q, ask, bpk))
		return fail("crypto_scalarmult");

	// Ed25519: 1 keygen, 3 + 1 sign, 3 + 1 verify.
	unsigned char spk[crypto_sign_PUBLICKEYBYTES], ssk[crypto_sign_SECRETKEYBYTES];
	unsigned char sig[crypto_sign_BYTES], sm[crypto_sign_BYTES + sizeof m];
	unsigned long long len;
	if (crypto_sign_keypair(spk, ssk))
		return fail("crypto_sign_keypair");
	for (int i = 0; i < 3; i++) {
		if (crypto_sign_detached(sig, NULL, m, sizeof m, ssk))
			return fail("crypto_sign_detached");
		if (crypto_sign_verify_detached(sig, m, sizeof m, spk))
			return fail("crypto_sign_verify_detached");
	}
	if (crypto_sign(sm, &len, m, sizeof m, ssk))
		return fail("crypto_sign");
	if (crypto_sign_open(o, &len, sm, sizeof sm, spk))
		return fail("crypto_sign_open");
	return 0;
}

int main(void) {
	if (sodium_init() < 0)
		return fail("sodium_init");
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
