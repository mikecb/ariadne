// Performs a known number of each public-key operation through NSS's PK11
// interface, as NSS's TLS calls it, once told to on stdin. Given "kyber",
// says whether this NSS has Kyber and exits.
#include <stdio.h>
#include <string.h>

#include <nss.h>
#include <pk11pub.h>
#include <keyhi.h>

static int fail(const char *what) {
	fprintf(stderr, "%s failed: %d\n", what, PORT_GetError());
	return 1;
}

static PK11SlotInfo *slot;

static SECKEYPrivateKey *ec(unsigned char *oid, unsigned len, SECKEYPublicKey **pub) {
	SECItem params = {siBuffer, oid, len};
	return PK11_GenerateKeyPair(slot, CKM_EC_KEY_PAIR_GEN, &params, pub, PR_FALSE, PR_FALSE, NULL);
}

static int derive(SECKEYPrivateKey *priv, SECKEYPublicKey *peer) {
	PK11SymKey *k = PK11_PubDeriveWithKDF(priv, peer, PR_FALSE, NULL, NULL, CKM_ECDH1_DERIVE,
	                                      CKM_SHA256_HMAC, CKA_SIGN, 0, CKD_NULL, NULL, NULL);
	if (!k)
		return fail("PK11_PubDeriveWithKDF");
	PK11_FreeSymKey(k);
	return 0;
}

static int run(void) {
	unsigned char p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
	unsigned char x25519[] = {0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01};
	unsigned char hash[32] = {1}, sigbuf[512];
	SECItem digest = {siBuffer, hash, sizeof hash};

	// P-256: 2 keygen, 3 sign, 3 verify, 2 agreements.
	SECKEYPublicKey *pa, *pb;
	SECKEYPrivateKey *a = ec(p256, sizeof p256, &pa), *b = ec(p256, sizeof p256, &pb);
	if (!a || !b)
		return fail("PK11_GenerateKeyPair P-256");
	for (int i = 0; i < 3; i++) {
		SECItem sig = {siBuffer, sigbuf, PK11_SignatureLen(a)};
		if (PK11_SignWithMechanism(a, CKM_ECDSA, NULL, &sig, &digest) != SECSuccess)
			return fail("PK11_SignWithMechanism");
		if (PK11_VerifyWithMechanism(pa, CKM_ECDSA, NULL, &sig, &digest, NULL) != SECSuccess)
			return fail("PK11_VerifyWithMechanism");
	}
	if (derive(a, pb) || derive(b, pa))
		return 1;

	// X25519: 2 keygen, 2 agreements.
	SECKEYPublicKey *xa, *xb;
	SECKEYPrivateKey *x = ec(x25519, sizeof x25519, &xa), *y = ec(x25519, sizeof x25519, &xb);
	if (!x || !y)
		return fail("PK11_GenerateKeyPair X25519");
	if (derive(x, xb) || derive(y, xa))
		return 1;

	// RSA: 1 keygen, 2 sign, 2 verify.
	PK11RSAGenParams rsa = {2048, 65537};
	SECKEYPublicKey *rpub;
	SECKEYPrivateKey *r = PK11_GenerateKeyPair(slot, CKM_RSA_PKCS_KEY_PAIR_GEN, &rsa, &rpub, PR_FALSE, PR_FALSE, NULL);
	if (!r)
		return fail("PK11_GenerateKeyPair RSA");
	for (int i = 0; i < 2; i++) {
		SECItem sig = {siBuffer, sigbuf, PK11_SignatureLen(r)};
		if (PK11_Sign(r, &sig, &digest) != SECSuccess)
			return fail("PK11_Sign");
		if (PK11_Verify(rpub, &sig, &digest, NULL) != SECSuccess)
			return fail("PK11_Verify");
	}

#ifdef CKM_NSS_KYBER_KEY_PAIR_GEN
	// Kyber768: 1 keygen, 2 encapsulations, 2 decapsulations.
	CK_NSS_KEM_PARAMETER_SET_TYPE kp = CKP_NSS_KYBER_768_ROUND3;
	SECKEYPublicKey *kpub;
	SECKEYPrivateKey *k = PK11_GenerateKeyPair(slot, CKM_NSS_KYBER_KEY_PAIR_GEN, &kp, &kpub, PR_FALSE, PR_FALSE, NULL);
	if (!k)
		return fail("PK11_GenerateKeyPair Kyber");
	for (int i = 0; i < 2; i++) {
		PK11SymKey *s1, *s2;
		SECItem *ct;
		if (PK11_Encapsulate(kpub, CKM_HKDF_DERIVE, PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE, CKF_DERIVE, &s1, &ct) != SECSuccess)
			return fail("PK11_Encapsulate");
		if (PK11_Decapsulate(k, ct, CKM_HKDF_DERIVE, PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE, CKF_DERIVE, &s2) != SECSuccess)
			return fail("PK11_Decapsulate");
		PK11_FreeSymKey(s1);
		PK11_FreeSymKey(s2);
		SECITEM_FreeItem(ct, PR_TRUE);
	}
#endif
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "kyber") == 0) {
#ifdef CKM_NSS_KYBER_KEY_PAIR_GEN
		puts("yes");
#else
		puts("no");
#endif
		return 0;
	}
	if (NSS_NoDB_Init(NULL) != SECSuccess)
		return fail("NSS_NoDB_Init");
	slot = PK11_GetInternalSlot();
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	getchar();
	if (run())
		return 1;
	puts("done");
	getchar();
	return 0;
}
