// NSS's cipher and digest setup, as NSS's TLS calls it (see symtest.h).
#include <nss.h>
#include <pk11pub.h>

#include "../sym/symtest.h"

static PK11SlotInfo *slot;
static PK11SymKey *aes, *des3;
static unsigned char ivbuf[16] = {2};
static SECItem iv = {siBuffer, ivbuf, 16}, iv8 = {siBuffer, ivbuf, 8};

static void context(CK_MECHANISM_TYPE mech, PK11SymKey *key, SECItem *param) {
	PK11Context *c = PK11_CreateContextBySymKey(mech, CKA_ENCRYPT, key, param);
	check(c != NULL, "PK11_CreateContextBySymKey");
	PK11_DestroyContext(c, PR_TRUE);
}

static void setup(void) {
	check(NSS_NoDB_Init(NULL) == SECSuccess, "NSS_NoDB_Init");
	slot = PK11_GetInternalSlot();
	aes = PK11_KeyGen(slot, CKM_AES_KEY_GEN, NULL, 32, NULL);
	des3 = PK11_KeyGen(slot, CKM_DES3_KEY_GEN, NULL, 24, NULL);
	check(slot && aes && des3, "PK11_KeyGen");
}

static void continuous(void) {
	for (int i = 0; i < 3; i++)
		context(CKM_AES_CBC, aes, &iv); // AES-256-CBC, 3: the key knows its size
	for (int i = 0; i < 2; i++)
		context(CKM_DES3_CBC, des3, &iv8); // DES-EDE3-CBC, 2
}

static void sampled(void) {
	unsigned char in[16] = {0}, out[32];
	unsigned int len;
	check(PK11_Encrypt(aes, CKM_AES_CBC, &iv, out, &len, sizeof(out), in, sizeof(in)) == SECSuccess, "PK11_Encrypt"); // AES-256-CBC
	PK11Context *d = PK11_CreateDigestContext(SEC_OID_SHA384); // SHA384
	check(d != NULL, "PK11_CreateDigestContext");
	PK11_DestroyContext(d, PR_TRUE);
	check(PK11_HashBuf(SEC_OID_SHA256, out, in, sizeof(in)) == SECSuccess, "PK11_HashBuf"); // SHA256
}
