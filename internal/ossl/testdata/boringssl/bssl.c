// Performs a known number of each public-key operation with BoringSSL,
// linked in statically, and sets up a known number of symmetric ciphers. Waits for a line on standard input before starting,
// and for another before exiting.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/bn.h>
#include <openssl/cipher.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/digest.h>
#include <openssl/mldsa.h>
#include <openssl/mlkem.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>
#include <openssl/sha2.h>

#define N 3

static void check(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "%s failed\n", what);
    exit(1);
  }
}

static void wait_line(void) {
  char line[64];
  if (!fgets(line, sizeof(line), stdin)) exit(1);
}

int main(void) {
  printf("ready\n");
  fflush(stdout);
  wait_line();

  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256((const uint8_t *)"message", 7, digest);

  for (int i = 0; i < N; i++) {
    // Two parties' keys for each agreement.
    uint8_t apub[32], apriv[32], bpub[32], bpriv[32], shared[32];
    X25519_keypair(apub, apriv);
    X25519_keypair(bpub, bpriv);
    check(X25519(shared, apriv, bpub), "X25519");

    for (int nid = 0; nid < 2; nid++) {
      const EC_GROUP *group = nid == 0 ? EC_group_p256() : EC_group_p384();
      EC_KEY *a = EC_KEY_new(), *b = EC_KEY_new();
      check(EC_KEY_set_group(a, group) && EC_KEY_set_group(b, group), "set group");
      check(EC_KEY_generate_key(a) && EC_KEY_generate_key(b), "EC keygen");
      uint8_t secret[66];
      check(ECDH_compute_key(secret, sizeof(secret), EC_KEY_get0_public_key(b), a, NULL) > 0, "ECDH");

      EC_KEY *k = EC_KEY_new();
      check(EC_KEY_set_group(k, group) && EC_KEY_generate_key(k), "ECDSA keygen");
      uint8_t sig[160];
      unsigned sig_len = sizeof(sig);
      check(ECDSA_sign(0, digest, sizeof(digest), sig, &sig_len, k), "ECDSA sign");
      check(ECDSA_verify(0, digest, sizeof(digest), sig, sig_len, k), "ECDSA verify");
      EC_KEY_free(a);
      EC_KEY_free(b);
      EC_KEY_free(k);

      // ECDH as BoringSSL's TLS stack does it: two key pairs from the
      // generator, one agreement. A multiplication of both the generator
      // and a point is neither, and is not counted.
      BIGNUM *x = BN_new(), *y = BN_new();
      EC_POINT *xp = EC_POINT_new(group), *yp = EC_POINT_new(group), *z = EC_POINT_new(group);
      check(BN_rand_range_ex(x, 1, EC_GROUP_get0_order(group)) && BN_rand_range_ex(y, 1, EC_GROUP_get0_order(group)), "scalar");
      check(EC_POINT_mul(group, xp, x, NULL, NULL, NULL) && EC_POINT_mul(group, yp, y, NULL, NULL, NULL), "public key");
      check(EC_POINT_mul(group, z, NULL, yp, x, NULL), "agreement");
      check(EC_POINT_mul(group, z, x, yp, y, NULL), "combination");
      EC_POINT_free(xp);
      EC_POINT_free(yp);
      EC_POINT_free(z);
      BN_free(x);
      BN_free(y);
    }

    uint8_t edpub[32], edpriv[64], edsig[64];
    ED25519_keypair(edpub, edpriv);
    check(ED25519_sign(edsig, (const uint8_t *)"message", 7, edpriv), "Ed25519 sign");
    check(ED25519_verify((const uint8_t *)"message", 7, edsig, edpub), "Ed25519 verify");

    {
      static uint8_t pub[MLKEM768_PUBLIC_KEY_BYTES], ct[MLKEM768_CIPHERTEXT_BYTES], ss[MLKEM_SHARED_SECRET_BYTES];
      static struct MLKEM768_private_key priv;
      struct MLKEM768_public_key pk;
      MLKEM768_generate_key(pub, NULL, &priv);
      MLKEM768_public_from_private(&pk, &priv);
      MLKEM768_encap(ct, ss, &pk);
      check(MLKEM768_decap(ss, ct, sizeof(ct), &priv), "ML-KEM-768 decap");
    }
    {
      static uint8_t pub[MLKEM1024_PUBLIC_KEY_BYTES], ct[MLKEM1024_CIPHERTEXT_BYTES], ss[MLKEM_SHARED_SECRET_BYTES];
      static struct MLKEM1024_private_key priv;
      struct MLKEM1024_public_key pk;
      MLKEM1024_generate_key(pub, NULL, &priv);
      MLKEM1024_public_from_private(&pk, &priv);
      MLKEM1024_encap(ct, ss, &pk);
      check(MLKEM1024_decap(ss, ct, sizeof(ct), &priv), "ML-KEM-1024 decap");
    }
    {
      static uint8_t pub[MLDSA65_PUBLIC_KEY_BYTES], seed[MLDSA_SEED_BYTES], sig[MLDSA65_SIGNATURE_BYTES];
      static struct MLDSA65_private_key priv;
      static struct MLDSA65_public_key pk;
      check(MLDSA65_generate_key(pub, seed, &priv), "ML-DSA-65 keygen");
      check(MLDSA65_public_from_private(&pk, &priv), "ML-DSA-65 public");
      check(MLDSA65_sign(sig, &priv, (const uint8_t *)"message", 7, NULL, 0), "ML-DSA-65 sign");
      check(MLDSA65_verify(&pk, sig, sizeof(sig), (const uint8_t *)"message", 7, NULL, 0), "ML-DSA-65 verify");
    }
  }

  // AES-128-GCM 3 and CHACHA20-POLY1305 2, as BoringSSL's TLS sets up its
  // record keys; DES-EDE3-CBC 2 and AES-256-CTR 1 through EVP_CIPHER; and
  // 4 IV changes with no key, which are not counted.
  {
    uint8_t key[32] = {1}, iv[16] = {2};
    for (int i = 0; i < 3; i++) {
      EVP_AEAD_CTX a;
      EVP_AEAD_CTX_zero(&a);
      check(EVP_AEAD_CTX_init(&a, EVP_aead_aes_128_gcm(), key, 16, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL), "EVP_AEAD_CTX_init");
      EVP_AEAD_CTX_cleanup(&a);
    }
    for (int i = 0; i < 2; i++) {
      EVP_AEAD_CTX a;
      EVP_AEAD_CTX_zero(&a);
      check(EVP_AEAD_CTX_init_with_direction(&a, EVP_aead_chacha20_poly1305(), key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH,
                                             evp_aead_seal),
            "EVP_AEAD_CTX_init_with_direction");
      EVP_AEAD_CTX_cleanup(&a);
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    for (int i = 0; i < 2; i++) {
      check(EVP_DecryptInit(c, EVP_des_ede3_cbc(), key, iv), "EVP_DecryptInit");
    }
    check(EVP_CipherInit(c, EVP_aes_256_ctr(), key, iv, 1), "EVP_CipherInit");
    for (int i = 0; i < 4; i++) {
      check(EVP_CipherInit(c, NULL, NULL, iv, 1), "EVP_CipherInit IV");
    }
    EVP_CIPHER_CTX_free(c);
  }

  RSA *rsa = RSA_new();
  BIGNUM *e = BN_new();
  check(rsa && e && BN_set_word(e, RSA_F4) && RSA_generate_key_ex(rsa, 2048, e, NULL), "RSA keygen");
  for (int i = 0; i < N; i++) {
    uint8_t sig[256], ct[256], pt[256];
    unsigned sig_len;
    size_t len;
    check(RSA_sign(NID_sha256, digest, sizeof(digest), sig, &sig_len, rsa), "RSA sign");
    check(RSA_verify(NID_sha256, digest, sizeof(digest), sig, sig_len, rsa), "RSA verify");
    check(RSA_sign_pss_mgf1(rsa, &len, sig, sizeof(sig), digest, sizeof(digest), EVP_sha256(), NULL, -1), "RSA PSS sign");
    check(RSA_verify_pss_mgf1(rsa, digest, sizeof(digest), EVP_sha256(), NULL, -1, sig, len), "RSA PSS verify");
    check(RSA_encrypt(rsa, &len, ct, sizeof(ct), digest, sizeof(digest), RSA_PKCS1_OAEP_PADDING), "RSA encrypt");
    check(RSA_decrypt(rsa, &len, pt, sizeof(pt), ct, sizeof(ct), RSA_PKCS1_OAEP_PADDING), "RSA decrypt");
  }
  RSA_free(rsa);
  BN_free(e);

  printf("done\n");
  fflush(stdout);
  wait_line();
  return 0;
}
