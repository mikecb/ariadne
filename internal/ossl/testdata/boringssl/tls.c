// Performs TLS 1.3 handshakes between a BoringSSL client and server in one
// process, over memory, three with each of X25519MLKEM768, P-256 and
// X25519 as the key exchange, and an ECDSA P-256 certificate. Waits for a
// line on standard input before starting, and for another before exiting.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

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

// A self-signed certificate for an ECDSA P-256 key.
static void make_cert(EVP_PKEY **out_key, X509 **out_cert) {
  EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  check(ec && EC_KEY_generate_key(ec), "certificate key");
  EVP_PKEY *key = EVP_PKEY_new();
  check(EVP_PKEY_assign_EC_KEY(key, ec), "EVP_PKEY");
  X509 *cert = X509_new();
  X509_NAME *name = X509_NAME_new();
  check(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const uint8_t *)"tls.test", -1, -1, 0), "name");
  check(X509_set_version(cert, X509_VERSION_3) && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) &&
            X509_set_subject_name(cert, name) && X509_set_issuer_name(cert, name) &&
            X509_gmtime_adj(X509_getm_notBefore(cert), 0) && X509_gmtime_adj(X509_getm_notAfter(cert), 3600) &&
            X509_set_pubkey(cert, key) && X509_sign(cert, key, EVP_sha256()),
        "certificate");
  X509_NAME_free(name);
  *out_key = key;
  *out_cert = cert;
}

static void handshake(SSL_CTX *client_ctx, SSL_CTX *server_ctx) {
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  BIO *cb, *sb;
  check(client && server && BIO_new_bio_pair(&cb, 0, &sb, 0), "SSL");
  SSL_set_bio(client, cb, cb);
  SSL_set_bio(server, sb, sb);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 100 && !(client_done && server_done); i++) {
    if (!client_done) {
      int r = SSL_do_handshake(client);
      client_done = r == 1;
      check(r == 1 || SSL_get_error(client, r) == SSL_ERROR_WANT_READ, "client handshake");
    }
    if (!server_done) {
      int r = SSL_do_handshake(server);
      server_done = r == 1;
      check(r == 1 || SSL_get_error(server, r) == SSL_ERROR_WANT_READ, "server handshake");
    }
  }
  check(client_done && server_done, "handshake");
  SSL_free(client);
  SSL_free(server);
}

int main(void) {
  EVP_PKEY *key;
  X509 *cert;
  make_cert(&key, &cert);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_method()), *client_ctx = SSL_CTX_new(TLS_method());
  check(server_ctx && client_ctx && SSL_CTX_use_certificate(server_ctx, cert) && SSL_CTX_use_PrivateKey(server_ctx, key) &&
            SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) &&
            SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION),
        "SSL_CTX");
  // No resumption: every handshake does all of its work.
  SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

  printf("ready\n");
  fflush(stdout);
  wait_line();
  const char *groups[] = {"X25519MLKEM768", "P-256", "X25519"};
  for (int g = 0; g < 3; g++) {
    check(SSL_CTX_set1_groups_list(client_ctx, groups[g]) && SSL_CTX_set1_groups_list(server_ctx, groups[g]), groups[g]);
    for (int i = 0; i < N; i++) handshake(client_ctx, server_ctx);
  }
  printf("done\n");
  fflush(stdout);
  wait_line();
  return 0;
}
