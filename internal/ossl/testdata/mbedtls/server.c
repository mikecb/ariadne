// A TLS server on Mbed TLS, for the handshake test: server PORT CERT KEY.
// Completes a handshake with each connection and closes it.
#include <stdio.h>
#include <signal.h>
#include <string.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s PORT CERT KEY\n", argv[0]);
		return 2;
	}
	// A client that closes first must not end the server.
	signal(SIGPIPE, SIG_IGN);
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context drbg;
	mbedtls_x509_crt cert;
	mbedtls_pk_context key;
	mbedtls_ssl_config conf;
	mbedtls_net_context listener;
	mbedtls_entropy_init(&entropy), mbedtls_ctr_drbg_init(&drbg), mbedtls_x509_crt_init(&cert);
	mbedtls_pk_init(&key), mbedtls_ssl_config_init(&conf), mbedtls_net_init(&listener);
	if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0) ||
	    mbedtls_x509_crt_parse_file(&cert, argv[2]) ||
#if MBEDTLS_VERSION_MAJOR >= 3
	    mbedtls_pk_parse_keyfile(&key, argv[3], NULL, mbedtls_ctr_drbg_random, &drbg) ||
#else
	    mbedtls_pk_parse_keyfile(&key, argv[3], NULL) ||
#endif
	    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) ||
	    mbedtls_ssl_conf_own_cert(&conf, &cert, &key)) {
		fprintf(stderr, "cannot set up\n");
		return 1;
	}
	mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
	// The server picks the curve by its own order, which puts P-256 before
	// X25519 by default; prefer X25519, as most servers do.
#if MBEDTLS_VERSION_MAJOR >= 3
	static const uint16_t groups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
		MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, MBEDTLS_SSL_IANA_TLS_GROUP_NONE};
	mbedtls_ssl_conf_groups(&conf, groups);
#else
	static const mbedtls_ecp_group_id curves[] = {MBEDTLS_ECP_DP_CURVE25519, MBEDTLS_ECP_DP_SECP256R1,
		MBEDTLS_ECP_DP_SECP384R1, MBEDTLS_ECP_DP_NONE};
	mbedtls_ssl_conf_curves(&conf, curves);
#endif
	if (mbedtls_net_bind(&listener, "127.0.0.1", argv[1], MBEDTLS_NET_PROTO_TCP)) {
		fprintf(stderr, "cannot listen\n");
		return 1;
	}
	for (;;) {
		mbedtls_net_context c;
		mbedtls_ssl_context ssl;
		mbedtls_net_init(&c), mbedtls_ssl_init(&ssl);
		if (mbedtls_net_accept(&listener, &c, NULL, 0, NULL) == 0 && mbedtls_ssl_setup(&ssl, &conf) == 0) {
			mbedtls_ssl_set_bio(&ssl, &c, mbedtls_net_send, mbedtls_net_recv, NULL);
			int err;
			while ((err = mbedtls_ssl_handshake(&ssl)) == MBEDTLS_ERR_SSL_WANT_READ || err == MBEDTLS_ERR_SSL_WANT_WRITE)
				;
			if (err)
				fprintf(stderr, "handshake: -0x%x\n", -err);
			else
				mbedtls_ssl_close_notify(&ssl);
		}
		mbedtls_ssl_free(&ssl), mbedtls_net_free(&c);
	}
}
