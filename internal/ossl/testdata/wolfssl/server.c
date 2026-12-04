// A TLS server on wolfSSL, for the handshake test: server PORT CERT KEY.
// Completes a handshake with each connection and closes it.
#include <arpa/inet.h>
#include <signal.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s PORT CERT KEY\n", argv[0]);
		return 2;
	}
	// A client that closes first must not end the server.
	signal(SIGPIPE, SIG_IGN);
	wolfSSL_Init();
	WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
	if (!ctx || wolfSSL_CTX_use_certificate_file(ctx, argv[2], WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
	    wolfSSL_CTX_use_PrivateKey_file(ctx, argv[3], WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
		fprintf(stderr, "cannot load the certificate and key\n");
		return 1;
	}
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[1])), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	if (bind(s, (struct sockaddr *)&sa, sizeof sa) || listen(s, 16)) {
		perror("listen");
		return 1;
	}
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		WOLFSSL *ssl = wolfSSL_new(ctx);
		wolfSSL_set_fd(ssl, c);
		if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS)
			fprintf(stderr, "handshake: %d\n", wolfSSL_get_error(ssl, 0));
		else
			wolfSSL_shutdown(ssl);
		wolfSSL_free(ssl);
		close(c);
	}
}
