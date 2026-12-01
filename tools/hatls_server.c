// SPDX-License-Identifier: GPL-2.0
/*
 * hatls_server: a small TLS 1.3 server on haTls, for tests.
 *
 *   hatls_server [-p port] [-a addr] [-m echo|http] [-r] cert.pem key.pem
 *
 * It opens /dev/hatls, gives the kernel the certificate chain, and answers
 * the kernel's signature requests with the private key (OpenSSL) on a thread
 * of its own. Each connection gets a thread that uses plain read()/write():
 * the kernel does the TLS.
 *
 *   -m echo   write back whatever arrives, until end of file (default)
 *   -m http   answer one HTTP/1.1 request: GET /bytes/N returns N bytes
 *   -r        refuse to sign, so every handshake fails (a test)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <hatls.h>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif

static EVP_PKEY *key;
static int dev = -1;
static int http_mode;
static int refuse;

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static int scheme_for(EVP_PKEY *k)
{
	char group[64];

	switch (EVP_PKEY_get_base_id(k)) {
	case EVP_PKEY_EC:
		if (EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME,
						   group, sizeof(group), NULL) &&
		    !strcmp(group, "prime256v1"))
			return HATLS_SIG_ECDSA_SECP256R1_SHA256;
		return -1;
	case EVP_PKEY_RSA:
		return HATLS_SIG_RSA_PSS_RSAE_SHA256;
	case EVP_PKEY_ED25519:
		return HATLS_SIG_ED25519;
	}
	return -1;
}

/* Signs the CertificateVerify content of RFC 8446, 4.4.3. */
static size_t sign(const struct hatls_sign_req *req, unsigned char *sig)
{
	static const char context[] = "TLS 1.3, server CertificateVerify";
	unsigned char content[64 + sizeof(context) + 64];
	size_t n = 0, siglen = HATLS_MAX_SIG;
	EVP_MD_CTX *md;
	EVP_PKEY_CTX *pctx;
	const EVP_MD *digest = NULL;

	if (req->hash_len > sizeof(req->hash))
		return 0;
	memset(content, 0x20, 64);
	n = 64;
	memcpy(content + n, context, sizeof(context));	/* with its 0x00 */
	n += sizeof(context);
	memcpy(content + n, req->hash, req->hash_len);
	n += req->hash_len;

	if (req->sig_scheme != HATLS_SIG_ED25519)
		digest = EVP_sha256();
	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestSignInit(md, &pctx, digest, NULL, key) != 1)
		goto fail;
	if (req->sig_scheme == HATLS_SIG_RSA_PSS_RSAE_SHA256 &&
	    (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1 ||
	     EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1))
		goto fail;
	if (EVP_DigestSign(md, sig, &siglen, content, n) != 1)
		goto fail;
	EVP_MD_CTX_free(md);
	return siglen;
fail:
	ERR_print_errors_fp(stderr);
	EVP_MD_CTX_free(md);
	return 0;
}

/* Answers the kernel's signature requests, one at a time. */
static void *signer(void *arg)
{
	(void)arg;
	for (;;) {
		struct hatls_sign_req req;
		struct hatls_sign_resp resp;
		ssize_t n = read(dev, &req, sizeof(req));

		if (n < 0 && errno == EINTR)
			continue;
		if (n != sizeof(req)) {
			perror("signer: read");
			return NULL;
		}
		memset(&resp, 0, sizeof(resp));
		resp.id = req.id;
		resp.sig_len = refuse ? 0 : sign(&req, resp.sig);
		if (write(dev, &resp, offsetof(struct hatls_sign_resp, sig) +
			  resp.sig_len) < 0)
			perror("signer: write");
	}
}

/* PEM chain to the kernel's format: a 3-byte length, then DER, per cert. */
static unsigned char *load_chain(const char *path, size_t *len)
{
	unsigned char *buf = NULL, *p;
	size_t n = 0;
	FILE *f = fopen(path, "r");
	X509 *x;

	if (!f)
		die(path);
	while ((x = PEM_read_X509(f, NULL, NULL, NULL))) {
		int l = i2d_X509(x, NULL);

		buf = realloc(buf, n + 3 + l);
		if (!buf)
			die("realloc");
		buf[n] = l >> 16;
		buf[n + 1] = l >> 8;
		buf[n + 2] = l;
		p = buf + n + 3;
		i2d_X509(x, &p);
		n += 3 + l;
		X509_free(x);
	}
	ERR_clear_error();
	fclose(f);
	if (!n) {
		fprintf(stderr, "%s: no certificates\n", path);
		exit(1);
	}
	*len = n;
	return buf;
}

static int write_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return -1;
		p += w;
		n -= w;
	}
	return 0;
}

static void serve_echo(int c)
{
	static __thread char buf[65536];
	ssize_t n;

	while ((n = read(c, buf, sizeof(buf))) != 0) {
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0) {
			fprintf(stderr, "conn: read: %s\n", strerror(errno));
			return;
		}
		if (write_all(c, buf, n)) {
			fprintf(stderr, "conn: write: %s\n", strerror(errno));
			return;
		}
	}
}

static void serve_http(int c)
{
	static __thread char buf[65536];
	size_t have = 0, size = 0, sent = 0;
	char head[256];
	const char *body = "hello from haTls\n";

	while (!memmem(buf, have, "\r\n\r\n", 4)) {
		ssize_t n = read(c, buf + have, sizeof(buf) - 1 - have);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (n < 0)
				fprintf(stderr, "conn: read: %s\n", strerror(errno));
			return;
		}
		have += n;
		if (have == sizeof(buf) - 1)
			return;
	}
	buf[have] = 0;

	if (!strncmp(buf, "GET /bytes/", 11))
		size = strtoul(buf + 11, NULL, 10);
	else
		size = strlen(body);
	snprintf(head, sizeof(head),
		 "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
		 "Content-Length: %zu\r\nConnection: close\r\n\r\n", size);
	if (write_all(c, head, strlen(head)))
		goto err;
	if (strncmp(buf, "GET /bytes/", 11)) {
		if (write_all(c, body, size))
			goto err;
		return;
	}

	/* N bytes of 'a'..'z', in 64 KB writes. */
	while (sent < size) {
		size_t chunk = size - sent < sizeof(buf) ? size - sent : sizeof(buf);
		size_t i;

		for (i = 0; i < chunk; i++)
			buf[i] = 'a' + (sent + i) % 26;
		if (write_all(c, buf, chunk))
			goto err;
		sent += chunk;
	}
	return;
err:
	fprintf(stderr, "conn: write: %s\n", strerror(errno));
}

static void *connection(void *arg)
{
	int c = (int)(long)arg;

	if (http_mode)
		serve_http(c);
	else
		serve_echo(c);
	close(c);
	return NULL;
}

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	struct hatls_cert cert = {};
	unsigned char *chain;
	const char *ip = "127.0.0.1";
	int port = 8443, one = 1, opt, ls, scheme;
	pthread_attr_t attr;
	pthread_t t;
	size_t len;
	FILE *f;

	while ((opt = getopt(argc, argv, "p:a:m:r")) != -1) {
		switch (opt) {
		case 'p':
			port = atoi(optarg);
			break;
		case 'a':
			ip = optarg;
			break;
		case 'm':
			http_mode = !strcmp(optarg, "http");
			break;
		case 'r':
			refuse = 1;
			break;
		default:
			goto usage;
		}
	}
	if (argc - optind != 2)
		goto usage;
	signal(SIGPIPE, SIG_IGN);

	f = fopen(argv[optind + 1], "r");
	if (!f)
		die(argv[optind + 1]);
	key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
	fclose(f);
	if (!key) {
		ERR_print_errors_fp(stderr);
		return 1;
	}
	scheme = scheme_for(key);
	if (scheme < 0) {
		fprintf(stderr, "key type not supported: use P-256, RSA or Ed25519\n");
		return 1;
	}

	dev = open("/dev/" HATLS_DEV_NAME, O_RDWR | O_CLOEXEC);
	if (dev < 0)
		die("/dev/" HATLS_DEV_NAME);
	chain = load_chain(argv[optind], &len);
	cert.certs = (unsigned long)chain;
	cert.len = len;
	cert.sig_scheme = scheme;
	if (ioctl(dev, HATLS_IOC_SET_CERT, &cert))
		die("HATLS_IOC_SET_CERT");
	free(chain);
	if (pthread_create(&t, NULL, signer, NULL))
		die("pthread_create");

	ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ls < 0)
		die("socket");
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	addr.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
		fprintf(stderr, "bad address %s\n", ip);
		return 1;
	}
	if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)))
		die("bind");
	if (setsockopt(ls, SOL_TCP, TCP_ULP, HATLS_ULP_NAME, sizeof(HATLS_ULP_NAME)))
		die("TCP_ULP " HATLS_ULP_NAME " (is the module loaded?)");
	if (setsockopt(ls, SOL_HATLS, HATLS_CONFIG, &dev, sizeof(dev)))
		die("HATLS_CONFIG");
	if (listen(ls, 1024))
		die("listen");
	fprintf(stderr, "hatls_server: %s:%d, %s, scheme 0x%04x\n", ip, port,
		http_mode ? "http" : "echo", scheme);

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	for (;;) {
		int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);

		if (c < 0) {
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			die("accept");
		}
		if (pthread_create(&t, &attr, connection, (void *)(long)c)) {
			perror("pthread_create");
			close(c);
		}
	}

usage:
	fprintf(stderr, "usage: %s [-p port] [-a addr] [-m echo|http] [-r] cert.pem key.pem\n",
		argv[0]);
	return 2;
}
