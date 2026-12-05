// SPDX-License-Identifier: GPL-2.0
/*
 * The certificate and signing half of the test servers: OpenSSL holds the
 * private key, the kernel gets the chain, and every signature request from
 * /dev/hatls is answered here.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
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

#include "signer.h"

#ifndef TCP_ULP
#define TCP_ULP 31
#endif

static EVP_PKEY *key;
static int scheme;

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

	if (req->hash_len > sizeof(req->hash) || req->sig_scheme != scheme)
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

void signer_answer(const struct hatls_sign_req *req, struct hatls_sign_resp *resp,
		   int refuse)
{
	memset(resp, 0, sizeof(*resp));
	resp->id = req->id;
	resp->sig_len = refuse ? 0 : sign(req, resp->sig);
}

int signer_scheme(void)
{
	return scheme;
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

int signer_open(const char *cert_pem, const char *key_pem, int nonblock)
{
	struct hatls_cert cert = {};
	unsigned char *chain;
	size_t len;
	FILE *f;
	int dev;

	f = fopen(key_pem, "r");
	if (!f)
		die(key_pem);
	key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
	fclose(f);
	if (!key) {
		ERR_print_errors_fp(stderr);
		exit(1);
	}
	scheme = scheme_for(key);
	if (scheme < 0) {
		fprintf(stderr, "key type not supported: use P-256, RSA or Ed25519\n");
		exit(1);
	}

	dev = open("/dev/" HATLS_DEV_NAME,
		   O_RDWR | O_CLOEXEC | (nonblock ? O_NONBLOCK : 0));
	if (dev < 0)
		die("/dev/" HATLS_DEV_NAME);
	chain = load_chain(cert_pem, &len);
	cert.certs = (unsigned long)chain;
	cert.len = len;
	cert.sig_scheme = scheme;
	if (ioctl(dev, HATLS_IOC_SET_CERT, &cert))
		die("HATLS_IOC_SET_CERT");
	free(chain);
	return dev;
}

int signer_listen(const char *ip, int port, int dev, int sndbuf)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	int ls, one = 1;

	ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ls < 0)
		die("socket");
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	/* Accepted sockets inherit it: a small one makes TCP say "full" often. */
	if (sndbuf && setsockopt(ls, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)))
		die("SO_SNDBUF");
	addr.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
		fprintf(stderr, "bad address %s\n", ip);
		exit(2);
	}
	if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)))
		die("bind");
	if (setsockopt(ls, SOL_TCP, TCP_ULP, HATLS_ULP_NAME, sizeof(HATLS_ULP_NAME)))
		die("TCP_ULP " HATLS_ULP_NAME " (is the module loaded?)");
	if (setsockopt(ls, SOL_HATLS, HATLS_CONFIG, &dev, sizeof(dev)))
		die("HATLS_CONFIG");
	if (listen(ls, 4096))
		die("listen");
	return ls;
}
