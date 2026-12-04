/* SPDX-License-Identifier: GPL-2.0 */
/* What the test servers share: the certificate and the signing. */
#ifndef HATLS_TOOLS_SIGNER_H
#define HATLS_TOOLS_SIGNER_H

#include <stddef.h>
#include <hatls.h>

/*
 * Loads the key and the PEM chain, opens /dev/hatls (O_NONBLOCK if
 * @nonblock) and hands the kernel the chain. Returns the /dev/hatls fd.
 */
int signer_open(const char *cert_pem, const char *key_pem, int nonblock);

/* The SignatureScheme of the loaded key. */
int signer_scheme(void);

/* Answers @req into @resp: a signature, or sig_len 0 if @refuse or on error. */
void signer_answer(const struct hatls_sign_req *req, struct hatls_sign_resp *resp,
		   int refuse);

/* How many bytes of @resp to write(). */
static inline size_t signer_resp_len(const struct hatls_sign_resp *resp)
{
	return offsetof(struct hatls_sign_resp, sig) + resp->sig_len;
}

/* Creates the listening socket with the hatls ULP and the config. */
int signer_listen(const char *ip, int port, int dev, int sndbuf);

#endif
