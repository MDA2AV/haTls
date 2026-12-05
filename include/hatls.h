/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * haTls: TLS 1.3 in the Linux kernel, handshake included.
 *
 * How a server uses it:
 *
 *  1. open("/dev/hatls") and pass the certificate chain with
 *     HATLS_IOC_SET_CERT. The private key never enters the kernel: when a
 *     handshake needs a signature, read() on that fd returns one or more
 *     struct hatls_sign_req and the server write()s a struct hatls_sign_resp
 *     for each, one per write(). read() and write() honour O_NONBLOCK and
 *     io_uring's non-blocking attempts, and poll() reports EPOLLIN when a
 *     request is waiting. An answer must come within the module parameter
 *     sign_timeout_ms (10 s by default) or the handshake fails.
 *  2. On the listening socket, before listen():
 *       setsockopt(fd, SOL_TCP, TCP_ULP, "hatls", sizeof("hatls"));
 *       setsockopt(fd, SOL_HATLS, HATLS_CONFIG, &devfd, sizeof(devfd));
 *  3. Every accepted socket speaks TLS. The kernel runs the handshake on its
 *     own from accept() on. recv() and send() carry plaintext and wait for
 *     the handshake to end (non-blocking: EAGAIN), and poll(), epoll and
 *     io_uring report the socket readable when there is plaintext.
 */
#ifndef _UAPI_HATLS_H
#define _UAPI_HATLS_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define HATLS_ULP_NAME		"hatls"
#define HATLS_DEV_NAME		"hatls"
#define HATLS_ABI_VERSION	0

/* setsockopt() level. Only sockets with the hatls ULP ever see it. */
#define SOL_HATLS		0x4854

/* int: an open /dev/hatls fd. Set it once per socket. */
#define HATLS_CONFIG		1

/* SignatureScheme values (RFC 8446, 4.2.3) a certificate can use. */
#define HATLS_SIG_ECDSA_SECP256R1_SHA256	0x0403
#define HATLS_SIG_RSA_PSS_RSAE_SHA256		0x0804
#define HATLS_SIG_ED25519			0x0807

#define HATLS_MAX_CHAIN		(64 * 1024)	/* bytes in hatls_cert.certs */
#define HATLS_MAX_SIG		512

/*
 * The certificate chain, leaf first. @certs points to @len bytes holding,
 * for each certificate, a 3-byte big-endian length and then its DER bytes
 * (the same encoding TLS uses for cert_data). @sig_scheme is how the leaf's
 * key signs, one of HATLS_SIG_*.
 */
struct hatls_cert {
	__u64 certs;
	__u32 len;
	__u16 sig_scheme;
	__u16 reserved;
};

/*
 * A handshake needs a CertificateVerify signature. The signer signs the
 * content from RFC 8446, 4.4.3, built from @hash: 64 bytes of 0x20, the
 * string "TLS 1.3, server CertificateVerify", one 0x00 byte, then @hash.
 */
struct hatls_sign_req {
	__u64 id;
	__u16 sig_scheme;
	__u16 hash_len;
	__u32 reserved;
	__u8 hash[64];
};

/* The answer. A @sig_len of 0 refuses, and the handshake fails. */
struct hatls_sign_resp {
	__u64 id;
	__u16 sig_len;
	__u16 reserved[3];
	__u8 sig[HATLS_MAX_SIG];
};

#define HATLS_IOC_MAGIC		0xB8
#define HATLS_IOC_SET_CERT	_IOW(HATLS_IOC_MAGIC, 1, struct hatls_cert)

#endif /* _UAPI_HATLS_H */
