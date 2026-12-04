// SPDX-License-Identifier: GPL-2.0
/*
 * hatls_server: a small TLS 1.3 server on haTls, for tests. The blocking
 * kind: a thread per connection.
 *
 *   hatls_server [-p port] [-a addr] [-m echo|http|banner] [-b sndbuf] [-r] cert.pem key.pem
 *
 * It opens /dev/hatls, gives the kernel the certificate chain, and answers
 * the kernel's signature requests with the private key (OpenSSL) on a thread
 * of its own. Each connection gets a thread that uses plain read()/write():
 * the kernel does the TLS.
 *
 *   -m echo   write back whatever arrives, until end of file (default)
 *   -m http   answer one HTTP/1.1 request: GET /bytes/N returns N bytes
 *   -m banner say "hello from haTls" first, then echo
 *   -b bytes  SO_SNDBUF for the connections (small: TCP is often full)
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

#include "signer.h"

static int dev = -1;
static int http_mode, banner;
static int refuse;

static void die(const char *what)
{
	perror(what);
	exit(1);
}

/* Answers the kernel's signature requests, up to 16 per read(). */
static void *signer(void *arg)
{
	(void)arg;
	for (;;) {
		struct hatls_sign_req req[16];
		struct hatls_sign_resp resp;
		ssize_t n = read(dev, req, sizeof(req));
		size_t i;

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0 || n % sizeof(req[0])) {
			perror("signer: read");
			return NULL;
		}
		for (i = 0; i < n / sizeof(req[0]); i++) {
			signer_answer(&req[i], &resp, refuse);
			/* ENOENT: that handshake is gone already. */
			if (write(dev, &resp, signer_resp_len(&resp)) < 0 &&
			    errno != ENOENT)
				perror("signer: write");
		}
	}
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
		 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s", size,
		 strncmp(buf, "GET /bytes/", 11) ? body : "");
	/* One write for a small answer: two would meet Nagle's algorithm. */
	if (write_all(c, head, strlen(head)))
		goto err;
	if (strncmp(buf, "GET /bytes/", 11))
		return;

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

	/* Before the handshake is done: write() waits for it. */
	if (banner && write_all(c, "hello from haTls\n", 17))
		fprintf(stderr, "conn: banner: %s\n", strerror(errno));
	else if (http_mode)
		serve_http(c);
	else
		serve_echo(c);
	close(c);
	return NULL;
}

int main(int argc, char **argv)
{
	const char *ip = "127.0.0.1";
	int port = 8443, sndbuf = 0, opt, ls;
	pthread_attr_t attr;
	pthread_t t;

	while ((opt = getopt(argc, argv, "p:a:m:b:r")) != -1) {
		switch (opt) {
		case 'p':
			port = atoi(optarg);
			break;
		case 'a':
			ip = optarg;
			break;
		case 'm':
			http_mode = !strcmp(optarg, "http");
			banner = !strcmp(optarg, "banner");
			break;
		case 'b':
			sndbuf = atoi(optarg);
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

	dev = signer_open(argv[optind], argv[optind + 1], 0);
	if (pthread_create(&t, NULL, signer, NULL))
		die("pthread_create");
	ls = signer_listen(ip, port, dev, sndbuf);
	fprintf(stderr, "hatls_server: %s:%d, %s, scheme 0x%04x\n", ip, port,
		http_mode ? "http" : banner ? "banner" : "echo", signer_scheme());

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
	fprintf(stderr, "usage: %s [-p port] [-a addr] [-m echo|http|banner] [-b sndbuf] [-r] cert.pem key.pem\n",
		argv[0]);
	return 2;
}
