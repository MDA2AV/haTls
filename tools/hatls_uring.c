// SPDX-License-Identifier: GPL-2.0
/*
 * hatls_uring: a TLS 1.3 server on haTls and io_uring, in one thread.
 *
 *   hatls_uring [-p port] [-a addr] [-m echo|http|banner] [-b sndbuf] [-d ms] [-s] [-z]
 *               cert.pem key.pem
 *
 * One ring does everything: a multishot accept, a multishot receive per
 * connection into a ring of provided buffers, the sends, and the signer:
 * reads of /dev/hatls and writes of the answers. The handshakes are the
 * kernel's. Nothing here ever waits but io_uring_enter(), so if haTls
 * blocked anywhere (on a handshake, on a signature, on a full TCP buffer)
 * every connection would stall with it.
 *
 *   -m echo   write back whatever arrives, until end of file (default)
 *   -m http   answer one HTTP/1.1 request: GET /bytes/N returns N bytes
 *   -m banner say "hello from haTls" first, then echo: the send goes in
 *             while the kernel is still shaking hands
 *   -b bytes  SO_SNDBUF for the connections (small: TCP is often full)
 *   -d ms     answer each signature request ms later (a timeout on the ring)
 *   -s        never answer: every handshake fails at the kernel's deadline
 *   -z        try IORING_OP_SEND_ZC first. The kernel refuses it on every
 *             socket with a TCP ULP (it clears SOCK_SUPPORT_ZC: what goes on
 *             the wire is ciphertext, never the caller's pages), so this
 *             falls back to IORING_OP_SEND, as an application should.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <liburing.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "signer.h"

#define RING_ENTRIES	4096
#define BUF_GROUP	1
#define BUF_COUNT	1024		/* a power of two */
#define BUF_SIZE	16384
#define CHUNK		65536		/* bytes per send */
#define SIGN_BATCH	32

enum kind {
	K_ACCEPT,
	K_RECV,
	K_SEND,
	K_CANCEL,
	K_CLOSE,
	K_SIGN_READ,
	K_SIGN_DELAY,
	K_SIGN_WRITE,
};

/* Every submission's user_data points at one of these. */
struct op {
	enum kind kind;
	void *owner;
};

struct chunk {
	struct chunk *next;
	size_t len, off;
	char data[];
};

struct conn {
	int fd;
	struct op recv_op, send_op, cancel_op, close_op;
	bool recv_armed;		/* a multishot receive is out */
	bool sending;			/* a send is out */
	bool notif;			/* a SEND_ZC notification is still to come */
	bool eof;			/* the peer won't send more */
	bool done;			/* nothing more to send: close */
	bool cancelled, closing;
	struct chunk *out, *out_tail;	/* to send, in order */
	struct chunk *retired;		/* sent with SEND_ZC, freed at the notification */
	/* -m http */
	char req[8192];
	size_t req_len;
	bool answered;
	size_t body_left, body_sent;
};

/* A signature on its way back to the kernel. */
struct answer {
	struct op op;
	struct __kernel_timespec ts;
	struct hatls_sign_resp resp;
};

static struct io_uring ring;
static struct io_uring_buf_ring *bufs;
static char *buf_mem;
static int listen_fd, dev, http_mode, banner, delay_ms, silent, zerocopy;
static struct op accept_op = { K_ACCEPT, NULL };
static struct op sign_read_op = { K_SIGN_READ, NULL };
static struct hatls_sign_req sign_req[SIGN_BATCH];

static struct io_uring_sqe *sqe_get(void)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);

	if (!sqe) {
		io_uring_submit(&ring);
		sqe = io_uring_get_sqe(&ring);
		if (!sqe) {
			fprintf(stderr, "hatls_uring: submission queue full\n");
			exit(1);
		}
	}
	return sqe;
}

static void arm_accept(void)
{
	struct io_uring_sqe *sqe = sqe_get();

	io_uring_prep_multishot_accept(sqe, listen_fd, NULL, NULL, SOCK_CLOEXEC);
	io_uring_sqe_set_data(sqe, &accept_op);
}

static void arm_recv(struct conn *c)
{
	struct io_uring_sqe *sqe = sqe_get();

	io_uring_prep_recv_multishot(sqe, c->fd, NULL, 0, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BUF_GROUP;
	io_uring_sqe_set_data(sqe, &c->recv_op);
	c->recv_armed = true;
}

static void arm_sign_read(void)
{
	struct io_uring_sqe *sqe = sqe_get();

	io_uring_prep_read(sqe, dev, sign_req, sizeof(sign_req), 0);
	io_uring_sqe_set_data(sqe, &sign_read_op);
}

static void queue_out(struct conn *c, const void *data, size_t len)
{
	struct chunk *ch = malloc(sizeof(*ch) + len);

	if (!ch) {
		perror("malloc");
		exit(1);
	}
	ch->next = NULL;
	ch->len = len;
	ch->off = 0;
	if (data)
		memcpy(ch->data, data, len);
	if (c->out_tail)
		c->out_tail->next = ch;
	else
		c->out = ch;
	c->out_tail = ch;
}

static void drop_out(struct conn *c)
{
	while (c->out) {
		struct chunk *ch = c->out;

		c->out = ch->next;
		free(ch);
	}
	c->out_tail = NULL;
}

/* The next 64 KB of a /bytes/N body: 'a'..'z' over and over. */
static void refill_body(struct conn *c)
{
	size_t n = c->body_left < CHUNK ? c->body_left : CHUNK, i;

	if (!n)
		return;
	queue_out(c, NULL, n);
	for (i = 0; i < n; i++)
		c->out_tail->data[i] = 'a' + (c->body_sent + i) % 26;
	c->body_left -= n;
	c->body_sent += n;
}

/* Closes once nothing is out: the receive is cancelled first. */
static void maybe_close(struct conn *c)
{
	struct io_uring_sqe *sqe;

	if (!c->done || c->sending || c->notif || c->closing)
		return;
	if (c->recv_armed) {
		if (!c->cancelled) {
			sqe = sqe_get();
			io_uring_prep_cancel(sqe, &c->recv_op, 0);
			io_uring_sqe_set_data(sqe, &c->cancel_op);
			c->cancelled = true;
		}
		return;
	}
	sqe = sqe_get();
	io_uring_prep_close(sqe, c->fd);
	io_uring_sqe_set_data(sqe, &c->close_op);
	c->closing = true;
}

/* Sends the head of the output, one send at a time. */
static void pump(struct conn *c)
{
	struct io_uring_sqe *sqe;
	struct chunk *ch;

	if (c->sending || c->notif || c->closing)
		return;
	if (!c->out && http_mode)
		refill_body(c);
	ch = c->out;
	if (!ch) {
		/* Echo ends with the peer's data; http after one answer. */
		if (c->eof || (http_mode && c->answered))
			c->done = true;
		maybe_close(c);
		return;
	}
	sqe = sqe_get();
	if (zerocopy)
		io_uring_prep_send_zc(sqe, c->fd, ch->data + ch->off,
				      ch->len - ch->off, MSG_NOSIGNAL, 0);
	else
		io_uring_prep_send(sqe, c->fd, ch->data + ch->off,
				   ch->len - ch->off, MSG_NOSIGNAL);
	io_uring_sqe_set_data(sqe, &c->send_op);
	c->sending = true;
}

static void consume(struct conn *c, const char *data, size_t n)
{
	static const char hello[] = "hello from haTls\n";
	char head[256];
	size_t size;

	if (!http_mode) {
		queue_out(c, data, n);
		return;
	}
	if (c->answered)
		return;
	if (n > sizeof(c->req) - 1 - c->req_len) {
		c->done = true;
		return;
	}
	memcpy(c->req + c->req_len, data, n);
	c->req_len += n;
	c->req[c->req_len] = 0;
	if (!strstr(c->req, "\r\n\r\n"))
		return;

	c->answered = true;
	if (!strncmp(c->req, "GET /bytes/", 11))
		size = c->body_left = strtoul(c->req + 11, NULL, 10);
	else
		size = strlen(hello);
	/* One send for a small answer: two would meet Nagle's algorithm. */
	snprintf(head, sizeof(head),
		 "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
		 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s", size,
		 c->body_left ? "" : hello);
	queue_out(c, head, strlen(head));
}

static void on_accept(struct io_uring_cqe *cqe)
{
	struct conn *c;

	if (!(cqe->flags & IORING_CQE_F_MORE))
		arm_accept();
	if (cqe->res < 0) {
		fprintf(stderr, "accept: %s\n", strerror(-cqe->res));
		return;
	}
	c = calloc(1, sizeof(*c));
	if (!c) {
		perror("calloc");
		exit(1);
	}
	c->fd = cqe->res;
	c->recv_op = (struct op){ K_RECV, c };
	c->send_op = (struct op){ K_SEND, c };
	c->cancel_op = (struct op){ K_CANCEL, c };
	c->close_op = (struct op){ K_CLOSE, c };
	/* The handshake has already started in the kernel. */
	arm_recv(c);
	if (banner) {
		queue_out(c, "hello from haTls\n", 17);
		pump(c);
	}
}

static void on_recv(struct conn *c, struct io_uring_cqe *cqe)
{
	if (!(cqe->flags & IORING_CQE_F_MORE))
		c->recv_armed = false;

	if (cqe->res > 0) {
		int bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
		char *data = buf_mem + (size_t)bid * BUF_SIZE;

		consume(c, data, cqe->res);
		io_uring_buf_ring_add(bufs, data, BUF_SIZE, bid,
				      io_uring_buf_ring_mask(BUF_COUNT), 0);
		io_uring_buf_ring_advance(bufs, 1);
		if (!c->recv_armed && !c->done)
			arm_recv(c);
	} else if (cqe->res == -ENOBUFS) {
		/* Every buffer was in use for a moment. */
		if (!c->recv_armed && !c->done)
			arm_recv(c);
	} else if (cqe->res == 0) {
		c->eof = true;
	} else if (cqe->res != -ECANCELED) {
		/* A failed handshake ends up here too. */
		fprintf(stderr, "conn: recv: %s\n", strerror(-cqe->res));
		drop_out(c);
		c->eof = true;
		c->done = true;
	}
	pump(c);
}

static void on_send(struct conn *c, struct io_uring_cqe *cqe)
{
	struct chunk *ch = c->out;

	if (cqe->flags & IORING_CQE_F_NOTIF) {
		/* SEND_ZC: the kernel is done with the buffer. */
		c->notif = false;
		free(c->retired);
		c->retired = NULL;
		pump(c);
		return;
	}
	c->sending = false;
	if (cqe->flags & IORING_CQE_F_MORE)
		c->notif = true;
	if (cqe->res == -EOPNOTSUPP && zerocopy) {
		fprintf(stderr, "SEND_ZC refused (%s): using IORING_OP_SEND\n",
			strerror(-cqe->res));
		zerocopy = 0;
		pump(c);
		return;
	}
	if (cqe->res < 0) {
		if (cqe->res != -EPIPE && cqe->res != -ECONNRESET)
			fprintf(stderr, "conn: send: %s\n", strerror(-cqe->res));
		drop_out(c);
		c->body_left = 0;
		c->done = true;
		maybe_close(c);
		return;
	}
	ch->off += cqe->res;
	if (ch->off == ch->len) {
		c->out = ch->next;
		if (!c->out)
			c->out_tail = NULL;
		if (c->notif)
			c->retired = ch;
		else
			free(ch);
	}
	pump(c);
}

static void on_close(struct conn *c, struct io_uring_cqe *cqe)
{
	if (cqe->res < 0)
		fprintf(stderr, "conn: close: %s\n", strerror(-cqe->res));
	drop_out(c);
	free(c->retired);
	free(c);
}

static void send_answer(struct answer *a)
{
	struct io_uring_sqe *sqe = sqe_get();

	a->op.kind = K_SIGN_WRITE;
	io_uring_prep_write(sqe, dev, &a->resp, signer_resp_len(&a->resp), 0);
	io_uring_sqe_set_data(sqe, &a->op);
}

/* Signature requests: answer each now, later (-d), or never (-s). */
static void on_sign_read(struct io_uring_cqe *cqe)
{
	size_t i, n;

	if (cqe->res < 0) {
		if (cqe->res != -EINTR && cqe->res != -EAGAIN) {
			fprintf(stderr, "signer: read: %s\n", strerror(-cqe->res));
			exit(1);
		}
		arm_sign_read();
		return;
	}
	n = cqe->res / sizeof(sign_req[0]);
	for (i = 0; i < n && !silent; i++) {
		struct answer *a = calloc(1, sizeof(*a));
		struct io_uring_sqe *sqe;

		if (!a) {
			perror("calloc");
			exit(1);
		}
		a->op.owner = a;
		signer_answer(&sign_req[i], &a->resp, 0);
		if (!delay_ms) {
			send_answer(a);
			continue;
		}
		a->op.kind = K_SIGN_DELAY;
		a->ts.tv_sec = delay_ms / 1000;
		a->ts.tv_nsec = (delay_ms % 1000) * 1000000L;
		sqe = sqe_get();
		io_uring_prep_timeout(sqe, &a->ts, 0, 0);
		io_uring_sqe_set_data(sqe, &a->op);
	}
	arm_sign_read();
}

static void on_cqe(struct io_uring_cqe *cqe)
{
	struct op *op = io_uring_cqe_get_data(cqe);
	struct answer *a;

	switch (op->kind) {
	case K_ACCEPT:
		on_accept(cqe);
		break;
	case K_RECV:
		on_recv(op->owner, cqe);
		break;
	case K_SEND:
		on_send(op->owner, cqe);
		break;
	case K_CANCEL:
		break;			/* the receive reports -ECANCELED */
	case K_CLOSE:
		on_close(op->owner, cqe);
		break;
	case K_SIGN_READ:
		on_sign_read(cqe);
		break;
	case K_SIGN_DELAY:
		send_answer(op->owner);
		break;
	case K_SIGN_WRITE:
		a = op->owner;
		/* ENOENT: that handshake is gone already (it timed out). */
		if (cqe->res < 0 && cqe->res != -ENOENT)
			fprintf(stderr, "signer: write: %s\n", strerror(-cqe->res));
		free(a);
		break;
	}
}

static void setup_ring(void)
{
	struct io_uring_params p = {
		.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
			 IORING_SETUP_CQSIZE,
		.cq_entries = RING_ENTRIES * 4,
	};
	int ret, i;

	ret = io_uring_queue_init_params(RING_ENTRIES, &ring, &p);
	if (ret) {
		fprintf(stderr, "io_uring_queue_init: %s\n", strerror(-ret));
		exit(1);
	}
	bufs = io_uring_setup_buf_ring(&ring, BUF_COUNT, BUF_GROUP, 0, &ret);
	if (!bufs) {
		fprintf(stderr, "io_uring_setup_buf_ring: %s\n", strerror(-ret));
		exit(1);
	}
	buf_mem = malloc((size_t)BUF_COUNT * BUF_SIZE);
	if (!buf_mem) {
		perror("malloc");
		exit(1);
	}
	for (i = 0; i < BUF_COUNT; i++)
		io_uring_buf_ring_add(bufs, buf_mem + (size_t)i * BUF_SIZE, BUF_SIZE,
				      i, io_uring_buf_ring_mask(BUF_COUNT), i);
	io_uring_buf_ring_advance(bufs, BUF_COUNT);
}

int main(int argc, char **argv)
{
	const char *ip = "127.0.0.1";
	int port = 8443, sndbuf = 0, opt;

	while ((opt = getopt(argc, argv, "p:a:m:b:d:sz")) != -1) {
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
		case 'd':
			delay_ms = atoi(optarg);
			break;
		case 's':
			silent = 1;
			break;
		case 'z':
			zerocopy = 1;
			break;
		default:
			goto usage;
		}
	}
	if (argc - optind != 2)
		goto usage;
	signal(SIGPIPE, SIG_IGN);

	/* A blocking fd on purpose: the ring must never wait on it. */
	dev = signer_open(argv[optind], argv[optind + 1], 0);
	listen_fd = signer_listen(ip, port, dev, sndbuf);
	setup_ring();
	arm_accept();
	arm_sign_read();
	fprintf(stderr, "hatls_uring: %s:%d, %s, scheme 0x%04x%s%s%s\n", ip, port,
		http_mode ? "http" : banner ? "banner" : "echo", signer_scheme(),
		zerocopy ? ", SEND_ZC" : "", silent ? ", silent signer" : "",
		delay_ms ? ", delayed signer" : "");

	for (;;) {
		struct io_uring_cqe *cqe;
		unsigned int head, seen = 0;
		int ret = io_uring_submit_and_wait(&ring, 1);

		if (ret < 0 && ret != -EINTR) {
			fprintf(stderr, "io_uring_submit_and_wait: %s\n", strerror(-ret));
			return 1;
		}
		io_uring_for_each_cqe(&ring, head, cqe) {
			on_cqe(cqe);
			seen++;
		}
		io_uring_cq_advance(&ring, seen);
	}

usage:
	fprintf(stderr, "usage: %s [-p port] [-a addr] [-m echo|http|banner] [-b sndbuf] [-d ms] [-s] [-z] cert.pem key.pem\n",
		argv[0]);
	return 2;
}
