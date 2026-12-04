// SPDX-License-Identifier: GPL-2.0
/*
 * The TLS 1.3 record layer (RFC 8446, section 5) with AES-128-GCM.
 *
 * Records go through TCP's own recvmsg/sendmsg, and never wait there:
 *
 * - Reads ask TCP for exactly the bytes of one record (its 5-byte header,
 *   then its body), so haTls never takes bytes off the socket that it can't
 *   account for. A record that has only partly arrived stays in rxbuf, and
 *   TCP's low-water mark is set to what is still missing, so TCP wakes
 *   readers (and the handshake) once the whole record is there.
 *
 * - Writes seal records into a small queue and hand it to TCP. What TCP
 *   has no room for stays queued; TCP calls sk_write_space() when it has,
 *   and the connection's work item pushes the rest.
 */
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <linux/unaligned.h>
#include <net/tcp.h>

#include "internal.h"

/* Marks the connection for failure with @alert; returns -EPROTO. */
int hatls_alert(struct hatls_ctx *ctx, u8 alert)
{
	ctx->alert = alert;
	ctx->send_alert = true;
	return -EPROTO;
}

void hatls_dir_free(struct hatls_dir *d)
{
	aead_request_free(d->req);
	crypto_free_aead(d->aead);
	memzero_explicit(d, sizeof(*d));
}

/* Installs the traffic keys derived from @secret (RFC 8446, 7.3). */
int hatls_set_key(struct hatls_dir *d, const u8 secret[HATLS_HASH_LEN])
{
	u8 key[HATLS_KEY_LEN];
	int err;

	if (!d->aead) {
		struct crypto_aead *aead = crypto_alloc_aead("gcm(aes)", 0, 0);

		if (IS_ERR(aead))
			return PTR_ERR(aead);
		d->aead = aead;
		err = crypto_aead_setauthsize(aead, HATLS_TAG_LEN);
		if (err)
			return err;
		d->req = aead_request_alloc(aead, GFP_KERNEL);
		if (!d->req)
			return -ENOMEM;
	}

	if (secret != d->secret)
		memcpy(d->secret, secret, HATLS_HASH_LEN);
	hatls_expand_label(d->secret, "key", NULL, 0, key, sizeof(key));
	hatls_expand_label(d->secret, "iv", NULL, 0, d->iv, sizeof(d->iv));
	err = crypto_aead_setkey(d->aead, key, sizeof(key));
	memzero_explicit(key, sizeof(key));
	if (err)
		return err;
	d->seq = 0;
	d->on = true;
	return 0;
}

/*
 * Seals or opens the record at @rec in place. The 5-byte header is the
 * additional data. @len is the inner plaintext length when sealing (the
 * buffer has room for the tag after it), or the body length when opening.
 */
static int hatls_crypt(struct hatls_dir *d, u8 *rec, u32 len, bool seal)
{
	DECLARE_CRYPTO_WAIT(wait);
	struct scatterlist sg;
	u8 nonce[HATLS_IV_LEN];
	int i, err;

	/* The per-record nonce: the IV XOR the 64-bit sequence number. */
	memcpy(nonce, d->iv, sizeof(nonce));
	for (i = 0; i < 8; i++)
		nonce[HATLS_IV_LEN - 1 - i] ^= (u8)(d->seq >> (8 * i));

	sg_init_one(&sg, rec, HATLS_REC_HDR + len + (seal ? HATLS_TAG_LEN : 0));
	aead_request_set_tfm(d->req, d->aead);
	aead_request_set_callback(d->req, CRYPTO_TFM_REQ_MAY_SLEEP |
				  CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &wait);
	aead_request_set_ad(d->req, HATLS_REC_HDR);
	aead_request_set_crypt(d->req, &sg, &sg, len, nonce);
	err = crypto_wait_req(seal ? crypto_aead_encrypt(d->req) :
			      crypto_aead_decrypt(d->req), &wait);
	memzero_explicit(nonce, sizeof(nonce));
	if (!err)
		d->seq++;
	return err;
}

/*
 * Is there room behind the queued records for one more record with @len
 * bytes of content? Moves the queued bytes to the front if that helps.
 */
static bool hatls_tx_room(struct hatls_ctx *ctx, u32 len)
{
	u32 need = HATLS_REC_HDR + len + 1 + HATLS_TAG_LEN;
	u32 queued = ctx->tx_end - ctx->tx_off;

	if (HATLS_TXBUF - ctx->tx_end >= need)
		return true;
	if (HATLS_TXBUF - queued < need)
		return false;
	memmove(ctx->txbuf, ctx->txbuf + ctx->tx_off, queued);
	ctx->tx_off = 0;
	ctx->tx_end = queued;
	return true;
}

/*
 * Queues one record of content @type with @len bytes from @data, or from
 * @from when @data is NULL: plaintext before the first key is installed,
 * sealed after. The caller made sure there is room.
 */
static int hatls_tx_put(struct hatls_ctx *ctx, u8 type, const u8 *data,
			struct iov_iter *from, u32 len)
{
	u8 *rec = ctx->txbuf + ctx->tx_end;
	u32 inner = len + 1;
	int err;

	if (data)
		memcpy(rec + HATLS_REC_HDR, data, len);
	else if (copy_from_iter(rec + HATLS_REC_HDR, len, from) != len)
		return -EFAULT;

	rec[1] = 3;
	rec[2] = 3;
	if (!ctx->tx.on) {
		rec[0] = type;
		put_unaligned_be16(len, rec + 3);
		ctx->tx_end += HATLS_REC_HDR + len;
	} else {
		rec[0] = TLS_CT_APPDATA;
		put_unaligned_be16(inner + HATLS_TAG_LEN, rec + 3);
		rec[HATLS_REC_HDR + len] = type;
		err = hatls_crypt(&ctx->tx, rec, inner, true);
		if (err)
			return err;
		ctx->tx_end += HATLS_REC_HDR + inner + HATLS_TAG_LEN;
	}
	/*
	 * Set before TCP can run out of room for it, so sk_write_space()
	 * always finds it: see hatls_write_space().
	 */
	WRITE_ONCE(ctx->tx_pending, true);
	return 0;
}

/* Queues a handshake, alert or ChangeCipherSpec record; -ENOBUFS if full. */
int hatls_tx_record(struct hatls_ctx *ctx, u8 type, const u8 *data, u32 len)
{
	if (!ctx->txbuf)
		return -ENOMEM;
	if (!hatls_tx_room(ctx, len))
		return -ENOBUFS;
	return hatls_tx_put(ctx, type, data, NULL, len);
}

/* Queues one application data record of @len bytes from @from. */
int hatls_tx_data(struct hatls_ctx *ctx, struct iov_iter *from, u32 len)
{
	if (!hatls_tx_room(ctx, len))
		return -ENOBUFS;
	return hatls_tx_put(ctx, TLS_CT_APPDATA, NULL, from, len);
}

/*
 * Hands the queued records to TCP without waiting for room. Returns 0 once
 * the queue is empty, or -EAGAIN when TCP is full: it then calls
 * sk_write_space() as soon as it has room again.
 */
int hatls_tx_flush(struct sock *sk, struct hatls_ctx *ctx, int flags)
{
	while (ctx->tx_off < ctx->tx_end) {
		struct kvec iov = {
			.iov_base = ctx->txbuf + ctx->tx_off,
			.iov_len = ctx->tx_end - ctx->tx_off,
		};
		struct msghdr msg = {
			.msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL | (flags & MSG_MORE),
		};
		int n;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, iov.iov_len);
		n = tcp_prot.sendmsg(sk, &msg, iov.iov_len);
		if (n < 0)
			return n;
		if (!n)
			return -EAGAIN;
		ctx->tx_off += n;
	}
	ctx->tx_off = 0;
	ctx->tx_end = 0;
	return 0;
}

/*
 * Pushes the queued records, then a KeyUpdate the peer asked for (it must
 * go out before our next application data). Called with tx_lock held.
 */
int hatls_tx_push(struct sock *sk, struct hatls_ctx *ctx, int flags)
{
	int err = hatls_tx_flush(sk, ctx, flags);

	if (!err && ctx->tx_key_update && !ctx->tx_closed) {
		err = hatls_tx_key_update(ctx);
		if (!err)
			err = hatls_tx_flush(sk, ctx, flags);
	}
	WRITE_ONCE(ctx->tx_pending, ctx->tx_end != ctx->tx_off ||
		   (ctx->tx_key_update && !ctx->tx_closed));
	return err;
}

/*
 * Queues the last record of the connection, a fatal alert or close_notify,
 * behind what is already queued, and pushes it all without waiting.
 * Called with tx_lock held.
 */
void hatls_tx_alert(struct sock *sk, struct hatls_ctx *ctx, u8 alert)
{
	u8 msg[2] = { alert == ALERT_CLOSE_NOTIFY ? 1 : 2, alert };

	if (ctx->tx_closed || !ctx->txbuf)
		return;
	ctx->tx_closed = true;
	if (hatls_tx_record(ctx, TLS_CT_ALERT, msg, sizeof(msg)) == -ENOBUFS &&
	    !hatls_tx_flush(sk, ctx, 0))
		hatls_tx_record(ctx, TLS_CT_ALERT, msg, sizeof(msg));
	hatls_tx_flush(sk, ctx, 0);
	WRITE_ONCE(ctx->tx_pending, ctx->tx_end != ctx->tx_off);
}

/*
 * The bytes TCP must still bring for the record being read. TCP calls
 * sk_data_ready() only once it has queued sk_rcvlowat bytes, so setting it
 * here means nobody is woken for each segment of a 16 KB record. Capped
 * like tcp_set_rcvlowat() caps it: TCP must be able to hold that much.
 */
static void hatls_set_need(struct sock *sk, struct hatls_ctx *ctx, u32 need)
{
	need = clamp_t(u32, need, 1, READ_ONCE(sk->sk_rcvbuf) >> 1);
	WRITE_ONCE(ctx->rx_need, need);
	WRITE_ONCE(sk->sk_rcvlowat, need);
}

/*
 * Reads one whole record into rxbuf without waiting. Returns 0 with the
 * record in place, 1 on a clean end of stream (between records), -EAGAIN
 * while TCP hasn't brought all of it (what did come stays in rxbuf), or an
 * error.
 */
static int hatls_fill(struct sock *sk, struct hatls_ctx *ctx)
{
	for (;;) {
		u32 need = HATLS_REC_HDR;
		struct msghdr msg = {};
		struct kvec iov;
		int n, addr_len = 0;

		if (ctx->rx_have >= HATLS_REC_HDR) {
			u8 type = ctx->rxbuf[0];
			u32 len = get_unaligned_be16(ctx->rxbuf + 3);

			/* Not TLS at all (plain HTTP, say): don't wait for a body. */
			if (type < TLS_CT_CCS || type > TLS_CT_APPDATA ||
			    ctx->rxbuf[1] != 3)
				return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
			if (len > HATLS_MAX_CIPHER)
				return hatls_alert(ctx, ALERT_RECORD_OVERFLOW);
			need += len;
			if (ctx->rx_have == need) {
				hatls_set_need(sk, ctx, HATLS_REC_HDR);
				return 0;
			}
		}

		iov.iov_base = ctx->rxbuf + ctx->rx_have;
		iov.iov_len = need - ctx->rx_have;
		iov_iter_kvec(&msg.msg_iter, ITER_DEST, &iov, 1, iov.iov_len);
		n = tcp_prot.recvmsg(sk, &msg, iov.iov_len, MSG_DONTWAIT, &addr_len);
		if (n == -EAGAIN)
			hatls_set_need(sk, ctx, need - ctx->rx_have);
		if (n < 0)
			return n;
		if (n == 0)
			return ctx->rx_have ? -ECONNRESET : 1;
		ctx->rx_have += n;
	}
}

/*
 * Reads the next record and returns its content type and payload, which
 * stays valid in rxbuf until the next read. Returns 1 at end of stream and
 * -EAGAIN while the record is still on its way.
 */
int hatls_read_record(struct sock *sk, struct hatls_ctx *ctx,
		      u8 *type, u8 **data, u32 *len)
{
	u8 *rec = ctx->rxbuf;
	u32 rlen, n;
	int err;

	err = hatls_fill(sk, ctx);
	if (err)
		return err;
	ctx->rx_have = 0;

	*type = rec[0];
	*data = rec + HATLS_REC_HDR;
	rlen = get_unaligned_be16(rec + 3);

	/* ChangeCipherSpec is never encrypted; the handshake decides. */
	if (rec[0] == TLS_CT_CCS) {
		*len = rlen;
		return 0;
	}

	if (!ctx->rx.on || rec[0] == TLS_CT_ALERT) {
		/*
		 * Plaintext: the ClientHello, or an alert from a peer that
		 * never got as far as the keys.
		 */
		if ((rec[0] != TLS_CT_HANDSHAKE && rec[0] != TLS_CT_ALERT) ||
		    (ctx->rx.on && rec[0] == TLS_CT_HANDSHAKE))
			return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
		if (rlen > HATLS_MAX_PLAIN)
			return hatls_alert(ctx, ALERT_RECORD_OVERFLOW);
		*len = rlen;
		return 0;
	}

	if (rec[0] != TLS_CT_APPDATA)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	if (rlen <= HATLS_TAG_LEN)
		return hatls_alert(ctx, ALERT_BAD_RECORD_MAC);

	err = hatls_crypt(&ctx->rx, rec, rlen, false);
	if (err == -EBADMSG)
		return hatls_alert(ctx, ALERT_BAD_RECORD_MAC);
	if (err)
		return err;

	/* TLSInnerPlaintext: content, the real type, then zero padding. */
	n = rlen - HATLS_TAG_LEN;
	while (n && !rec[HATLS_REC_HDR + n - 1])
		n--;
	if (!n)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	*type = rec[HATLS_REC_HDR + n - 1];
	*len = n - 1;
	if (*len > HATLS_MAX_PLAIN)
		return hatls_alert(ctx, ALERT_RECORD_OVERFLOW);
	if (*type == TLS_CT_CCS)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	return 0;
}

/*
 * Would recv() find something now: plaintext, a whole record, the end of
 * the stream or an error? Lockless, for poll() and for waiting readers.
 */
bool hatls_rx_ready(const struct sock *sk, const struct hatls_ctx *ctx)
{
	return READ_ONCE(ctx->pt_len) || READ_ONCE(ctx->rx_closed) ||
	       READ_ONCE(ctx->err) || READ_ONCE(sk->sk_err) ||
	       (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) ||
	       tcp_epollin_ready(sk, READ_ONCE(ctx->rx_need));
}

/*
 * An alert from the peer. close_notify marks the end of its data and
 * returns 0; user_canceled is ignored; anything else is fatal.
 */
int hatls_peer_alert(struct hatls_ctx *ctx, const u8 *data, u32 len)
{
	if (len != 2)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);
	if (data[1] == ALERT_CLOSE_NOTIFY) {
		WRITE_ONCE(ctx->rx_closed, true);
		return 0;
	}
	if (data[1] == ALERT_USER_CANCELED)	/* a close_notify follows */
		return 0;
	pr_debug("hatls: peer sent alert %u\n", data[1]);
	return -ECONNRESET;
}
