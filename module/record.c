// SPDX-License-Identifier: GPL-2.0
/*
 * The TLS 1.3 record layer (RFC 8446, section 5) with AES-128-GCM.
 *
 * Records go through TCP's own recvmsg/sendmsg. Reads ask TCP for exactly
 * the bytes of one record (its 5-byte header, then its body), so haTls never
 * takes bytes off the socket that it cannot account for. Every record is
 * decrypted or encrypted in place in a per-socket buffer.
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
 * Encrypts the @plen bytes at txbuf + 5 as one record of content @type.
 * Returns the size of the finished record.
 */
static int hatls_seal(struct hatls_ctx *ctx, u32 plen, u8 type)
{
	u8 *rec = ctx->txbuf;
	u32 inner = plen + 1;
	int err;

	rec[0] = TLS_CT_APPDATA;
	rec[1] = 3;
	rec[2] = 3;
	put_unaligned_be16(inner + HATLS_TAG_LEN, rec + 3);
	rec[HATLS_REC_HDR + plen] = type;
	err = hatls_crypt(&ctx->tx, rec, inner, true);
	if (err)
		return err;
	return HATLS_REC_HDR + inner + HATLS_TAG_LEN;
}

/* Hands the rest of the pending record in txbuf to TCP. */
int hatls_flush(struct sock *sk, struct hatls_ctx *ctx, int flags)
{
	while (ctx->tx_off < ctx->tx_end) {
		struct kvec iov = {
			.iov_base = ctx->txbuf + ctx->tx_off,
			.iov_len = ctx->tx_end - ctx->tx_off,
		};
		struct msghdr msg = { .msg_flags = flags };
		int n;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, iov.iov_len);
		n = tcp_prot.sendmsg(sk, &msg, iov.iov_len);
		if (n < 0)
			return n;
		ctx->tx_off += n;
	}
	ctx->tx_off = 0;
	ctx->tx_end = 0;
	return 0;
}

/*
 * Sends @len bytes of content @type, split into records of at most 2^14
 * bytes: plaintext before the first key is installed, encrypted after.
 * Waits until TCP has taken every record.
 */
int hatls_send_record(struct sock *sk, struct hatls_ctx *ctx, u8 type,
		      const u8 *data, u32 len, int flags)
{
	int err;

	if (!ctx->txbuf)
		return -ENOMEM;
	err = hatls_flush(sk, ctx, flags & ~MSG_MORE);
	if (err)
		return err;

	do {
		u32 n = min_t(u32, len, HATLS_MAX_PLAIN);
		int rlen;

		memcpy(ctx->txbuf + HATLS_REC_HDR, data, n);
		if (ctx->tx.on) {
			rlen = hatls_seal(ctx, n, type);
			if (rlen < 0)
				return rlen;
		} else {
			ctx->txbuf[0] = type;
			ctx->txbuf[1] = 3;
			ctx->txbuf[2] = 3;
			put_unaligned_be16(n, ctx->txbuf + 3);
			rlen = HATLS_REC_HDR + n;
		}
		ctx->tx_off = 0;
		ctx->tx_end = rlen;
		data += n;
		len -= n;
		err = hatls_flush(sk, ctx, len ? flags | MSG_MORE : flags);
	} while (!err && len);
	return err;
}

/* Encrypts @len bytes from @from as application data records. */
int hatls_send_data(struct sock *sk, struct hatls_ctx *ctx,
		    struct iov_iter *from, size_t len, int flags, size_t *sent)
{
	int err = 0;

	while (!err && *sent < len) {
		u32 n = min_t(size_t, len - *sent, HATLS_MAX_PLAIN);
		int rlen;

		if (copy_from_iter(ctx->txbuf + HATLS_REC_HDR, n, from) != n)
			return -EFAULT;
		rlen = hatls_seal(ctx, n, TLS_CT_APPDATA);
		if (rlen < 0)
			return rlen;
		ctx->tx_off = 0;
		ctx->tx_end = rlen;
		*sent += n;
		err = hatls_flush(sk, ctx, *sent < len ? flags | MSG_MORE : flags);
	}
	return err;
}

int hatls_send_alert(struct sock *sk, struct hatls_ctx *ctx, u8 alert, int flags)
{
	u8 msg[2] = { alert == ALERT_CLOSE_NOTIFY ? 1 : 2, alert };

	return hatls_send_record(sk, ctx, TLS_CT_ALERT, msg, sizeof(msg),
				 flags | MSG_NOSIGNAL);
}

/*
 * Reads one whole record into rxbuf. Returns 0 with the record in place,
 * 1 on a clean end of stream (between records), or a negative error.
 * -EAGAIN and signals leave the partial record buffered for the next call.
 */
static int hatls_fill(struct sock *sk, struct hatls_ctx *ctx, int flags)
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
			if (ctx->rx_have == need)
				return 0;
		}

		iov.iov_base = ctx->rxbuf + ctx->rx_have;
		iov.iov_len = need - ctx->rx_have;
		iov_iter_kvec(&msg.msg_iter, ITER_DEST, &iov, 1, iov.iov_len);
		n = tcp_prot.recvmsg(sk, &msg, iov.iov_len, flags & MSG_DONTWAIT,
				     &addr_len);
		if (n < 0)
			return n;
		if (n == 0)
			return ctx->rx_have ? -ECONNRESET : 1;
		ctx->rx_have += n;
	}
}

/*
 * Reads the next record and returns its content type and payload, which
 * stays valid in rxbuf until the next read. Returns 1 at end of stream.
 */
int hatls_read_record(struct sock *sk, struct hatls_ctx *ctx, int flags,
		      u8 *type, u8 **data, u32 *len)
{
	u8 *rec = ctx->rxbuf;
	u32 rlen, n;
	int err;

	err = hatls_fill(sk, ctx, flags);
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
	if (data[1] == 90)	/* user_canceled: a close_notify follows */
		return 0;
	pr_debug("hatls: peer sent alert %u\n", data[1]);
	return -ECONNRESET;
}
