// SPDX-License-Identifier: GPL-2.0
/*
 * The TLS 1.3 server handshake (RFC 8446), kept to what one certificate
 * needs: TLS_AES_128_GCM_SHA256, X25519, one certificate chain. There is no
 * HelloRetryRequest, no PSK or resumption, and no client certificates.
 *
 * It runs on the connection's work item, never in the application's calls,
 * and never waits: each step goes as far as it can and returns -EAGAIN when
 * it needs something that isn't there yet. Whatever brings it (TCP data,
 * the signer's answer, room in TCP's send buffer, a timeout) schedules the
 * work again, and the step picks up where it stopped.
 *
 *   WAIT_CH      read ClientHello, pick keys, ask the signer for the
 *                CertificateVerify signature
 *   WAIT_SIGN    wait for the signer (at most sign_timeout_ms)
 *   SEND_FLIGHT  queue ServerHello, (a compatibility ChangeCipherSpec),
 *                EncryptedExtensions, Certificate, CertificateVerify and
 *                Finished, as fast as TCP takes them
 *   WAIT_FIN     read and check the client's Finished
 *   OPEN         application data
 */
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <crypto/curve25519.h>
#include <crypto/utils.h>

#include "internal.h"

#define TLS13_VERSION			0x0304
#define SUITE_AES_128_GCM_SHA256	0x1301
#define GROUP_X25519			0x001d

#define EXT_SIGNATURE_ALGORITHMS	13
#define EXT_PRE_SHARED_KEY		41
#define EXT_SUPPORTED_VERSIONS		43
#define EXT_KEY_SHARE			51

/* A bounds-checked reader for the ClientHello. */
struct rd {
	const u8 *p;
	u32 n;
};

static bool rd_u8(struct rd *r, u8 *v)
{
	if (r->n < 1)
		return false;
	*v = r->p[0];
	r->p++;
	r->n--;
	return true;
}

static bool rd_u16(struct rd *r, u16 *v)
{
	if (r->n < 2)
		return false;
	*v = get_unaligned_be16(r->p);
	r->p += 2;
	r->n -= 2;
	return true;
}

static bool rd_sub(struct rd *r, u32 n, struct rd *sub)
{
	if (r->n < n)
		return false;
	sub->p = r->p;
	sub->n = n;
	r->p += n;
	r->n -= n;
	return true;
}

static bool rd_vec8(struct rd *r, struct rd *sub)
{
	u8 n;

	return rd_u8(r, &n) && rd_sub(r, n, sub);
}

static bool rd_vec16(struct rd *r, struct rd *sub)
{
	u16 n;

	return rd_u16(r, &n) && rd_sub(r, n, sub);
}

/* A non-empty list of 16-bit values: does it hold @want? */
static int rd_find16(struct rd *list, u16 want, bool *found)
{
	u16 v;

	if (!list->n || (list->n & 1))
		return -EINVAL;
	while (rd_u16(list, &v))
		if (v == want)
			*found = true;
	return 0;
}

struct client_hello {
	const u8 *session_id;
	u8 session_id_len;
	const u8 *x25519;		/* the client's X25519 key share */
	bool tls13;
	bool suite;
	bool sigalg;
	bool compression_ok;
	bool key_share;
	bool sigalgs;
};

static int parse_client_hello(struct hatls_ctx *ctx, const u8 *body, u32 len,
			      u16 scheme, struct client_hello *ch)
{
	struct rd r = { body, len }, v, exts;
	bool versions = false, psk = false;
	u16 legacy_version;

	/* legacy_version, random, legacy_session_id */
	if (!rd_u16(&r, &legacy_version) || !rd_sub(&r, 32, &v) ||
	    !rd_vec8(&r, &v) || v.n > 32)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);
	ch->session_id = v.p;
	ch->session_id_len = v.n;

	/* cipher_suites */
	if (!rd_vec16(&r, &v) ||
	    rd_find16(&v, SUITE_AES_128_GCM_SHA256, &ch->suite))
		return hatls_alert(ctx, ALERT_DECODE_ERROR);

	/* legacy_compression_methods: TLS 1.3 needs exactly { null } */
	if (!rd_vec8(&r, &v) || !v.n)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);
	ch->compression_ok = v.n == 1 && v.p[0] == 0;

	/* No extensions at all: an old client. */
	if (!r.n)
		return hatls_alert(ctx, ALERT_PROTOCOL_VERSION);
	if (!rd_vec16(&r, &exts) || r.n)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);

	while (exts.n) {
		struct rd e;
		u16 type;

		/* pre_shared_key must be the last extension (4.2.11). */
		if (psk)
			return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
		if (!rd_u16(&exts, &type) || !rd_vec16(&exts, &e))
			return hatls_alert(ctx, ALERT_DECODE_ERROR);

		switch (type) {
		case EXT_SUPPORTED_VERSIONS:
			if (versions)
				return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
			versions = true;
			if (!rd_vec8(&e, &v) || e.n ||
			    rd_find16(&v, TLS13_VERSION, &ch->tls13))
				return hatls_alert(ctx, ALERT_DECODE_ERROR);
			break;

		case EXT_KEY_SHARE:
			if (ch->key_share)
				return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
			ch->key_share = true;
			if (!rd_vec16(&e, &v) || e.n)
				return hatls_alert(ctx, ALERT_DECODE_ERROR);
			while (v.n) {
				struct rd key;
				u16 group;

				if (!rd_u16(&v, &group) || !rd_vec16(&v, &key) ||
				    !key.n)
					return hatls_alert(ctx, ALERT_DECODE_ERROR);
				if (group != GROUP_X25519 || ch->x25519)
					continue;
				if (key.n != CURVE25519_KEY_SIZE)
					return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
				ch->x25519 = key.p;
			}
			break;

		case EXT_SIGNATURE_ALGORITHMS:
			if (ch->sigalgs)
				return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
			ch->sigalgs = true;
			if (!rd_vec16(&e, &v) || e.n ||
			    rd_find16(&v, scheme, &ch->sigalg))
				return hatls_alert(ctx, ALERT_DECODE_ERROR);
			break;

		case EXT_PRE_SHARED_KEY:
			psk = true;
			break;
		}
	}

	if (!ch->tls13)
		return hatls_alert(ctx, ALERT_PROTOCOL_VERSION);
	if (!ch->compression_ok)
		return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
	if (!ch->key_share || !ch->sigalgs)
		return hatls_alert(ctx, ALERT_MISSING_EXTENSION);
	/* No X25519 share would need a HelloRetryRequest: not yet. */
	if (!ch->suite || !ch->sigalg || !ch->x25519)
		return hatls_alert(ctx, ALERT_HANDSHAKE_FAILURE);
	return 0;
}

/* Fails the handshake with internal_error, keeping @err for the caller. */
static int hs_internal(struct hatls_ctx *ctx, int err)
{
	ctx->alert = ALERT_INTERNAL_ERROR;
	ctx->send_alert = true;
	return err;
}

void hatls_hs_free(struct hatls_ctx *ctx)
{
	struct hatls_hs *hs = ctx->hs;

	if (!hs)
		return;
	if (ctx->cfg)
		hatls_sign_cancel(ctx->cfg, &hs->sign);
	kvfree(hs->flight);
	kvfree_sensitive(hs, sizeof(*hs));
	ctx->hs = NULL;
}

static int hs_start(struct hatls_ctx *ctx)
{
	struct hatls_hs *hs;

	if (ctx->hs)
		return 0;
	if (!ctx->rxbuf)
		ctx->rxbuf = kmalloc(HATLS_RXBUF, GFP_KERNEL);
	if (!ctx->txbuf)
		ctx->txbuf = kmalloc(HATLS_TXBUF, GFP_KERNEL);
	if (!ctx->rxbuf || !ctx->txbuf)
		return -ENOMEM;
	/* Pairs with the release in hatls_set_cert(). */
	if (!ctx->cfg || !smp_load_acquire(&ctx->cfg->cert_msg))
		return hs_internal(ctx, -ENOKEY);

	hs = kvzalloc(sizeof(*hs), GFP_KERNEL);
	if (!hs)
		return hs_internal(ctx, -ENOMEM);
	sha256_init(&hs->transcript);
	INIT_LIST_HEAD(&hs->sign.node);
	hs->sign.owner = ctx;
	ctx->hs = hs;
	return 0;
}

/*
 * Reads records until a whole handshake message is buffered at hs->msg.
 * A middlebox-compatibility ChangeCipherSpec (RFC 8446, D.4) is dropped.
 * Returns -EAGAIN while the message is still on its way.
 */
static int hs_read_msg(struct sock *sk, struct hatls_ctx *ctx, u8 *type, u32 *len)
{
	struct hatls_hs *hs = ctx->hs;

	for (;;) {
		u8 ct, *data;
		u32 n;
		int err;

		if (hs->msg_have >= 4) {
			u32 mlen = get_unaligned_be24(hs->msg + 1);

			if (mlen > HATLS_MAX_HS_MSG)
				return hatls_alert(ctx, ALERT_DECODE_ERROR);
			if (hs->msg_have >= 4 + mlen) {
				*type = hs->msg[0];
				*len = mlen;
				return 0;
			}
		}

		err = hatls_read_record(sk, ctx, &ct, &data, &n);
		if (err == 1)
			return -ECONNRESET;
		if (err)
			return err;

		switch (ct) {
		case TLS_CT_HANDSHAKE:
			if (!n)
				return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
			if (n > sizeof(hs->msg) - hs->msg_have)
				return hatls_alert(ctx, ALERT_DECODE_ERROR);
			memcpy(hs->msg + hs->msg_have, data, n);
			hs->msg_have += n;
			break;
		case TLS_CT_CCS:
			if (ctx->state == HATLS_WAIT_CH || n != 1 || data[0] != 1)
				return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
			break;
		case TLS_CT_ALERT:
			/* Even close_notify ends a handshake. */
			err = hatls_peer_alert(ctx, data, n);
			return err ?: -ECONNRESET;
		default:
			return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
		}
	}
}

static u32 build_server_hello(struct hatls_hs *hs, const u8 pub[CURVE25519_KEY_SIZE])
{
	u8 *p = hs->sh + 4;

	*p++ = 3;				/* legacy_version 0x0303 */
	*p++ = 3;
	get_random_bytes(p, 32);		/* random */
	p += 32;
	*p++ = hs->session_id_len;		/* legacy_session_id_echo */
	memcpy(p, hs->session_id, hs->session_id_len);
	p += hs->session_id_len;
	put_unaligned_be16(SUITE_AES_128_GCM_SHA256, p);
	p += 2;
	*p++ = 0;				/* legacy_compression_method */

	put_unaligned_be16(6 + 8 + CURVE25519_KEY_SIZE, p);
	p += 2;
	put_unaligned_be16(EXT_SUPPORTED_VERSIONS, p);
	put_unaligned_be16(2, p + 2);
	put_unaligned_be16(TLS13_VERSION, p + 4);
	p += 6;
	put_unaligned_be16(EXT_KEY_SHARE, p);
	put_unaligned_be16(4 + CURVE25519_KEY_SIZE, p + 2);
	put_unaligned_be16(GROUP_X25519, p + 4);
	put_unaligned_be16(CURVE25519_KEY_SIZE, p + 6);
	p += 8;
	memcpy(p, pub, CURVE25519_KEY_SIZE);
	p += CURVE25519_KEY_SIZE;

	hs->sh[0] = HS_SERVER_HELLO;
	put_unaligned_be24(p - hs->sh - 4, hs->sh + 1);
	return p - hs->sh;
}

static int hs_client_hello(struct sock *sk, struct hatls_ctx *ctx)
{
	static const u8 ee[] = { HS_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0 };
	u8 priv[CURVE25519_KEY_SIZE], pub[CURVE25519_KEY_SIZE];
	u8 shared[CURVE25519_KEY_SIZE];
	u8 zero[HATLS_HASH_LEN] = {}, early[HATLS_HASH_LEN];
	u8 derived[HATLS_HASH_LEN], h[HATLS_HASH_LEN];
	unsigned long timeout;
	struct client_hello ch = {};
	struct hatls_cfg *cfg;
	struct hatls_hs *hs;
	const u8 *cert;
	u32 len, cap;
	u8 type;
	int err;

	err = hs_start(ctx);
	if (err)
		return err;
	hs = ctx->hs;
	cfg = ctx->cfg;

	err = hs_read_msg(sk, ctx, &type, &len);
	if (err)
		return err;
	/* Nothing may follow ClientHello before the keys change. */
	if (type != HS_CLIENT_HELLO || hs->msg_have != 4 + len)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	err = parse_client_hello(ctx, hs->msg + 4, len, cfg->sig_scheme, &ch);
	if (err)
		return err;
	sha256_update(&hs->transcript, hs->msg, 4 + len);
	memcpy(hs->session_id, ch.session_id, ch.session_id_len);
	hs->session_id_len = ch.session_id_len;

	/* X25519 (RFC 7748). An all-zero shared secret is refused (7.4.2). */
	curve25519_generate_secret(priv);
	if (!curve25519_generate_public(pub, priv)) {
		err = hs_internal(ctx, -EINVAL);
		goto out;
	}
	if (!curve25519(shared, priv, ch.x25519)) {
		err = hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);
		goto out;
	}
	hs->msg_have = 0;

	hs->sh_len = build_server_hello(hs, pub);
	sha256_update(&hs->transcript, hs->sh, hs->sh_len);

	/* Key schedule (7.1) up to the handshake traffic secrets. */
	hatls_extract(zero, zero, early);
	hatls_expand_label(early, "derived", hatls_empty_hash, HATLS_HASH_LEN,
			   derived, HATLS_HASH_LEN);
	hatls_extract(derived, shared, hs->secret);
	hatls_transcript_hash(&hs->transcript, h);
	hatls_expand_label(hs->secret, "c hs traffic", h, HATLS_HASH_LEN,
			   hs->c_hs, HATLS_HASH_LEN);
	hatls_expand_label(hs->secret, "s hs traffic", h, HATLS_HASH_LEN,
			   hs->s_hs, HATLS_HASH_LEN);
	err = hatls_set_key(&ctx->rx, hs->c_hs);
	if (err) {
		err = hs_internal(ctx, err);
		goto out;
	}

	/* EncryptedExtensions (empty) and Certificate. */
	cert = smp_load_acquire(&cfg->cert_msg);	/* see hs_start() */
	cap = sizeof(ee) + cfg->cert_msg_len + 8 + HATLS_MAX_SIG + 4 + HATLS_HASH_LEN;
	hs->flight = kvmalloc(cap, GFP_KERNEL);
	if (!hs->flight) {
		err = hs_internal(ctx, -ENOMEM);
		goto out;
	}
	memcpy(hs->flight, ee, sizeof(ee));
	memcpy(hs->flight + sizeof(ee), cert, cfg->cert_msg_len);
	hs->flight_len = sizeof(ee) + cfg->cert_msg_len;
	sha256_update(&hs->transcript, hs->flight, hs->flight_len);

	/* CertificateVerify covers the transcript so far: ask the signer. */
	hatls_transcript_hash(&hs->transcript, hs->sign.hash);
	hs->sign.scheme = cfg->sig_scheme;
	timeout = msecs_to_jiffies(READ_ONCE(hatls_sign_timeout_ms));
	hs->sign.deadline = jiffies + timeout;
	err = hatls_sign_submit(cfg, &hs->sign);
	if (err) {
		err = hs_internal(ctx, err);
		goto out;
	}
	/* The answer schedules the work; this makes sure it runs anyway. */
	hatls_kick_later(ctx, timeout);
	ctx->state = HATLS_WAIT_SIGN;
out:
	memzero_explicit(priv, sizeof(priv));
	memzero_explicit(shared, sizeof(shared));
	memzero_explicit(early, sizeof(early));
	memzero_explicit(derived, sizeof(derived));
	return err;
}

/*
 * Once the signer has answered: CertificateVerify, Finished and the
 * application traffic secrets. Until then, -EAGAIN; after the deadline,
 * the handshake fails.
 */
static int hs_signed(struct sock *sk, struct hatls_ctx *ctx)
{
	struct hatls_hs *hs = ctx->hs;
	u8 zero[HATLS_HASH_LEN] = {}, derived[HATLS_HASH_LEN];
	u8 master[HATLS_HASH_LEN], fkey[HATLS_HASH_LEN], h[HATLS_HASH_LEN];
	u8 *msg, *p;
	int err;

	err = hatls_sign_result(ctx->cfg, &hs->sign);
	if (err == -EAGAIN) {
		long left = (long)(hs->sign.deadline - jiffies);

		if (left > 0) {
			hatls_kick_later(ctx, left);
			return -EAGAIN;
		}
		hatls_sign_cancel(ctx->cfg, &hs->sign);
		/* The answer may have come in just before the cancel. */
		err = hatls_sign_result(ctx->cfg, &hs->sign);
		if (err == -EAGAIN)
			err = -ETIMEDOUT;
	}
	if (err)
		return hs_internal(ctx, err);

	/* CertificateVerify */
	msg = hs->flight + hs->flight_len;
	p = msg;
	*p++ = HS_CERTIFICATE_VERIFY;
	put_unaligned_be24(4 + hs->sign.sig_len, p);
	p += 3;
	put_unaligned_be16(hs->sign.scheme, p);
	put_unaligned_be16(hs->sign.sig_len, p + 2);
	p += 4;
	memcpy(p, hs->sign.sig, hs->sign.sig_len);
	p += hs->sign.sig_len;
	sha256_update(&hs->transcript, msg, p - msg);

	/* Finished: HMAC of the transcript under the server finished_key. */
	hatls_transcript_hash(&hs->transcript, h);
	hatls_expand_label(hs->s_hs, "finished", NULL, 0, fkey, HATLS_HASH_LEN);
	msg = p;
	*p++ = HS_FINISHED;
	put_unaligned_be24(HATLS_HASH_LEN, p);
	p += 3;
	hatls_hmac(fkey, h, HATLS_HASH_LEN, NULL, 0, p);
	p += HATLS_HASH_LEN;
	sha256_update(&hs->transcript, msg, p - msg);
	hs->flight_len = p - hs->flight;

	/* Application traffic secrets, and the Finished the client owes us. */
	hatls_transcript_hash(&hs->transcript, h);
	hatls_expand_label(hs->secret, "derived", hatls_empty_hash, HATLS_HASH_LEN,
			   derived, HATLS_HASH_LEN);
	hatls_extract(derived, zero, master);
	hatls_expand_label(master, "c ap traffic", h, HATLS_HASH_LEN, hs->c_ap,
			   HATLS_HASH_LEN);
	hatls_expand_label(master, "s ap traffic", h, HATLS_HASH_LEN, hs->s_ap,
			   HATLS_HASH_LEN);
	hatls_expand_label(hs->c_hs, "finished", NULL, 0, fkey, HATLS_HASH_LEN);
	hatls_hmac(fkey, h, HATLS_HASH_LEN, NULL, 0, hs->client_fin);
	memzero_explicit(fkey, sizeof(fkey));
	memzero_explicit(derived, sizeof(derived));
	memzero_explicit(master, sizeof(master));

	hs->stage = FLIGHT_SERVER_HELLO;
	hs->flight_off = 0;
	ctx->state = HATLS_SEND_FLIGHT;
	return 0;
}

/* Queues the next part of the server's flight. -ENOBUFS: the queue is full. */
static int hs_flight_step(struct hatls_ctx *ctx, struct hatls_hs *hs)
{
	static const u8 ccs = 1;
	u32 n;
	int err;

	switch (hs->stage) {
	case FLIGHT_SERVER_HELLO:
		err = hatls_tx_record(ctx, TLS_CT_HANDSHAKE, hs->sh, hs->sh_len);
		if (!err)
			hs->stage = hs->session_id_len ? FLIGHT_CCS : FLIGHT_KEYS;
		return err;
	case FLIGHT_CCS:
		err = hatls_tx_record(ctx, TLS_CT_CCS, &ccs, 1);
		if (!err)
			hs->stage = FLIGHT_KEYS;
		return err;
	case FLIGHT_KEYS:
		err = hatls_set_key(&ctx->tx, hs->s_hs);
		if (err)
			return hs_internal(ctx, err);
		hs->stage = FLIGHT_ENCRYPTED;
		return 0;
	case FLIGHT_ENCRYPTED:
		n = min_t(u32, hs->flight_len - hs->flight_off, HATLS_MAX_PLAIN);
		if (!n) {
			/* What we send from now on is application data. */
			err = hatls_set_key(&ctx->tx, hs->s_ap);
			if (err)
				return hs_internal(ctx, err);
			hs->stage = FLIGHT_DONE;
			return 0;
		}
		err = hatls_tx_record(ctx, TLS_CT_HANDSHAKE,
				      hs->flight + hs->flight_off, n);
		if (!err)
			hs->flight_off += n;
		return err;
	case FLIGHT_DONE:
		break;
	}
	return 0;
}

/*
 * Queues ServerHello, maybe ChangeCipherSpec, then EncryptedExtensions ..
 * Finished as handshake records, as fast as TCP takes them. A flight that
 * doesn't fit (a long certificate chain) goes on when TCP has room again.
 */
static int hs_send_flight(struct sock *sk, struct hatls_ctx *ctx)
{
	struct hatls_hs *hs = ctx->hs;
	int err = 0;

	mutex_lock(&ctx->tx_lock);
	/* Records queued last time go first. */
	if (ctx->tx_off != ctx->tx_end)
		err = hatls_tx_flush(sk, ctx, MSG_MORE);
	while (!err && hs->stage != FLIGHT_DONE) {
		err = hs_flight_step(ctx, hs);
		/* Full: let TCP take what is queued, then go on. */
		if (err == -ENOBUFS)
			err = hatls_tx_flush(sk, ctx, MSG_MORE);
	}
	if (!err) {
		err = hatls_tx_flush(sk, ctx, 0);
		/* The flight is queued: sk_write_space() pushes the rest. */
		if (err == -EAGAIN)
			err = 0;
	}
	WRITE_ONCE(ctx->tx_pending, ctx->tx_end != ctx->tx_off);
	mutex_unlock(&ctx->tx_lock);
	if (err)
		return err;
	ctx->state = HATLS_WAIT_FIN;
	return 0;
}

static int hs_client_finished(struct sock *sk, struct hatls_ctx *ctx)
{
	struct hatls_hs *hs = ctx->hs;
	u32 len;
	u8 type;
	int err;

	err = hs_read_msg(sk, ctx, &type, &len);
	if (err)
		return err;
	if (type != HS_FINISHED || hs->msg_have != 4 + len)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	if (len != HATLS_HASH_LEN)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);
	if (crypto_memneq(hs->msg + 4, hs->client_fin, HATLS_HASH_LEN))
		return hatls_alert(ctx, ALERT_DECRYPT_ERROR);

	err = hatls_set_key(&ctx->rx, hs->c_ap);
	if (err)
		return hs_internal(ctx, err);
	hatls_hs_free(ctx);
	/* The keys are in place before anyone sees OPEN without the lock. */
	smp_store_release(&ctx->state, HATLS_OPEN);
	return 0;
}

static void hs_fail(struct sock *sk, struct hatls_ctx *ctx, int err)
{
	if (ctx->send_alert) {
		mutex_lock(&ctx->tx_lock);
		hatls_tx_alert(sk, ctx, ctx->alert);
		mutex_unlock(&ctx->tx_lock);
		ctx->send_alert = false;
	}
	pr_debug("hatls: handshake failed: %d, alert %u\n", err, ctx->alert);
	hatls_hs_free(ctx);
	WRITE_ONCE(ctx->err, err);
	/* Pairs with the acquire in hatls_wait_open() and hatls_poll(). */
	smp_store_release(&ctx->state, HATLS_BROKEN);
}

/*
 * Runs the handshake as far as it can go without waiting: for bytes from
 * the client, for the signer, or for room in TCP. Whichever of those comes
 * next schedules the work, which calls this again. Called with hs_lock.
 */
void hatls_handshake(struct sock *sk, struct hatls_ctx *ctx)
{
	int err;

	/* The tail of the flight, if TCP was full. */
	if (READ_ONCE(ctx->tx_pending) && ctx->state == HATLS_WAIT_FIN) {
		mutex_lock(&ctx->tx_lock);
		err = hatls_tx_push(sk, ctx, 0);
		mutex_unlock(&ctx->tx_lock);
		if (err && err != -EAGAIN) {
			hs_fail(sk, ctx, err);
			return;
		}
	}

	do {
		switch (ctx->state) {
		case HATLS_WAIT_CH:
			err = hs_client_hello(sk, ctx);
			break;
		case HATLS_WAIT_SIGN:
			err = hs_signed(sk, ctx);
			break;
		case HATLS_SEND_FLIGHT:
			err = hs_send_flight(sk, ctx);
			break;
		case HATLS_WAIT_FIN:
			err = hs_client_finished(sk, ctx);
			break;
		default:
			return;
		}
	} while (!err);

	if (err != -EAGAIN)
		hs_fail(sk, ctx, err);
}

/*
 * A post-handshake message on an open connection: KeyUpdate (4.6.3) is the
 * only one a client may send here. Called with rx_lock held.
 */
int hatls_key_update(struct sock *sk, struct hatls_ctx *ctx, const u8 *msg, u32 len)
{
	u8 next[HATLS_HASH_LEN];
	int err;

	if (len < 4 || msg[0] != HS_KEY_UPDATE)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	if (get_unaligned_be24(msg + 1) != 1)
		return hatls_alert(ctx, ALERT_DECODE_ERROR);
	/* KeyUpdate changes keys, so it must end its record. */
	if (len != 5)
		return hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
	if (msg[4] > 1)
		return hatls_alert(ctx, ALERT_ILLEGAL_PARAMETER);

	hatls_expand_label(ctx->rx.secret, "traffic upd", NULL, 0, next,
			   HATLS_HASH_LEN);
	err = hatls_set_key(&ctx->rx, next);
	memzero_explicit(next, sizeof(next));
	if (err || !msg[4])
		return err;

	/*
	 * update_requested: our own KeyUpdate goes out before our next
	 * application data, now if TCP has room, else from sk_write_space().
	 */
	mutex_lock(&ctx->tx_lock);
	if (!ctx->tx_closed) {
		ctx->tx_key_update = true;
		err = hatls_tx_push(sk, ctx, 0);
		if (err == -EAGAIN)
			err = 0;
	}
	mutex_unlock(&ctx->tx_lock);
	return err;
}

/*
 * Queues the KeyUpdate the peer asked for (update_not_requested) and moves
 * our sending keys on. Called with tx_lock held and the queue empty.
 */
int hatls_tx_key_update(struct hatls_ctx *ctx)
{
	static const u8 msg[] = { HS_KEY_UPDATE, 0, 0, 1, 0 };
	u8 next[HATLS_HASH_LEN];
	int err;

	err = hatls_tx_record(ctx, TLS_CT_HANDSHAKE, msg, sizeof(msg));
	if (err)
		return err;
	ctx->tx_key_update = false;
	hatls_expand_label(ctx->tx.secret, "traffic upd", NULL, 0, next,
			   HATLS_HASH_LEN);
	err = hatls_set_key(&ctx->tx, next);
	memzero_explicit(next, sizeof(next));
	return err;
}
