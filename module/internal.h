/* SPDX-License-Identifier: GPL-2.0 */
/*
 * haTls internals: shared by the socket layer (main.c), /dev/hatls (dev.c),
 * the record layer (record.c), the handshake (handshake.c) and the key
 * schedule (keys.c).
 */
#ifndef HATLS_INTERNAL_H
#define HATLS_INTERNAL_H

#include <linux/completion.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <crypto/aead.h>
#include <crypto/sha2.h>
#include <net/inet_connection_sock.h>
#include <net/sock.h>

#include <hatls.h>

#define HATLS_REC_HDR		5
#define HATLS_MAX_PLAIN		16384			/* 2^14 */
#define HATLS_MAX_CIPHER	(HATLS_MAX_PLAIN + 256)
#define HATLS_TAG_LEN		16
#define HATLS_KEY_LEN		16			/* AES-128-GCM */
#define HATLS_IV_LEN		12
#define HATLS_HASH_LEN		SHA256_DIGEST_SIZE
#define HATLS_MAX_HS_MSG	16384			/* largest handshake message */
#define HATLS_RXBUF		(HATLS_REC_HDR + HATLS_MAX_CIPHER)
#define HATLS_TXBUF		(HATLS_REC_HDR + HATLS_MAX_PLAIN + 1 + HATLS_TAG_LEN)
#define HATLS_SIGN_TIMEOUT	(10 * HZ)

enum {
	TLS_CT_CCS = 20,
	TLS_CT_ALERT = 21,
	TLS_CT_HANDSHAKE = 22,
	TLS_CT_APPDATA = 23,
};

enum {
	HS_CLIENT_HELLO = 1,
	HS_SERVER_HELLO = 2,
	HS_ENCRYPTED_EXTENSIONS = 8,
	HS_CERTIFICATE = 11,
	HS_CERTIFICATE_VERIFY = 15,
	HS_FINISHED = 20,
	HS_KEY_UPDATE = 24,
};

enum {
	ALERT_CLOSE_NOTIFY = 0,
	ALERT_UNEXPECTED_MESSAGE = 10,
	ALERT_BAD_RECORD_MAC = 20,
	ALERT_RECORD_OVERFLOW = 22,
	ALERT_HANDSHAKE_FAILURE = 40,
	ALERT_ILLEGAL_PARAMETER = 47,
	ALERT_DECODE_ERROR = 50,
	ALERT_DECRYPT_ERROR = 51,
	ALERT_PROTOCOL_VERSION = 70,
	ALERT_INTERNAL_ERROR = 80,
	ALERT_MISSING_EXTENSION = 109,
};

/* One open /dev/hatls: the certificate and the queue to its signer. */
struct hatls_cfg {
	refcount_t ref;
	struct rcu_head rcu;

	struct mutex lock;		/* serializes HATLS_IOC_SET_CERT */
	u8 *cert_msg;			/* Certificate message, header included */
	u32 cert_msg_len;
	u16 sig_scheme;

	spinlock_t sign_lock;		/* the lists and signer_gone */
	struct list_head pending;	/* not read by the signer yet */
	struct list_head inflight;	/* read, waiting for the answer */
	wait_queue_head_t signer_wq;
	u64 next_id;
	bool signer_gone;
};

/* A signature request, embedded in the handshake state. */
struct hatls_sign {
	struct list_head node;
	struct completion done;
	u64 id;
	u16 scheme;
	int err;
	u8 hash[HATLS_HASH_LEN];
	u16 sig_len;
	u8 sig[HATLS_MAX_SIG];
};

/* One direction of the record layer. */
struct hatls_dir {
	struct crypto_aead *aead;
	struct aead_request *req;
	u8 secret[HATLS_HASH_LEN];	/* current traffic secret */
	u8 iv[HATLS_IV_LEN];
	u64 seq;
	bool on;			/* records are encrypted */
};

/* Lives only while the handshake runs. */
struct hatls_hs {
	struct sha256_state transcript;
	u8 secret[HATLS_HASH_LEN];	/* handshake secret */
	u8 c_hs[HATLS_HASH_LEN];	/* client handshake traffic secret */
	u8 s_hs[HATLS_HASH_LEN];	/* server handshake traffic secret */
	u8 c_ap[HATLS_HASH_LEN];	/* client application traffic secret */
	u8 s_ap[HATLS_HASH_LEN];	/* server application traffic secret */
	u8 client_fin[HATLS_HASH_LEN];	/* the Finished we expect */
	u8 session_id[32];
	u8 session_id_len;
	u8 *flight;			/* EncryptedExtensions..Finished */
	u32 flight_len;
	u8 sh[128];			/* ServerHello */
	u32 sh_len;
	struct hatls_sign sign;
	u32 msg_have;			/* bytes in msg */
	u8 msg[HATLS_MAX_HS_MSG + 4];	/* handshake message reassembly */
};

enum hatls_state {
	HATLS_LISTENER,		/* listening socket: hands its config to children */
	HATLS_WAIT_CH,		/* waiting for ClientHello */
	HATLS_WAIT_SIGN,	/* waiting for the signer */
	HATLS_WAIT_FIN,		/* waiting for the client's Finished */
	HATLS_OPEN,		/* handshake done, plaintext flows */
	HATLS_BROKEN,		/* failed; ctx->err says why */
};

struct hatls_ctx {
	struct rcu_head rcu;
	struct hatls_cfg *cfg;
	enum hatls_state state;
	int err;			/* sticky error once broken */
	u8 alert;			/* alert to send when failing */
	bool send_alert;

	struct mutex hs_lock;		/* runs the handshake */
	struct mutex rx_lock;		/* rx side once open */
	struct mutex tx_lock;		/* tx side once open */

	struct hatls_hs *hs;

	struct hatls_dir rx;
	u8 *rxbuf;
	u32 rx_have;			/* bytes of the record being read */
	u32 pt_off;			/* undelivered plaintext in rxbuf */
	u32 pt_len;
	bool rx_closed;			/* close_notify or FIN seen */

	struct hatls_dir tx;
	u8 *txbuf;
	u32 tx_off;			/* encrypted bytes TCP hasn't taken */
	u32 tx_end;
	bool tx_closed;			/* close_notify sent */
};

static inline struct hatls_ctx *hatls_ctx(const struct sock *sk)
{
	/* The data path owns the socket; RCU only matters to clone(). */
	return (__force struct hatls_ctx *)inet_csk(sk)->icsk_ulp_data;
}

/* dev.c */
int hatls_dev_init(void);
void hatls_dev_exit(void);
struct hatls_cfg *hatls_cfg_from_fd(int fd);
bool hatls_cfg_tryget(struct hatls_cfg *cfg);
void hatls_cfg_put(struct hatls_cfg *cfg);
int hatls_sign_submit(struct hatls_cfg *cfg, struct hatls_sign *s);
int hatls_sign_wait(struct hatls_cfg *cfg, struct hatls_sign *s);
void hatls_sign_cancel(struct hatls_cfg *cfg, struct hatls_sign *s);

/* keys.c */
void hatls_hmac(const u8 *key, const u8 *a, u32 alen, const u8 *b, u32 blen,
		u8 out[HATLS_HASH_LEN]);
void hatls_extract(const u8 salt[HATLS_HASH_LEN], const u8 ikm[HATLS_HASH_LEN],
		   u8 out[HATLS_HASH_LEN]);
void hatls_expand_label(const u8 secret[HATLS_HASH_LEN], const char *label,
			const u8 *context, u8 context_len, u8 *out, u8 out_len);
void hatls_transcript_hash(const struct sha256_state *t, u8 out[HATLS_HASH_LEN]);
int hatls_selftest(void);
extern const u8 hatls_empty_hash[HATLS_HASH_LEN];

/* record.c */
int hatls_alert(struct hatls_ctx *ctx, u8 alert);
int hatls_set_key(struct hatls_dir *d, const u8 secret[HATLS_HASH_LEN]);
void hatls_dir_free(struct hatls_dir *d);
int hatls_flush(struct sock *sk, struct hatls_ctx *ctx, int flags);
int hatls_send_record(struct sock *sk, struct hatls_ctx *ctx, u8 type,
		      const u8 *data, u32 len, int flags);
int hatls_send_data(struct sock *sk, struct hatls_ctx *ctx,
		    struct iov_iter *from, size_t len, int flags, size_t *sent);
int hatls_send_alert(struct sock *sk, struct hatls_ctx *ctx, u8 alert, int flags);
int hatls_read_record(struct sock *sk, struct hatls_ctx *ctx, int flags,
		      u8 *type, u8 **data, u32 *len);
int hatls_peer_alert(struct hatls_ctx *ctx, const u8 *data, u32 len);

/* handshake.c */
int hatls_handshake(struct sock *sk, struct hatls_ctx *ctx, int flags);
int hatls_key_update(struct sock *sk, struct hatls_ctx *ctx, const u8 *msg, u32 len);
void hatls_hs_free(struct hatls_ctx *ctx);

#endif /* HATLS_INTERNAL_H */
