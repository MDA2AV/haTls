/* SPDX-License-Identifier: GPL-2.0 */
/*
 * haTls internals: shared by the socket layer (main.c), /dev/hatls (dev.c),
 * the record layer (record.c), the handshake (handshake.c) and the key
 * schedule (keys.c).
 */
#ifndef HATLS_INTERNAL_H
#define HATLS_INTERNAL_H

#include <linux/atomic.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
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
/* A sealed record with a full 2^14 bytes of content. */
#define HATLS_MAX_RECORD	(HATLS_REC_HDR + HATLS_MAX_PLAIN + 1 + HATLS_TAG_LEN)
/*
 * The TX queue holds one full record plus room for the small records that
 * may have to go out behind it: ServerHello and ChangeCipherSpec ahead of
 * the first handshake record, a KeyUpdate, an alert.
 */
#define HATLS_TXBUF		(HATLS_MAX_RECORD + 256)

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
	ALERT_USER_CANCELED = 90,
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

	spinlock_t sign_lock;		/* the lists, signer_gone, every sign */
	struct list_head pending;	/* not read by the signer yet */
	struct list_head inflight;	/* read, waiting for the answer */
	wait_queue_head_t signer_wq;
	u64 next_id;
	bool signer_gone;
};

enum hatls_sign_state {
	HATLS_SIGN_IDLE,		/* not asked, or taken back */
	HATLS_SIGN_QUEUED,		/* on pending or inflight */
	HATLS_SIGN_DONE,		/* answered: err and sig are set */
};

struct hatls_ctx;

/*
 * A signature request, embedded in the handshake state. Its fields after
 * @owner belong to sign_lock while it is queued.
 */
struct hatls_sign {
	struct list_head node;
	struct hatls_ctx *owner;	/* its work runs when the answer comes */
	unsigned long deadline;		/* jiffies */
	enum hatls_sign_state state;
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

/* How far the server's first flight has been queued. */
enum hatls_flight {
	FLIGHT_SERVER_HELLO,
	FLIGHT_CCS,			/* middlebox compatibility, RFC 8446 D.4 */
	FLIGHT_KEYS,			/* switch to the handshake keys */
	FLIGHT_ENCRYPTED,		/* EncryptedExtensions .. Finished */
	FLIGHT_DONE,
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
	enum hatls_flight stage;
	u8 *flight;			/* EncryptedExtensions..Finished */
	u32 flight_len;
	u32 flight_off;			/* bytes of it already queued */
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
	HATLS_SEND_FLIGHT,	/* queueing ServerHello .. Finished */
	HATLS_WAIT_FIN,		/* waiting for the client's Finished */
	HATLS_OPEN,		/* handshake done, plaintext flows */
	HATLS_BROKEN,		/* failed; ctx->err says why */
};

struct hatls_ctx {
	struct rcu_head rcu;
	struct sock *sk;
	struct hatls_cfg *cfg;
	enum hatls_state state;
	int err;			/* sticky error once broken */
	u8 alert;			/* alert to send when failing */
	bool send_alert;

	/*
	 * The kernel's side of the connection: it runs the handshake and
	 * pushes queued records when TCP has room, with no help from the
	 * application. TCP's callbacks and the signer schedule it.
	 */
	struct delayed_work work;
	bool started;			/* callbacks installed */
	bool dead;			/* closing: nothing may schedule work */
	void (*saved_data_ready)(struct sock *sk);
	void (*saved_write_space)(struct sock *sk);
	void (*saved_state_change)(struct sock *sk);

	/* None of the three is ever held while waiting for the network. */
	struct mutex hs_lock;		/* the handshake */
	struct mutex rx_lock;		/* rx side once open */
	struct mutex tx_lock;		/* the tx queue */

	struct hatls_hs *hs;

	struct hatls_dir rx;
	u8 *rxbuf;
	u32 rx_have;			/* bytes of the record being read */
	u32 rx_need;			/* bytes TCP must still bring for it */
	u32 pt_off;			/* undelivered plaintext in rxbuf */
	u32 pt_len;
	bool rx_closed;			/* close_notify or FIN seen */

	struct hatls_dir tx;
	u8 *txbuf;			/* sealed records TCP hasn't taken */
	u32 tx_off;
	u32 tx_end;
	bool tx_pending;		/* records queued, or a KeyUpdate owed */
	atomic_t tx_waiters;		/* send() calls sleeping for TCP room */
	bool tx_key_update;		/* the peer asked for our KeyUpdate */
	bool tx_closed;			/* close_notify or a fatal alert queued */
};

static inline struct hatls_ctx *hatls_ctx(const struct sock *sk)
{
	/* The data path owns the socket; RCU only matters to clone(). */
	return (__force struct hatls_ctx *)inet_csk(sk)->icsk_ulp_data;
}

/* main.c */
extern unsigned int hatls_sign_timeout_ms;
void hatls_kick(struct hatls_ctx *ctx);
void hatls_kick_later(struct hatls_ctx *ctx, unsigned long delay);

/* dev.c */
int hatls_dev_init(void);
void hatls_dev_exit(void);
struct hatls_cfg *hatls_cfg_from_fd(int fd);
bool hatls_cfg_tryget(struct hatls_cfg *cfg);
void hatls_cfg_put(struct hatls_cfg *cfg);
int hatls_sign_submit(struct hatls_cfg *cfg, struct hatls_sign *s);
int hatls_sign_result(struct hatls_cfg *cfg, struct hatls_sign *s);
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
int hatls_tx_record(struct hatls_ctx *ctx, u8 type, const u8 *data, u32 len);
int hatls_tx_data(struct hatls_ctx *ctx, struct iov_iter *from, u32 len);
int hatls_tx_flush(struct sock *sk, struct hatls_ctx *ctx, int flags);
int hatls_tx_push(struct sock *sk, struct hatls_ctx *ctx, int flags);
void hatls_tx_alert(struct sock *sk, struct hatls_ctx *ctx, u8 alert);
int hatls_read_record(struct sock *sk, struct hatls_ctx *ctx,
		      u8 *type, u8 **data, u32 *len);
bool hatls_rx_ready(const struct sock *sk, const struct hatls_ctx *ctx);
int hatls_peer_alert(struct hatls_ctx *ctx, const u8 *data, u32 len);

/* handshake.c */
void hatls_handshake(struct sock *sk, struct hatls_ctx *ctx);
int hatls_key_update(struct sock *sk, struct hatls_ctx *ctx, const u8 *msg, u32 len);
int hatls_tx_key_update(struct hatls_ctx *ctx);
void hatls_hs_free(struct hatls_ctx *ctx);

#endif /* HATLS_INTERNAL_H */
