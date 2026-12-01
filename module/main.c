// SPDX-License-Identifier: GPL-2.0
/*
 * haTls: TLS 1.3 in the kernel, handshake included.
 *
 * This file is the socket side. The module registers the "hatls" TCP ULP
 * (upper layer protocol, the hook kTLS uses). Attaching it to a socket swaps
 * the socket's struct proto and struct proto_ops for copies of TCP's whose
 * recvmsg, sendmsg, poll, shutdown and close go through haTls first.
 *
 * Attached to a listener, the ULP's clone() hands every new connection its
 * own context before the connection's first byte is read, so the kernel
 * owns the byte stream from the ClientHello on.
 */
#include <linux/module.h>
#include <linux/net.h>
#include <linux/poll.h>
#include <linux/splice.h>
#include <net/inet_common.h>
#include <net/tcp.h>

#include "internal.h"

/* Copies of TCP's, filled in once at module load. */
static struct proto hatls_prot __ro_after_init;
static struct proto_ops hatls_ops __ro_after_init;

static struct hatls_ctx *hatls_ctx_alloc(gfp_t gfp)
{
	struct hatls_ctx *ctx = kzalloc(sizeof(*ctx), gfp);

	if (!ctx)
		return NULL;
	mutex_init(&ctx->hs_lock);
	mutex_init(&ctx->rx_lock);
	mutex_init(&ctx->tx_lock);
	return ctx;
}

static void hatls_ctx_free(struct hatls_ctx *ctx)
{
	hatls_hs_free(ctx);
	hatls_dir_free(&ctx->rx);
	hatls_dir_free(&ctx->tx);
	kfree_sensitive(ctx->rxbuf);
	kfree_sensitive(ctx->txbuf);
	hatls_cfg_put(ctx->cfg);
	kfree_rcu(ctx, rcu);
}

/* Fails an open connection: sends the pending alert, keeps the error. */
static int hatls_fail(struct sock *sk, struct hatls_ctx *ctx, int err)
{
	if (err == -EAGAIN || err == -ERESTARTSYS || err == -EINTR)
		return err;
	if (ctx->send_alert) {
		mutex_lock(&ctx->tx_lock);
		if (!ctx->tx_closed)
			hatls_send_alert(sk, ctx, ctx->alert, MSG_DONTWAIT);
		ctx->tx_closed = true;
		ctx->send_alert = false;
		mutex_unlock(&ctx->tx_lock);
	}
	WRITE_ONCE(ctx->err, err);
	return err;
}

/* Reads one record on an open connection and acts on it. */
static int hatls_rx_record(struct sock *sk, struct hatls_ctx *ctx, int flags)
{
	u8 type, *data;
	u32 len;
	int err;

	err = hatls_read_record(sk, ctx, flags, &type, &data, &len);
	if (err == 1) {
		/* TCP FIN without close_notify: report it as end of file. */
		WRITE_ONCE(ctx->rx_closed, true);
		return 0;
	}
	if (err)
		return hatls_fail(sk, ctx, err);

	switch (type) {
	case TLS_CT_APPDATA:
		ctx->pt_off = data - ctx->rxbuf;
		WRITE_ONCE(ctx->pt_len, len);
		return 0;
	case TLS_CT_ALERT:
		err = hatls_peer_alert(ctx, data, len);
		break;
	case TLS_CT_HANDSHAKE:
		err = hatls_key_update(sk, ctx, data, len);
		break;
	default:
		err = hatls_alert(ctx, ALERT_UNEXPECTED_MESSAGE);
		break;
	}
	return err ? hatls_fail(sk, ctx, err) : 0;
}

static int hatls_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			 int flags, int *addr_len)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);
	size_t copied = 0;
	int err;

	if (!ctx)
		return -ENOMEM;
	if (flags & MSG_ERRQUEUE)
		return tcp_prot.recvmsg(sk, msg, len, flags, addr_len);
	if (flags & (MSG_OOB | MSG_PEEK))
		return -EOPNOTSUPP;

	err = hatls_handshake(sk, ctx, flags);
	if (err)
		return err;

	mutex_lock(&ctx->rx_lock);
	while (copied < len) {
		if (ctx->pt_len) {
			size_t n = min_t(size_t, ctx->pt_len, len - copied);

			if (copy_to_iter(ctx->rxbuf + ctx->pt_off, n,
					 &msg->msg_iter) != n) {
				err = -EFAULT;
				break;
			}
			ctx->pt_off += n;
			WRITE_ONCE(ctx->pt_len, ctx->pt_len - n);
			copied += n;
			continue;
		}
		if (ctx->rx_closed)
			break;
		err = READ_ONCE(ctx->err);
		if (err)
			break;
		if (copied && !(flags & MSG_WAITALL))
			break;
		err = hatls_rx_record(sk, ctx, flags);
		if (err)
			break;
	}
	mutex_unlock(&ctx->rx_lock);
	return copied ? copied : err;
}

static int hatls_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);
	int flags = msg->msg_flags;
	size_t sent = 0;
	int err;

	if (!ctx)
		return -ENOMEM;
	if (flags & MSG_OOB)
		return -EOPNOTSUPP;

	err = hatls_handshake(sk, ctx, flags);
	if (err)
		return err;

	/*
	 * Records always go out whole, so this waits for TCP buffer space
	 * even on a non-blocking socket.
	 */
	flags &= MSG_NOSIGNAL | MSG_MORE;
	mutex_lock(&ctx->tx_lock);
	err = READ_ONCE(ctx->err);
	if (!err && ctx->tx_closed)
		err = -EPIPE;
	if (!err)
		err = hatls_flush(sk, ctx, flags);
	if (!err)
		err = hatls_send_data(sk, ctx, &msg->msg_iter, len, flags, &sent);
	mutex_unlock(&ctx->tx_lock);
	return sent ? sent : err;
}

/* Sends close_notify once; best effort, it never blocks. */
static void hatls_close_notify(struct sock *sk, struct hatls_ctx *ctx)
{
	/* Pairs with the release when the handshake ends. */
	if (smp_load_acquire(&ctx->state) != HATLS_OPEN)
		return;
	mutex_lock(&ctx->tx_lock);
	if (!ctx->tx_closed && !READ_ONCE(ctx->err) &&
	    !hatls_flush(sk, ctx, MSG_DONTWAIT | MSG_NOSIGNAL))
		hatls_send_alert(sk, ctx, ALERT_CLOSE_NOTIFY, MSG_DONTWAIT);
	ctx->tx_closed = true;
	mutex_unlock(&ctx->tx_lock);
}

static void hatls_close(struct sock *sk, long timeout)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (ctx)
		hatls_close_notify(sk, ctx);

	/* Back to plain TCP for the rest of the socket's life. */
	WRITE_ONCE(sk->sk_prot, &tcp_prot);
	if (ctx) {
		RCU_INIT_POINTER(inet_csk(sk)->icsk_ulp_data, NULL);
		hatls_ctx_free(ctx);
	}
	tcp_prot.close(sk, timeout);
}

static int hatls_setsockopt(struct sock *sk, int level, int optname,
			    sockptr_t optval, unsigned int optlen)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);
	struct hatls_cfg *cfg;
	int fd, err = 0;

	if (level != SOL_HATLS)
		return tcp_prot.setsockopt(sk, level, optname, optval, optlen);
	if (!ctx)
		return -ENOMEM;
	if (optname != HATLS_CONFIG)
		return -ENOPROTOOPT;
	if (optlen < sizeof(fd))
		return -EINVAL;
	if (copy_from_sockptr(&fd, optval, sizeof(fd)))
		return -EFAULT;

	cfg = hatls_cfg_from_fd(fd);
	if (IS_ERR(cfg))
		return PTR_ERR(cfg);

	mutex_lock(&ctx->hs_lock);
	if (ctx->cfg)
		err = -EBUSY;
	else if (ctx->hs || (ctx->state != HATLS_LISTENER &&
			     ctx->state != HATLS_WAIT_CH))
		err = -EISCONN;
	else
		WRITE_ONCE(ctx->cfg, cfg);
	mutex_unlock(&ctx->hs_lock);
	if (err)
		hatls_cfg_put(cfg);
	return err;
}

static int hatls_getsockopt(struct sock *sk, int level, int optname,
			    char __user *optval, int __user *optlen)
{
	if (level == SOL_HATLS)
		return -ENOPROTOOPT;
	/* It would map ciphertext pages straight to user space. */
	if (level == SOL_TCP && optname == TCP_ZEROCOPY_RECEIVE)
		return -EOPNOTSUPP;
	return tcp_prot.getsockopt(sk, level, optname, optval, optlen);
}

/* Readable when plaintext is buffered, not only when TCP has bytes. */
static __poll_t hatls_poll(struct file *file, struct socket *sock,
			   struct poll_table_struct *wait)
{
	struct sock *sk = sock->sk;
	struct hatls_ctx *ctx = hatls_ctx(sk);
	__poll_t mask = tcp_poll(file, sock, wait);

	if (ctx && READ_ONCE(ctx->state) != HATLS_LISTENER &&
	    (READ_ONCE(ctx->pt_len) || READ_ONCE(ctx->rx_closed) ||
	     READ_ONCE(ctx->err)))
		mask |= EPOLLIN | EPOLLRDNORM;
	return mask;
}

static int hatls_shutdown(struct socket *sock, int how)
{
	struct hatls_ctx *ctx = hatls_ctx(sock->sk);

	if (ctx && (how == SHUT_WR || how == SHUT_RDWR))
		hatls_close_notify(sock->sk, ctx);
	return inet_shutdown(sock, how);
}

/* splice() from the socket reads plaintext through recvmsg. */
static ssize_t hatls_splice_read(struct socket *sock, loff_t *ppos,
				 struct pipe_inode_info *pipe, size_t len,
				 unsigned int flags)
{
	return copy_splice_read(sock->file, ppos, pipe, len, flags);
}

/* In-kernel readers of the raw TCP stream would see ciphertext. */
static int hatls_no_read_sock(struct sock *sk, read_descriptor_t *desc,
			      sk_read_actor_t recv_actor)
{
	return -EOPNOTSUPP;
}

static int hatls_no_read_skb(struct sock *sk, skb_read_actor_t recv_actor)
{
	return -EOPNOTSUPP;
}

static int hatls_no_sendmsg_locked(struct sock *sk, struct msghdr *msg,
				   size_t size)
{
	return -EOPNOTSUPP;
}

/* setsockopt(TCP_ULP, "hatls"): on a listener, or a fresh connection. */
static int hatls_ulp_init(struct sock *sk)
{
	struct hatls_ctx *ctx;
	bool listener;

	if (!sk->sk_socket)
		return -EINVAL;
	if (sk->sk_family != AF_INET)
		return -EAFNOSUPPORT;
	if (READ_ONCE(sk->sk_prot) != &tcp_prot ||
	    READ_ONCE(sk->sk_socket->ops) != &inet_stream_ops)
		return -EOPNOTSUPP;

	switch (sk->sk_state) {
	case TCP_CLOSE:
	case TCP_LISTEN:
		listener = true;
		break;
	case TCP_ESTABLISHED:
		listener = false;
		break;
	default:
		return -ENOTCONN;
	}

	ctx = hatls_ctx_alloc(GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	ctx->state = listener ? HATLS_LISTENER : HATLS_WAIT_CH;
	rcu_assign_pointer(inet_csk(sk)->icsk_ulp_data, ctx);
	WRITE_ONCE(sk->sk_prot, &hatls_prot);
	WRITE_ONCE(sk->sk_socket->ops, &hatls_ops);
	return 0;
}

/* A listener just created @newsk: give it a context of its own. */
static void hatls_ulp_clone(const struct request_sock *req, struct sock *newsk,
			    const gfp_t priority)
{
	struct inet_connection_sock *icsk = inet_csk(newsk);
	struct hatls_ctx *parent, *ctx;
	struct hatls_cfg *cfg;

	/* tcp_cleanup_ulp() drops one module reference per socket. */
	__module_get(THIS_MODULE);
	/*
	 * The child came from TCP's slab through our copy of tcp_prot; free it
	 * as tcp_prot so nothing points into this module after it unloads.
	 */
	newsk->sk_prot_creator = &tcp_prot;

	rcu_read_lock();
	parent = rcu_dereference(icsk->icsk_ulp_data);
	RCU_INIT_POINTER(icsk->icsk_ulp_data, NULL);
	ctx = hatls_ctx_alloc(priority);
	if (ctx) {
		cfg = parent ? READ_ONCE(parent->cfg) : NULL;
		if (cfg && hatls_cfg_tryget(cfg))
			ctx->cfg = cfg;
		ctx->state = HATLS_WAIT_CH;
		rcu_assign_pointer(icsk->icsk_ulp_data, ctx);
	}
	rcu_read_unlock();
}

/* The socket is being destroyed; close() already ran if it had a file. */
static void hatls_ulp_release(struct sock *sk)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (READ_ONCE(sk->sk_prot) == &hatls_prot)
		WRITE_ONCE(sk->sk_prot, &tcp_prot);
	if (!ctx)
		return;
	RCU_INIT_POINTER(inet_csk(sk)->icsk_ulp_data, NULL);
	hatls_ctx_free(ctx);
}

static struct tcp_ulp_ops hatls_ulp_ops = {
	.name		= HATLS_ULP_NAME,
	.owner		= THIS_MODULE,
	.init		= hatls_ulp_init,
	.release	= hatls_ulp_release,
	.clone		= hatls_ulp_clone,
};

static int __init hatls_init(void)
{
	int err;

	err = hatls_selftest();
	if (err)
		return err;

	hatls_prot = tcp_prot;
	hatls_prot.close = hatls_close;
	hatls_prot.recvmsg = hatls_recvmsg;
	hatls_prot.sendmsg = hatls_sendmsg;
	hatls_prot.setsockopt = hatls_setsockopt;
	hatls_prot.getsockopt = hatls_getsockopt;

	hatls_ops = inet_stream_ops;
	hatls_ops.poll = hatls_poll;
	hatls_ops.shutdown = hatls_shutdown;
	hatls_ops.splice_read = hatls_splice_read;
	hatls_ops.mmap = sock_no_mmap;
	hatls_ops.read_sock = hatls_no_read_sock;
	hatls_ops.read_skb = hatls_no_read_skb;
	hatls_ops.sendmsg_locked = hatls_no_sendmsg_locked;

	err = hatls_dev_init();
	if (err)
		return err;
	err = tcp_register_ulp(&hatls_ulp_ops);
	if (err) {
		hatls_dev_exit();
		return err;
	}
	pr_info("hatls: ready, abi %d\n", HATLS_ABI_VERSION);
	return 0;
}

static void __exit hatls_exit(void)
{
	tcp_unregister_ulp(&hatls_ulp_ops);
	hatls_dev_exit();
	rcu_barrier();		/* hatls_cfg_free_rcu() lives in this module */
	pr_info("hatls: unloaded\n");
}

module_init(hatls_init);
module_exit(hatls_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("haTls: TLS 1.3 with the handshake in the kernel");
MODULE_ALIAS_TCP_ULP(HATLS_ULP_NAME);
