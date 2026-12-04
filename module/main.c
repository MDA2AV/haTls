// SPDX-License-Identifier: GPL-2.0
/*
 * haTls: TLS 1.3 in the kernel, handshake included.
 *
 * This file is the socket side. The module registers the "hatls" TCP ULP
 * (upper layer protocol, the hook kTLS uses). Attaching it to a socket swaps
 * the socket's struct proto and struct proto_ops for copies of TCP's whose
 * accept, recvmsg, sendmsg, poll, shutdown and close go through haTls first.
 *
 * Attached to a listener, the ULP's clone() hands every new connection its
 * own context before the connection's first byte is read, so the kernel
 * owns the byte stream from the ClientHello on. When accept() hands the
 * connection out, haTls takes over its TCP callbacks (data ready, write
 * space, state change) and runs the handshake on a work item. Nothing an
 * application calls ever blocks on the handshake or on the signer: a
 * blocking socket sleeps until there is plaintext, a non-blocking one gets
 * -EAGAIN, and poll(), epoll and io_uring see the socket become readable
 * when there is plaintext to read.
 */
#include <linux/module.h>
#include <linux/net.h>
#include <linux/poll.h>
#include <linux/sched/signal.h>
#include <linux/splice.h>
#include <net/inet_common.h>
#include <net/tcp.h>

#include "internal.h"

unsigned int hatls_sign_timeout_ms = 10000;
module_param_named(sign_timeout_ms, hatls_sign_timeout_ms, uint, 0644);
MODULE_PARM_DESC(sign_timeout_ms,
		 "How long a handshake waits for the signer, in ms (default 10000)");

static struct workqueue_struct *hatls_wq;

/* Copies of TCP's, filled in once at module load. */
static struct proto hatls_prot __ro_after_init;
static struct proto_ops hatls_ops __ro_after_init;

static void hatls_work(struct work_struct *work);

static struct hatls_ctx *hatls_ctx_alloc(struct sock *sk, gfp_t gfp)
{
	struct hatls_ctx *ctx = kzalloc(sizeof(*ctx), gfp);

	if (!ctx)
		return NULL;
	ctx->sk = sk;
	ctx->rx_need = HATLS_REC_HDR;
	INIT_DELAYED_WORK(&ctx->work, hatls_work);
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

/* Runs the connection's work as soon as possible. Any context. */
void hatls_kick(struct hatls_ctx *ctx)
{
	mod_delayed_work(hatls_wq, &ctx->work, 0);
}

/* Runs it after @delay, unless it is already scheduled. Any context. */
void hatls_kick_later(struct hatls_ctx *ctx, unsigned long delay)
{
	queue_delayed_work(hatls_wq, &ctx->work, delay);
}

/*
 * Tells everyone waiting on the socket to look again: blocked recv() and
 * send(), poll(), epoll and io_uring.
 */
static void hatls_wake(struct sock *sk)
{
	struct socket_wq *wq;

	rcu_read_lock();
	wq = rcu_dereference(sk->sk_wq);
	if (skwq_has_sleeper(wq))
		wake_up_interruptible_poll(&wq->wait, EPOLLIN | EPOLLRDNORM |
					   EPOLLOUT | EPOLLWRNORM);
	rcu_read_unlock();
}

/*
 * TCP's callbacks while haTls owns the connection. They run in softirq
 * context with the socket spinlock held, so they only schedule the work
 * or pass the event on.
 */

/* TCP has bytes. During the handshake they are the kernel's to read. */
static void hatls_data_ready(struct sock *sk)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (READ_ONCE(ctx->state) < HATLS_OPEN)
		hatls_kick(ctx);
	else
		ctx->saved_data_ready(sk);
}

/*
 * TCP has room again: push what is queued, then wake writers. A writer
 * that is already waiting pushes it itself, along with its next record:
 * if the work took the room first, the writer would find TCP full again
 * and the connection would idle until the peer's delayed ACK.
 */
static void hatls_write_space(struct sock *sk)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (READ_ONCE(ctx->tx_pending) && !atomic_read(&ctx->tx_waiters))
		hatls_kick(ctx);
	if (READ_ONCE(ctx->state) >= HATLS_OPEN)
		ctx->saved_write_space(sk);
}

/* A FIN or a reset during the handshake ends it. */
static void hatls_state_change(struct sock *sk)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (READ_ONCE(ctx->state) < HATLS_OPEN)
		hatls_kick(ctx);
	ctx->saved_state_change(sk);
}

/*
 * The connection is the kernel's from here: take over its TCP callbacks and
 * start the handshake. accept() calls it, or HATLS_CONFIG on a connection
 * that was already established.
 */
static void hatls_start(struct sock *sk, struct hatls_ctx *ctx)
{
	lock_sock(sk);
	if (ctx->started || ctx->state != HATLS_WAIT_CH) {
		release_sock(sk);
		return;
	}
	write_lock_bh(&sk->sk_callback_lock);
	ctx->saved_data_ready = sk->sk_data_ready;
	ctx->saved_write_space = sk->sk_write_space;
	ctx->saved_state_change = sk->sk_state_change;
	sk->sk_data_ready = hatls_data_ready;
	sk->sk_write_space = hatls_write_space;
	sk->sk_state_change = hatls_state_change;
	write_unlock_bh(&sk->sk_callback_lock);
	WRITE_ONCE(ctx->started, true);
	release_sock(sk);
	/* The ClientHello may be waiting in TCP already. */
	hatls_kick(ctx);
}

/* Gives TCP its callbacks back and waits until the work can't run again. */
static void hatls_stop(struct sock *sk, struct hatls_ctx *ctx)
{
	if (!READ_ONCE(ctx->started))
		return;
	/*
	 * TCP calls the callbacks with the socket spinlock held, or from the
	 * backlog of whoever owns the socket: with the socket locked, none
	 * runs while they are swapped back, and none runs afterwards.
	 */
	lock_sock(sk);
	write_lock_bh(&sk->sk_callback_lock);
	sk->sk_data_ready = ctx->saved_data_ready;
	sk->sk_write_space = ctx->saved_write_space;
	sk->sk_state_change = ctx->saved_state_change;
	write_unlock_bh(&sk->sk_callback_lock);
	WRITE_ONCE(ctx->dead, true);
	release_sock(sk);

	/*
	 * The signer schedules the work under sign_lock and looks at dead
	 * first. Once we have been through that lock, it can't any more.
	 */
	if (ctx->cfg) {
		spin_lock(&ctx->cfg->sign_lock);
		spin_unlock(&ctx->cfg->sign_lock);
	}
	cancel_delayed_work_sync(&ctx->work);
}

/*
 * The kernel's side of a connection: the handshake, and records TCP had
 * no room for. TCP's callbacks, the signer and accept() schedule it.
 */
static void hatls_work(struct work_struct *work)
{
	struct hatls_ctx *ctx = container_of(to_delayed_work(work),
					     struct hatls_ctx, work);
	struct sock *sk = ctx->sk;
	int err;

	if (READ_ONCE(ctx->dead))
		return;

	if (READ_ONCE(ctx->state) < HATLS_OPEN) {
		mutex_lock(&ctx->hs_lock);
		hatls_handshake(sk, ctx);
		mutex_unlock(&ctx->hs_lock);
		/*
		 * ACK the client's Finished now. A client with Nagle's
		 * algorithm on holds its first request back until then, and
		 * servers that send a session ticket after the Finished carry
		 * the ACK with it; haTls has no tickets yet, so without this
		 * the request would wait for the delayed-ACK timer (40 ms).
		 */
		if (READ_ONCE(ctx->state) == HATLS_OPEN)
			tcp_sock_set_quickack(sk, 1);
		/* Done, or failed: the application can go on. */
		if (READ_ONCE(ctx->state) >= HATLS_OPEN)
			hatls_wake(sk);
		return;
	}

	if (!READ_ONCE(ctx->tx_pending))
		return;
	mutex_lock(&ctx->tx_lock);
	err = hatls_tx_push(sk, ctx, 0);
	mutex_unlock(&ctx->tx_lock);
	if (err && err != -EAGAIN && !READ_ONCE(ctx->err)) {
		/* TCP took nothing more: the connection is over. */
		WRITE_ONCE(ctx->err, err);
		hatls_wake(sk);
	}
}

/*
 * Sleeps on the socket until @ready says so, the timeout runs out (0 for a
 * non-blocking call: -EAGAIN at once) or a signal comes.
 */
static int hatls_wait(struct sock *sk, struct hatls_ctx *ctx, long *timeo,
		      bool (*ready)(struct sock *sk, struct hatls_ctx *ctx))
{
	DEFINE_WAIT_FUNC(wait, woken_wake_function);
	int err = 0;

	add_wait_queue(sk_sleep(sk), &wait);
	while (!ready(sk, ctx)) {
		if (!*timeo) {
			err = -EAGAIN;
			break;
		}
		if (signal_pending(current)) {
			err = sock_intr_errno(*timeo);
			break;
		}
		*timeo = wait_woken(&wait, TASK_INTERRUPTIBLE, *timeo);
	}
	remove_wait_queue(sk_sleep(sk), &wait);
	return err;
}

static bool hatls_handshake_over(struct sock *sk, struct hatls_ctx *ctx)
{
	return READ_ONCE(ctx->state) >= HATLS_OPEN;
}

static bool hatls_can_read(struct sock *sk, struct hatls_ctx *ctx)
{
	return hatls_rx_ready(sk, ctx);
}

static bool hatls_can_write(struct sock *sk, struct hatls_ctx *ctx)
{
	if (READ_ONCE(ctx->err) || READ_ONCE(sk->sk_err) ||
	    (READ_ONCE(sk->sk_shutdown) & SEND_SHUTDOWN))
		return true;
	/* As tcp_poll() does: ask for sk_write_space(), then look. */
	set_bit(SOCK_NOSPACE, &sk->sk_socket->flags);
	/* Pairs with the barrier in tcp_check_space(). */
	smp_mb__after_atomic();
	return sk_stream_is_writeable(sk);
}

/*
 * recv() and send() never run the handshake, they wait for its end: -EAGAIN
 * on a non-blocking socket, sleep otherwise. Returns 0 once it is open.
 */
static int hatls_wait_open(struct sock *sk, struct hatls_ctx *ctx, long *timeo)
{
	/* Pairs with the release when the handshake ends. */
	enum hatls_state state = smp_load_acquire(&ctx->state);
	int err;

	if (likely(state == HATLS_OPEN))
		return 0;
	if (state == HATLS_LISTENER)
		return -ENOTCONN;
	/* TCP_ULP on a connection, then recv() before HATLS_CONFIG. */
	if (!READ_ONCE(ctx->started))
		hatls_start(sk, ctx);

	err = hatls_wait(sk, ctx, timeo, hatls_handshake_over);
	if (err)
		return err;
	/* Pairs with the release when the handshake ends, as above. */
	if (smp_load_acquire(&ctx->state) == HATLS_OPEN)
		return 0;
	return READ_ONCE(ctx->err) ?: -ECONNRESET;
}

/* Fails an open connection: sends the pending alert, keeps the error. */
static int hatls_fail(struct sock *sk, struct hatls_ctx *ctx, int err)
{
	if (ctx->send_alert) {
		mutex_lock(&ctx->tx_lock);
		hatls_tx_alert(sk, ctx, ctx->alert);
		mutex_unlock(&ctx->tx_lock);
		ctx->send_alert = false;
	}
	WRITE_ONCE(ctx->err, err);
	/* Writers waiting for room learn it too. */
	hatls_wake(sk);
	return err;
}

/* Reads one record on an open connection and acts on it. */
static int hatls_rx_record(struct sock *sk, struct hatls_ctx *ctx)
{
	u8 type, *data;
	u32 len;
	int err;

	err = hatls_read_record(sk, ctx, &type, &data, &len);
	if (err == -EAGAIN)
		return err;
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

/*
 * Copies plaintext out, opening records as TCP brings them whole, until
 * @len bytes are copied or no whole record is left. Returns 0, -EAGAIN when
 * fewer than @target bytes could be copied, or an error. With rx_lock.
 */
static int hatls_rx(struct sock *sk, struct hatls_ctx *ctx, struct msghdr *msg,
		    size_t len, size_t target, size_t *copied)
{
	int err;

	while (*copied < len) {
		if (ctx->pt_len) {
			size_t n = min_t(size_t, ctx->pt_len, len - *copied);

			if (copy_to_iter(ctx->rxbuf + ctx->pt_off, n,
					 &msg->msg_iter) != n)
				return -EFAULT;
			ctx->pt_off += n;
			WRITE_ONCE(ctx->pt_len, ctx->pt_len - n);
			*copied += n;
			continue;
		}
		if (ctx->rx_closed)
			return 0;
		err = READ_ONCE(ctx->err);
		if (err)
			return err;
		err = hatls_rx_record(sk, ctx);
		if (err == -EAGAIN && *copied >= target)
			return 0;
		if (err)
			return err;
	}
	return 0;
}

/* What io_uring asks after a receive: is there more right now? */
static int hatls_inq(struct sock *sk, struct hatls_ctx *ctx)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	int n = READ_ONCE(ctx->pt_len);

	if (tcp_epollin_ready(sk, READ_ONCE(ctx->rx_need)))
		n += READ_ONCE(tp->rcv_nxt) - READ_ONCE(tp->copied_seq);
	return n;
}

static int hatls_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			 int flags, int *addr_len)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);
	long timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT);
	size_t copied = 0, target;
	int err;

	if (!ctx)
		return -ENOMEM;
	if (flags & MSG_ERRQUEUE)
		return tcp_prot.recvmsg(sk, msg, len, flags, addr_len);
	if (flags & (MSG_OOB | MSG_PEEK))
		return -EOPNOTSUPP;

	err = hatls_wait_open(sk, ctx, &timeo);
	if (err)
		return err;

	target = flags & MSG_WAITALL ? len : min_t(size_t, len, 1);
	for (;;) {
		mutex_lock(&ctx->rx_lock);
		err = hatls_rx(sk, ctx, msg, len, target, &copied);
		mutex_unlock(&ctx->rx_lock);
		if (err != -EAGAIN || copied >= target)
			break;
		err = hatls_wait(sk, ctx, &timeo, hatls_can_read);
		if (err)
			break;
	}
	if (msg->msg_get_inq)
		msg->msg_inq = hatls_inq(sk, ctx);
	return copied ? copied : err;
}

/*
 * Seals @len bytes from @from into application data records, one at a time
 * and only once TCP has taken the one before, so TCP's send buffer is all
 * the buffering there is. Returns 0 once all of it is sealed, -EAGAIN when
 * TCP is full. With tx_lock.
 */
static int hatls_tx(struct sock *sk, struct hatls_ctx *ctx, struct iov_iter *from,
		    size_t len, int flags, size_t *sent)
{
	int err = READ_ONCE(ctx->err);

	if (err)
		return err;
	if (ctx->tx_closed)
		return -EPIPE;

	/* Records still queued, and a KeyUpdate we owe, go first. */
	err = hatls_tx_push(sk, ctx, 0);
	while (!err && *sent < len) {
		u32 n = min_t(size_t, len - *sent, HATLS_MAX_PLAIN);

		err = hatls_tx_data(ctx, from, n);
		if (err)
			break;
		*sent += n;
		err = hatls_tx_push(sk, ctx, *sent < len ? MSG_MORE : flags & MSG_MORE);
	}
	return err;
}

static int hatls_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);
	int flags = msg->msg_flags;
	long timeo = sock_sndtimeo(sk, flags & MSG_DONTWAIT);
	size_t sent = 0;
	int err;

	if (!ctx)
		return -ENOMEM;
	if (flags & MSG_OOB)
		return -EOPNOTSUPP;

	/*
	 * splice(), sendfile() and io_uring's zero-copy send come through
	 * here too: the bytes are copied into records, so the caller's buffer
	 * is free again as soon as this returns.
	 */
	err = hatls_wait_open(sk, ctx, &timeo);
	while (!err) {
		mutex_lock(&ctx->tx_lock);
		err = hatls_tx(sk, ctx, &msg->msg_iter, len, flags, &sent);
		mutex_unlock(&ctx->tx_lock);
		/* Non-blocking: TCP calls sk_write_space(), the work pushes. */
		if (err != -EAGAIN || !timeo)
			break;
		atomic_inc(&ctx->tx_waiters);
		err = hatls_wait(sk, ctx, &timeo, hatls_can_write);
		atomic_dec(&ctx->tx_waiters);
		/* A timeout or a signal: what is still queued is the work's. */
		if (err && READ_ONCE(ctx->tx_pending))
			hatls_kick(ctx);
	}
	if (sent)
		return sent;
	if (err == -EPIPE && !(flags & MSG_NOSIGNAL))
		send_sig(SIGPIPE, current, 0);
	return err;
}

/*
 * Hands TCP everything still queued, then close_notify, without waiting.
 * shutdown() and close() must not block, and TCP's FIN must not overtake
 * records the application already sent, so TCP's send buffer is stretched
 * to take them: at most one record and two small ones.
 */
static void hatls_close_notify(struct sock *sk, struct hatls_ctx *ctx)
{
	mutex_lock(&ctx->tx_lock);
	if (ctx->txbuf) {
		int need = 2 * (HATLS_TXBUF + SKB_TRUESIZE(0));

		lock_sock(sk);
		need += READ_ONCE(sk->sk_wmem_queued);
		if (READ_ONCE(sk->sk_sndbuf) < need)
			WRITE_ONCE(sk->sk_sndbuf, need);
		release_sock(sk);

		/* Pairs with the release when the handshake ends. */
		if (smp_load_acquire(&ctx->state) == HATLS_OPEN &&
		    !READ_ONCE(ctx->err))
			hatls_tx_alert(sk, ctx, ALERT_CLOSE_NOTIFY);
		else
			hatls_tx_flush(sk, ctx, 0);
		ctx->tx_closed = true;
	}
	mutex_unlock(&ctx->tx_lock);
}

static void hatls_close(struct sock *sk, long timeout)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (ctx) {
		hatls_stop(sk, ctx);
		hatls_close_notify(sk, ctx);
	}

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
	if (err) {
		hatls_cfg_put(cfg);
		return err;
	}
	/* A connection that was established when it got the ULP starts now. */
	if (ctx->state == HATLS_WAIT_CH)
		hatls_start(sk, ctx);
	return 0;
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

/* accept() hands the connection out: from now on the kernel shakes hands. */
static int hatls_accept(struct socket *sock, struct socket *newsock,
			struct proto_accept_arg *arg)
{
	struct hatls_ctx *ctx;
	int err;

	err = inet_accept(sock, newsock, arg);
	if (err)
		return err;
	ctx = hatls_ctx(newsock->sk);
	if (ctx)
		hatls_start(newsock->sk, ctx);
	return 0;
}

/*
 * Readable when there is plaintext, a whole record, an end or an error,
 * not merely when TCP has bytes; writable once the handshake is done and
 * TCP has room. Nothing during the handshake, which is the kernel's.
 */
static __poll_t hatls_poll(struct file *file, struct socket *sock,
			   struct poll_table_struct *wait)
{
	const __poll_t in = EPOLLIN | EPOLLRDNORM;
	const __poll_t out = EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND;
	struct sock *sk = sock->sk;
	struct hatls_ctx *ctx = hatls_ctx(sk);
	__poll_t tcp = tcp_poll(file, sock, wait), mask;
	enum hatls_state state;

	if (!ctx)
		return tcp;
	/* Pairs with the release when the handshake ends. */
	state = smp_load_acquire(&ctx->state);
	if (state == HATLS_LISTENER)
		return tcp;

	/* Errors and hangups stay TCP's; readable and writable are ours. */
	mask = tcp & ~(in | out);
	if (state == HATLS_BROKEN)
		return mask | in | out;
	if (state != HATLS_OPEN)
		return mask;
	if (hatls_rx_ready(sk, ctx))
		mask |= in;
	if (READ_ONCE(ctx->rx_closed))
		mask |= EPOLLRDHUP;
	return mask | (tcp & out);
}

static int hatls_shutdown(struct socket *sock, int how)
{
	struct hatls_ctx *ctx = hatls_ctx(sock->sk);

	if (ctx && ctx->state != HATLS_LISTENER &&
	    (how == SHUT_WR || how == SHUT_RDWR))
		hatls_close_notify(sock->sk, ctx);
	return inet_shutdown(sock, how);
}

/*
 * SO_RCVLOWAT: TCP's low-water mark is the record layer's (see
 * hatls_set_need()). A plaintext low-water mark isn't supported yet.
 */
static int hatls_set_rcvlowat(struct sock *sk, int val)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (!ctx || ctx->state == HATLS_LISTENER)
		return tcp_set_rcvlowat(sk, val);
	return val <= 1 ? 0 : -EOPNOTSUPP;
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

	ctx = hatls_ctx_alloc(sk, GFP_KERNEL);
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
	ctx = hatls_ctx_alloc(newsk, priority);
	if (ctx) {
		cfg = parent ? READ_ONCE(parent->cfg) : NULL;
		if (cfg && hatls_cfg_tryget(cfg))
			ctx->cfg = cfg;
		ctx->state = HATLS_WAIT_CH;
		rcu_assign_pointer(icsk->icsk_ulp_data, ctx);
	}
	rcu_read_unlock();
}

/*
 * The socket is being destroyed. If it had a file, close() ran first and
 * took the context; otherwise it was never accepted and never started.
 */
static void hatls_ulp_release(struct sock *sk)
{
	struct hatls_ctx *ctx = hatls_ctx(sk);

	if (READ_ONCE(sk->sk_prot) == &hatls_prot)
		WRITE_ONCE(sk->sk_prot, &tcp_prot);
	if (!ctx)
		return;
	RCU_INIT_POINTER(inet_csk(sk)->icsk_ulp_data, NULL);
	/* Its work could still be queued: leak rather than free it. */
	if (WARN_ON_ONCE(READ_ONCE(ctx->started)))
		return;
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
	hatls_ops.accept = hatls_accept;
	hatls_ops.poll = hatls_poll;
	hatls_ops.shutdown = hatls_shutdown;
	hatls_ops.set_rcvlowat = hatls_set_rcvlowat;
	hatls_ops.splice_read = hatls_splice_read;
	hatls_ops.mmap = sock_no_mmap;
	hatls_ops.read_sock = hatls_no_read_sock;
	hatls_ops.read_skb = hatls_no_read_skb;
	hatls_ops.sendmsg_locked = hatls_no_sendmsg_locked;

	/* Per CPU: the work runs where TCP handed the packet in. */
	hatls_wq = alloc_workqueue("hatls", 0, 0);
	if (!hatls_wq)
		return -ENOMEM;
	err = hatls_dev_init();
	if (err)
		goto err_wq;
	err = tcp_register_ulp(&hatls_ulp_ops);
	if (err)
		goto err_dev;
	pr_info("hatls: ready, abi %d\n", HATLS_ABI_VERSION);
	return 0;

err_dev:
	hatls_dev_exit();
err_wq:
	destroy_workqueue(hatls_wq);
	return err;
}

static void __exit hatls_exit(void)
{
	tcp_unregister_ulp(&hatls_ulp_ops);
	hatls_dev_exit();
	/* Every socket held a module reference until its work was cancelled. */
	destroy_workqueue(hatls_wq);
	rcu_barrier();		/* hatls_cfg_free_rcu() lives in this module */
	pr_info("hatls: unloaded\n");
}

module_init(hatls_init);
module_exit(hatls_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("haTls: TLS 1.3 with the handshake in the kernel");
MODULE_ALIAS_TCP_ULP(HATLS_ULP_NAME);
