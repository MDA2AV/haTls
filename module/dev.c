// SPDX-License-Identifier: GPL-2.0
/*
 * /dev/hatls: every open() is one server configuration (a certificate chain)
 * and the channel to its signer. The private key stays in the process that
 * holds the fd: for each handshake the kernel hands it a transcript hash
 * through read() and takes the signature back through write().
 *
 * Nothing waits on the signer in the kernel. A handshake queues its request
 * and goes back to its work item; the answer schedules that work again. A
 * signer can be a blocking thread, an epoll loop or io_uring: read() and
 * write() honour O_NONBLOCK and IOCB_NOWAIT, and poll() works.
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/unaligned.h>

#include "internal.h"

static const struct file_operations hatls_fops;

static void hatls_cfg_free_rcu(struct rcu_head *rcu)
{
	struct hatls_cfg *cfg = container_of(rcu, struct hatls_cfg, rcu);

	kvfree(cfg->cert_msg);
	kfree(cfg);
}

void hatls_cfg_put(struct hatls_cfg *cfg)
{
	/* RCU: a listener's clone() may still be looking at it. */
	if (cfg && refcount_dec_and_test(&cfg->ref))
		call_rcu(&cfg->rcu, hatls_cfg_free_rcu);
}

bool hatls_cfg_tryget(struct hatls_cfg *cfg)
{
	return refcount_inc_not_zero(&cfg->ref);
}

/* Takes a reference on the configuration behind an open /dev/hatls fd. */
struct hatls_cfg *hatls_cfg_from_fd(int fd)
{
	CLASS(fd, f)(fd);
	struct hatls_cfg *cfg;

	if (fd_empty(f))
		return ERR_PTR(-EBADF);
	if (fd_file(f)->f_op != &hatls_fops)
		return ERR_PTR(-EINVAL);
	cfg = fd_file(f)->private_data;
	refcount_inc(&cfg->ref);
	return cfg;
}

int hatls_sign_submit(struct hatls_cfg *cfg, struct hatls_sign *s)
{
	int err = 0;

	spin_lock(&cfg->sign_lock);
	if (cfg->signer_gone) {
		err = -EPIPE;
	} else {
		s->id = ++cfg->next_id;
		s->err = 0;
		s->state = HATLS_SIGN_QUEUED;
		list_add_tail(&s->node, &cfg->pending);
	}
	spin_unlock(&cfg->sign_lock);
	if (!err)
		wake_up_interruptible_poll(&cfg->signer_wq, EPOLLIN | EPOLLRDNORM);
	return err;
}

/* The answer: 0 or the signer's error once it came, -EAGAIN until then. */
int hatls_sign_result(struct hatls_cfg *cfg, struct hatls_sign *s)
{
	int err;

	spin_lock(&cfg->sign_lock);
	err = s->state == HATLS_SIGN_DONE ? s->err : -EAGAIN;
	spin_unlock(&cfg->sign_lock);
	return err;
}

/* Takes a request back; an answer that comes later finds nothing. */
void hatls_sign_cancel(struct hatls_cfg *cfg, struct hatls_sign *s)
{
	spin_lock(&cfg->sign_lock);
	if (s->state == HATLS_SIGN_QUEUED) {
		list_del_init(&s->node);
		s->state = HATLS_SIGN_IDLE;
	}
	spin_unlock(&cfg->sign_lock);
}

/*
 * Records the answer and schedules the handshake that asked for it.
 * Called with sign_lock held, which hatls_stop() relies on.
 */
static void hatls_sign_done(struct hatls_sign *s, int err)
{
	list_del_init(&s->node);
	s->err = err;
	s->state = HATLS_SIGN_DONE;
	if (!READ_ONCE(s->owner->dead))
		hatls_kick(s->owner);
}

static int hatls_open(struct inode *inode, struct file *file)
{
	struct hatls_cfg *cfg = kzalloc(sizeof(*cfg), GFP_KERNEL);

	if (!cfg)
		return -ENOMEM;
	refcount_set(&cfg->ref, 1);
	mutex_init(&cfg->lock);
	spin_lock_init(&cfg->sign_lock);
	INIT_LIST_HEAD(&cfg->pending);
	INIT_LIST_HEAD(&cfg->inflight);
	init_waitqueue_head(&cfg->signer_wq);
	file->private_data = cfg;
	/* read() and write() honour IOCB_NOWAIT: io_uring needn't punt. */
	file->f_mode |= FMODE_NOWAIT;
	return 0;
}

static void hatls_fail_all(struct list_head *list, int err)
{
	struct hatls_sign *s, *tmp;

	list_for_each_entry_safe(s, tmp, list, node)
		hatls_sign_done(s, err);
}

static int hatls_release(struct inode *inode, struct file *file)
{
	struct hatls_cfg *cfg = file->private_data;

	/* No signer from now on: handshakes waiting on it fail. */
	spin_lock(&cfg->sign_lock);
	cfg->signer_gone = true;
	hatls_fail_all(&cfg->pending, -EPIPE);
	hatls_fail_all(&cfg->inflight, -EPIPE);
	spin_unlock(&cfg->sign_lock);
	hatls_cfg_put(cfg);
	return 0;
}

static bool hatls_scheme_ok(u16 scheme)
{
	switch (scheme) {
	case HATLS_SIG_ECDSA_SECP256R1_SHA256:
	case HATLS_SIG_RSA_PSS_RSAE_SHA256:
	case HATLS_SIG_ED25519:
		return true;
	}
	return false;
}

/* Builds the Certificate handshake message (RFC 8446, 4.4.2) once. */
static long hatls_set_cert(struct hatls_cfg *cfg, void __user *arg)
{
	struct hatls_cert c;
	u32 off, len, list_len = 0;
	u8 *certs, *msg, *p;
	long err;

	if (copy_from_user(&c, arg, sizeof(c)))
		return -EFAULT;
	if (c.reserved || !c.len || c.len > HATLS_MAX_CHAIN ||
	    !hatls_scheme_ok(c.sig_scheme))
		return -EINVAL;

	certs = vmemdup_user(u64_to_user_ptr(c.certs), c.len);
	if (IS_ERR(certs))
		return PTR_ERR(certs);

	for (off = 0; off < c.len; off += 3 + len) {
		if (c.len - off < 3) {
			err = -EINVAL;
			goto out;
		}
		len = get_unaligned_be24(certs + off);
		if (!len || len > c.len - off - 3) {
			err = -EINVAL;
			goto out;
		}
		list_len += 3 + len + 2;	/* cert_data and empty extensions */
	}

	msg = kvmalloc(4 + 1 + 3 + list_len, GFP_KERNEL);
	if (!msg) {
		err = -ENOMEM;
		goto out;
	}
	p = msg;
	*p++ = HS_CERTIFICATE;
	put_unaligned_be24(1 + 3 + list_len, p);
	p += 3;
	*p++ = 0;				/* certificate_request_context */
	put_unaligned_be24(list_len, p);
	p += 3;
	for (off = 0; off < c.len; off += 3 + len) {
		len = get_unaligned_be24(certs + off);
		memcpy(p, certs + off, 3 + len);
		p += 3 + len;
		*p++ = 0;
		*p++ = 0;
	}

	mutex_lock(&cfg->lock);
	if (cfg->cert_msg) {
		err = -EBUSY;
	} else {
		cfg->sig_scheme = c.sig_scheme;
		cfg->cert_msg_len = p - msg;
		/* Publish the message after its length and scheme. */
		smp_store_release(&cfg->cert_msg, msg);
		msg = NULL;
		err = 0;
	}
	mutex_unlock(&cfg->lock);
	kvfree(msg);
out:
	kvfree(certs);
	return err;
}

static long hatls_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case HATLS_IOC_SET_CERT:
		return hatls_set_cert(file->private_data, (void __user *)arg);
	default:
		return -ENOTTY;
	}
}

/* A request the signer couldn't take (its buffer faulted) goes back first. */
static void hatls_sign_unread(struct hatls_cfg *cfg, u64 id)
{
	struct hatls_sign *s;

	spin_lock(&cfg->sign_lock);
	list_for_each_entry(s, &cfg->inflight, node) {
		if (s->id == id) {
			list_move(&s->node, &cfg->pending);
			break;
		}
	}
	spin_unlock(&cfg->sign_lock);
}

/*
 * Hands signature requests to the signer, as many whole ones as fit.
 * Waits for one unless the file is non-blocking or the caller can't wait
 * (IOCB_NOWAIT: io_uring then waits on poll instead of a thread).
 */
static ssize_t hatls_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct hatls_cfg *cfg = file->private_data;
	struct hatls_sign_req req;
	ssize_t done = 0;

	if (iov_iter_count(to) < sizeof(req))
		return -EINVAL;

	for (;;) {
		while (iov_iter_count(to) >= sizeof(req)) {
			struct hatls_sign *s;

			memset(&req, 0, sizeof(req));
			spin_lock(&cfg->sign_lock);
			s = list_first_entry_or_null(&cfg->pending,
						     struct hatls_sign, node);
			if (s) {
				list_move_tail(&s->node, &cfg->inflight);
				req.id = s->id;
				req.sig_scheme = s->scheme;
				req.hash_len = HATLS_HASH_LEN;
				memcpy(req.hash, s->hash, HATLS_HASH_LEN);
			}
			spin_unlock(&cfg->sign_lock);
			if (!s)
				break;
			if (copy_to_iter(&req, sizeof(req), to) != sizeof(req)) {
				hatls_sign_unread(cfg, req.id);
				return done ?: -EFAULT;
			}
			done += sizeof(req);
		}
		if (done)
			return done;
		if ((iocb->ki_flags & IOCB_NOWAIT) || (file->f_flags & O_NONBLOCK))
			return -EAGAIN;
		if (wait_event_interruptible(cfg->signer_wq,
					     !list_empty_careful(&cfg->pending)))
			return -ERESTARTSYS;
	}
}

/* Takes one signature back and schedules the handshake that asked for it. */
static ssize_t hatls_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	const size_t head = offsetof(struct hatls_sign_resp, sig);
	struct hatls_cfg *cfg = iocb->ki_filp->private_data;
	size_t len = iov_iter_count(from);
	struct hatls_sign *s, *found = NULL;
	struct hatls_sign_resp *resp;
	ssize_t ret;

	if (len < head || len > sizeof(*resp))
		return -EINVAL;
	resp = kzalloc(sizeof(*resp), GFP_KERNEL);
	if (!resp)
		return -ENOMEM;
	if (copy_from_iter(resp, len, from) != len) {
		ret = -EFAULT;
		goto out;
	}
	if (resp->sig_len > HATLS_MAX_SIG || head + resp->sig_len > len) {
		ret = -EINVAL;
		goto out;
	}

	spin_lock(&cfg->sign_lock);
	list_for_each_entry(s, &cfg->inflight, node) {
		if (s->id == resp->id) {
			found = s;
			break;
		}
	}
	if (found) {
		found->sig_len = resp->sig_len;
		memcpy(found->sig, resp->sig, resp->sig_len);
		hatls_sign_done(found, resp->sig_len ? 0 : -EKEYREJECTED);
	}
	spin_unlock(&cfg->sign_lock);
	ret = found ? len : -ENOENT;
out:
	kfree(resp);
	return ret;
}

static __poll_t hatls_dev_poll(struct file *file, poll_table *wait)
{
	struct hatls_cfg *cfg = file->private_data;
	__poll_t mask = EPOLLOUT | EPOLLWRNORM;		/* write never waits */

	poll_wait(file, &cfg->signer_wq, wait);
	if (!list_empty_careful(&cfg->pending))
		mask |= EPOLLIN | EPOLLRDNORM;
	return mask;
}

static const struct file_operations hatls_fops = {
	.owner		= THIS_MODULE,
	.open		= hatls_open,
	.release	= hatls_release,
	.read_iter	= hatls_read_iter,
	.write_iter	= hatls_write_iter,
	.poll		= hatls_dev_poll,
	.unlocked_ioctl	= hatls_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
	.llseek		= noop_llseek,
};

static struct miscdevice hatls_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= HATLS_DEV_NAME,
	.fops	= &hatls_fops,
	.mode	= 0600,
};

int hatls_dev_init(void)
{
	return misc_register(&hatls_misc);
}

void hatls_dev_exit(void)
{
	misc_deregister(&hatls_misc);
}
