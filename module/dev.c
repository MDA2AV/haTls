// SPDX-License-Identifier: GPL-2.0
/*
 * /dev/hatls: every open() is one server configuration (a certificate chain)
 * and the channel to its signer. The private key stays in the process that
 * holds the fd: for each handshake the kernel hands it a transcript hash
 * through read() and takes the signature back through write().
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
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

	reinit_completion(&s->done);
	spin_lock(&cfg->sign_lock);
	if (cfg->signer_gone) {
		err = -EPIPE;
	} else {
		s->id = ++cfg->next_id;
		list_add_tail(&s->node, &cfg->pending);
	}
	spin_unlock(&cfg->sign_lock);
	if (!err)
		wake_up_interruptible(&cfg->signer_wq);
	return err;
}

/*
 * Waits for the signature. A signal leaves the request queued, so the
 * next call waits again; a timeout takes it back.
 */
int hatls_sign_wait(struct hatls_cfg *cfg, struct hatls_sign *s)
{
	long t = wait_for_completion_interruptible_timeout(&s->done,
							   HATLS_SIGN_TIMEOUT);

	if (t > 0)
		return s->err;
	if (t < 0)
		return t;

	hatls_sign_cancel(cfg, s);
	return completion_done(&s->done) ? s->err : -ETIMEDOUT;
}

void hatls_sign_cancel(struct hatls_cfg *cfg, struct hatls_sign *s)
{
	spin_lock(&cfg->sign_lock);
	if (!list_empty(&s->node))
		list_del_init(&s->node);
	spin_unlock(&cfg->sign_lock);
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
	return 0;
}

static void hatls_fail_all(struct list_head *list, int err)
{
	struct hatls_sign *s, *tmp;

	list_for_each_entry_safe(s, tmp, list, node) {
		list_del_init(&s->node);
		s->err = err;
		complete(&s->done);
	}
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

/* Hands the next signature request to the signer. */
static ssize_t hatls_read(struct file *file, char __user *buf, size_t len,
			  loff_t *ppos)
{
	struct hatls_cfg *cfg = file->private_data;
	struct hatls_sign_req req = {};
	struct hatls_sign *s;

	if (len < sizeof(req))
		return -EINVAL;

	for (;;) {
		spin_lock(&cfg->sign_lock);
		s = list_first_entry_or_null(&cfg->pending, struct hatls_sign, node);
		if (s) {
			list_move_tail(&s->node, &cfg->inflight);
			req.id = s->id;
			req.sig_scheme = s->scheme;
			req.hash_len = HATLS_HASH_LEN;
			memcpy(req.hash, s->hash, HATLS_HASH_LEN);
		}
		spin_unlock(&cfg->sign_lock);
		if (s)
			break;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (wait_event_interruptible(cfg->signer_wq,
					     !list_empty(&cfg->pending)))
			return -ERESTARTSYS;
	}

	if (copy_to_user(buf, &req, sizeof(req)))
		return -EFAULT;
	return sizeof(req);
}

/* Takes a signature back and wakes the handshake that asked for it. */
static ssize_t hatls_write(struct file *file, const char __user *buf,
			   size_t len, loff_t *ppos)
{
	const size_t head = offsetof(struct hatls_sign_resp, sig);
	struct hatls_cfg *cfg = file->private_data;
	struct hatls_sign *s, *found = NULL;
	struct hatls_sign_resp *resp;
	ssize_t ret;

	if (len < head || len > sizeof(*resp))
		return -EINVAL;
	resp = kzalloc(sizeof(*resp), GFP_KERNEL);
	if (!resp)
		return -ENOMEM;
	if (copy_from_user(resp, buf, len)) {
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
		list_del_init(&found->node);
		found->sig_len = resp->sig_len;
		memcpy(found->sig, resp->sig, resp->sig_len);
		found->err = resp->sig_len ? 0 : -EKEYREJECTED;
		complete(&found->done);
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

	poll_wait(file, &cfg->signer_wq, wait);
	return list_empty(&cfg->pending) ? 0 : EPOLLIN | EPOLLRDNORM;
}

static const struct file_operations hatls_fops = {
	.owner		= THIS_MODULE,
	.open		= hatls_open,
	.release	= hatls_release,
	.read		= hatls_read,
	.write		= hatls_write,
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
