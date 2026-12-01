// SPDX-License-Identifier: GPL-2.0
/*
 * The TLS 1.3 key schedule (RFC 8446, 7.1) for SHA-256: HMAC, HKDF-Extract
 * and HKDF-Expand-Label. Every key and salt here is 32 bytes, and no output
 * is longer than one SHA-256 block, so HKDF-Expand is a single HMAC.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "internal.h"

void hatls_hmac(const u8 *key, const u8 *a, u32 alen, const u8 *b, u32 blen,
		u8 out[HATLS_HASH_LEN])
{
	struct sha256_state st;
	u8 pad[SHA256_BLOCK_SIZE];
	u8 inner[HATLS_HASH_LEN];
	int i;

	memset(pad, 0x36, sizeof(pad));
	for (i = 0; i < HATLS_HASH_LEN; i++)
		pad[i] ^= key[i];
	sha256_init(&st);
	sha256_update(&st, pad, sizeof(pad));
	if (alen)
		sha256_update(&st, a, alen);
	if (blen)
		sha256_update(&st, b, blen);
	sha256_final(&st, inner);

	memset(pad, 0x5c, sizeof(pad));
	for (i = 0; i < HATLS_HASH_LEN; i++)
		pad[i] ^= key[i];
	sha256_init(&st);
	sha256_update(&st, pad, sizeof(pad));
	sha256_update(&st, inner, sizeof(inner));
	sha256_final(&st, out);

	memzero_explicit(pad, sizeof(pad));
	memzero_explicit(inner, sizeof(inner));
}

void hatls_extract(const u8 salt[HATLS_HASH_LEN], const u8 ikm[HATLS_HASH_LEN],
		   u8 out[HATLS_HASH_LEN])
{
	hatls_hmac(salt, ikm, HATLS_HASH_LEN, NULL, 0, out);
}

/* HKDF-Expand-Label(secret, label, context, out_len), out_len <= 32. */
void hatls_expand_label(const u8 secret[HATLS_HASH_LEN], const char *label,
			const u8 *context, u8 context_len, u8 *out, u8 out_len)
{
	static const u8 one = 1;
	u8 info[2 + 1 + 6 + 32 + 1 + HATLS_HASH_LEN];
	u8 t[HATLS_HASH_LEN];
	size_t label_len = strlen(label);
	u8 *p = info;

	if (WARN_ON(label_len > 32 || context_len > HATLS_HASH_LEN ||
		    out_len > HATLS_HASH_LEN))
		return;

	*p++ = 0;
	*p++ = out_len;
	*p++ = 6 + label_len;
	memcpy(p, "tls13 ", 6);
	p += 6;
	memcpy(p, label, label_len);
	p += label_len;
	*p++ = context_len;
	if (context_len)
		memcpy(p, context, context_len);
	p += context_len;

	hatls_hmac(secret, info, p - info, &one, 1, t);
	memcpy(out, t, out_len);
	memzero_explicit(t, sizeof(t));
}

void hatls_transcript_hash(const struct sha256_state *t, u8 out[HATLS_HASH_LEN])
{
	struct sha256_state copy = *t;

	sha256_final(&copy, out);
}

/*
 * Known answers from RFC 8448, section 3 (the simple 1-RTT handshake), so a
 * broken key schedule refuses to load instead of failing every handshake.
 */
static const u8 kat_early[] = {
	0x33, 0xad, 0x0a, 0x1c, 0x60, 0x7e, 0xc0, 0x3b, 0x09, 0xe6, 0xcd, 0x98,
	0x93, 0x68, 0x0c, 0xe2, 0x10, 0xad, 0xf3, 0x00, 0xaa, 0x1f, 0x26, 0x60,
	0xe1, 0xb2, 0x2e, 0x10, 0xf1, 0x70, 0xf9, 0x2a,
};

static const u8 kat_derived[] = {
	0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5, 0x67, 0x8f, 0x54, 0xfc,
	0x9d, 0xba, 0xb6, 0x97, 0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c,
	0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba,
};

static const u8 kat_ecdhe[] = {
	0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac, 0xf9,
	0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75, 0x63, 0xef,
	0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d,
};

static const u8 kat_hs_secret[] = {
	0x1d, 0xc8, 0x26, 0xe9, 0x36, 0x06, 0xaa, 0x6f, 0xdc, 0x0a, 0xad, 0xc1,
	0x2f, 0x74, 0x1b, 0x01, 0x04, 0x6a, 0xa6, 0xb9, 0x9f, 0x69, 0x1e, 0xd2,
	0x21, 0xa9, 0xf0, 0xca, 0x04, 0x3f, 0xbe, 0xac,
};

static const u8 kat_ch_sh_hash[] = {
	0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7,
	0x42, 0x8c, 0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f,
	0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8,
};

static const u8 kat_s_hs[] = {
	0xb6, 0x7b, 0x7d, 0x69, 0x0c, 0xc1, 0x6c, 0x4e, 0x75, 0xe5, 0x42, 0x13,
	0xcb, 0x2d, 0x37, 0xb4, 0xe9, 0xc9, 0x12, 0xbc, 0xde, 0xd9, 0x10, 0x5d,
	0x42, 0xbe, 0xfd, 0x59, 0xd3, 0x91, 0xad, 0x38,
};

static const u8 kat_s_hs_key[] = {
	0x3f, 0xce, 0x51, 0x60, 0x09, 0xc2, 0x17, 0x27, 0xd0, 0xf2, 0xe4, 0xe8,
	0x6e, 0xe4, 0x03, 0xbc,
};

static const u8 kat_s_hs_iv[] = {
	0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30,
};

/* SHA-256 of the empty string, the context of Derive-Secret(., "derived", ""). */
const u8 hatls_empty_hash[HATLS_HASH_LEN] = {
	0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
	0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
	0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};

static int kat_check(const char *what, const u8 *got, const u8 *want, size_t len)
{
	if (!memcmp(got, want, len))
		return 0;
	pr_err("hatls: key schedule self-test failed at %s\n", what);
	return -EINVAL;
}

int hatls_selftest(void)
{
	u8 zero[HATLS_HASH_LEN] = {}, a[HATLS_HASH_LEN], b[HATLS_HASH_LEN];
	u8 key[HATLS_KEY_LEN], iv[HATLS_IV_LEN];
	u8 empty[HATLS_HASH_LEN];
	int err;

	sha256(NULL, 0, empty);
	err = kat_check("sha256(\"\")", empty, hatls_empty_hash, sizeof(empty));
	hatls_extract(zero, zero, a);
	err = err ?: kat_check("early secret", a, kat_early, sizeof(a));
	hatls_expand_label(a, "derived", hatls_empty_hash, HATLS_HASH_LEN, b,
			   HATLS_HASH_LEN);
	err = err ?: kat_check("derived", b, kat_derived, sizeof(b));
	hatls_extract(b, kat_ecdhe, a);
	err = err ?: kat_check("handshake secret", a, kat_hs_secret, sizeof(a));
	hatls_expand_label(a, "s hs traffic", kat_ch_sh_hash, HATLS_HASH_LEN, b,
			   HATLS_HASH_LEN);
	err = err ?: kat_check("s hs traffic", b, kat_s_hs, sizeof(b));
	hatls_expand_label(b, "key", NULL, 0, key, sizeof(key));
	err = err ?: kat_check("key", key, kat_s_hs_key, sizeof(key));
	hatls_expand_label(b, "iv", NULL, 0, iv, sizeof(iv));
	err = err ?: kat_check("iv", iv, kat_s_hs_iv, sizeof(iv));
	return err;
}
