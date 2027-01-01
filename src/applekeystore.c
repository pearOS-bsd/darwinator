/* SPDX-License-Identifier: BSD-2-Clause
 * AppleKeyStore: the key store service of the Mac (AppleKeyStore.kext and its user client) as a kernel service of darwinator.
 *
 * libaks (AppleKeyStore.framework of the Mac) opens the IOKit service "AppleKeyStore" and calls its methods with IOConnectCallMethod; the selectors and the layout of their
 * scalars and structs are the ones of that framework (found by decompiling it; docs/development/APPLEKEYSTORE.md).  The key bags, their class keys and their lock state live
 * here, in the kernel, so that every process sees the same state: a bag that securityd unlocks is unlocked for secd.  The device key (the "UID" of a Mac) is 32 random bytes made
 * once per machine, kept in a file that only the kernel reads (/var/db/AppleKeyStore.uid, root 0600) and never given to a user program.  The caller of a method is checked by the
 * entitlements com.apple.keystore.* of its code signature (kern.darwinator.aks_entitlements).
 *
 * The key bag is Apple's format: user.kb of a Mac is "DATA" { VERS 5, TYPE, UUID, HMCK, WRAP, SALT, ITER, GRCE, CFGF, USID, GRID, then per class UUID CLAS WRAP KTYP WPKY [PBKY] }
 * "SIGN": a passcode key (PBKDF2-HMAC-SHA1 of the passcode, tangled with the device key) wraps the class keys with AES key wrap (RFC 3394) over their AES-CBC form under the device key;
 * the classes are 1 2 3 5..12, class 2 is an X25519 key pair.  The tangling steps and SIGN's input are the public description of the iOS key bag, not checked against a Mac's UID. */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/proc.h>
#include <sys/malloc.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/sysctl.h>
#include <sys/namei.h>
#include <sys/vnode.h>
#include <sys/fcntl.h>
#include <sys/uuid.h>
#include <sys/random.h>
#include <crypto/rijndael/rijndael.h>
#include <crypto/curve25519.h>
#include "darwinator.h"

#define	KIO_OK		0
#define	KIO_ERROR	((int)0xe00002bc)
#define	KIO_NOMEM	((int)0xe00002bd)
#define	KIO_BADARG	((int)0xe00002c2)
#define	KIO_UNSUPP	((int)0xe00002c7)
#define	KIO_NOTREADY	((int)0xe00002d8)
#define	KIO_BUSY	((int)0xe00002d5)
#define	KIO_NOPERM	((int)0xe00002e2)
#define	KIO_NOTPRIV	((int)0xe00002c1)
#define	KIO_DECODE	((int)0xe00002c9)
#define	KIO_BADPASS	((int)0xe00002ee)
#define	KIO_NOTFOUND	((int)0xe00002f0)

static MALLOC_DEFINE(M_AKS, "darwin_aks", "darwinator AppleKeyStore");
SYSCTL_DECL(_kern_darwinator);
static int aks_entitlements = 1;	/* 0: no check; 1: a program with a code signature needs the entitlement, an unsigned one (our own builds) is let through; 2: every program */
SYSCTL_INT(_kern_darwinator, OID_AUTO, aks_entitlements, CTLFLAG_RWTUN, &aks_entitlements, 0, "AppleKeyStore user client: 0 = no entitlement check, 1 = a signed program needs com.apple.keystore.* (an unsigned one passes), 2 = every program needs it");

/* ---- the primitives ---- */
struct sha1 { uint32_t h[5]; uint64_t n; uint8_t b[64]; uint32_t l; };
#define	ROL(x, n)	(((x) << (n)) | ((x) >> (32 - (n))))
static void
sha1_block(struct sha1 *c, const uint8_t *p)
{
	uint32_t w[80], a, b, d, e, f, k, t, cc, i;

	for (i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (; i < 80; i++) w[i] = ROL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
	for (i = 0; i < 80; i++) {
		if (i < 20) { f = (b & cc) | (~b & d); k = 0x5a827999; }
		else if (i < 40) { f = b ^ cc ^ d; k = 0x6ed9eba1; }
		else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
		else { f = b ^ cc ^ d; k = 0xca62c1d6; }
		t = ROL(a, 5) + f + e + k + w[i]; e = d; d = cc; cc = ROL(b, 30); b = a; a = t;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}
static void sha1_init(struct sha1 *c) { c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0; c->n = 0; c->l = 0; }
static void
sha1_update(struct sha1 *c, const void *d, size_t n)
{
	const uint8_t *p = d;

	c->n += n;
	while (n > 0) {
		size_t k = MIN(n, 64 - c->l);
		memcpy(c->b + c->l, p, k); c->l += k; p += k; n -= k;
		if (c->l == 64) { sha1_block(c, c->b); c->l = 0; }
	}
}
static void
sha1_final(struct sha1 *c, uint8_t out[20])
{
	uint64_t bits = c->n * 8;
	uint8_t pad = 0x80, z = 0, len[8];
	int i;

	sha1_update(c, &pad, 1);
	while (c->l != 56) sha1_update(c, &z, 1);
	for (i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
	sha1_update(c, len, 8);
	for (i = 0; i < 5; i++) { out[4 * i] = c->h[i] >> 24; out[4 * i + 1] = c->h[i] >> 16; out[4 * i + 2] = c->h[i] >> 8; out[4 * i + 3] = c->h[i]; }
}
struct hmac1 { struct sha1 in, out; };
static void
hmac1_init(struct hmac1 *h, const uint8_t *key, size_t kl)
{
	uint8_t k[64], p[64];
	int i;

	memset(k, 0, 64);
	if (kl > 64) { struct sha1 s; sha1_init(&s); sha1_update(&s, key, kl); sha1_final(&s, k); } else memcpy(k, key, kl);
	for (i = 0; i < 64; i++) p[i] = k[i] ^ 0x36;
	sha1_init(&h->in); sha1_update(&h->in, p, 64);
	for (i = 0; i < 64; i++) p[i] = k[i] ^ 0x5c;
	sha1_init(&h->out); sha1_update(&h->out, p, 64);
}
static void
hmac1_final(struct hmac1 *h, uint8_t out[20])
{
	uint8_t t[20];
	struct sha1 o = h->out, i = h->in;

	sha1_final(&i, t); sha1_update(&o, t, 20); sha1_final(&o, out);
}
static void
hmac_sha1(const uint8_t *key, size_t kl, const uint8_t *d, size_t n, uint8_t out[20])
{
	struct hmac1 h;

	hmac1_init(&h, key, kl); sha1_update(&h.in, d, n); hmac1_final(&h, out);
}
static void
pbkdf2_sha1(const uint8_t *pw, size_t pl, const uint8_t *salt, size_t sl, uint32_t iter, uint8_t out[32])
{
	struct hmac1 base;
	uint8_t blk[40], u[20], t[20], idx[4];
	uint32_t blkno, i, j;
	size_t done = 0;

	hmac1_init(&base, pw, pl);
	for (blkno = 1; done < 32; blkno++) {
		struct hmac1 h = base;
		idx[0] = blkno >> 24; idx[1] = blkno >> 16; idx[2] = blkno >> 8; idx[3] = blkno;
		sha1_update(&h.in, salt, sl); sha1_update(&h.in, idx, 4); hmac1_final(&h, u);
		memcpy(t, u, 20);
		for (i = 1; i < iter; i++) {
			h = base; sha1_update(&h.in, u, 20); hmac1_final(&h, u);
			for (j = 0; j < 20; j++) t[j] ^= u[j];
		}
		memcpy(blk, t, 20);
		memcpy(out + done, blk, MIN((size_t)20, 32 - done)); done += 20;
	}
}
static void
aes_ecb(const uint8_t *key, int kl, const uint8_t in[16], uint8_t out[16], int enc)
{
	uint32_t rk[4 * (14 + 1)];
	int nr;

	if (enc) { nr = rijndaelKeySetupEnc(rk, key, kl * 8); rijndaelEncrypt(rk, nr, in, out); }
	else { nr = rijndaelKeySetupDec(rk, key, kl * 8); rijndaelDecrypt(rk, nr, in, out); }
	explicit_bzero(rk, sizeof(rk));
}
static void
aes_cbc32(const uint8_t key[32], const uint8_t in[32], uint8_t out[32], int enc)	/* AES-256-CBC, zero IV, no padding */
{
	uint8_t x[16], t[16];
	int i;

	if (enc) {
		for (i = 0; i < 16; i++) x[i] = in[i];
		aes_ecb(key, 32, x, out, 1);
		for (i = 0; i < 16; i++) x[i] = in[16 + i] ^ out[i];
		aes_ecb(key, 32, x, out + 16, 1);
	} else {
		memcpy(t, in, 16);
		aes_ecb(key, 32, in, x, 0);
		memcpy(out, x, 16);
		aes_ecb(key, 32, in + 16, x, 0);
		for (i = 0; i < 16; i++) out[16 + i] = x[i] ^ t[i];
	}
}
static int
kw_wrap(const uint8_t *kek, int kl, const uint8_t *in, size_t len, uint8_t *out)	/* RFC 3394 */
{
	size_t n, i;
	uint8_t A[8], B[16];
	int j, k;

	if (len < 16 || len % 8) return (-1);
	n = len / 8; memset(A, 0xa6, 8); memcpy(out + 8, in, len);
	for (j = 0; j < 6; j++) for (i = 1; i <= n; i++) {
		uint64_t t = (uint64_t)n * j + i;
		memcpy(B, A, 8); memcpy(B + 8, out + 8 * i, 8); aes_ecb(kek, kl, B, B, 1);
		for (k = 0; k < 8; k++) A[k] = B[k] ^ (uint8_t)(t >> (8 * (7 - k)));
		memcpy(out + 8 * i, B + 8, 8);
	}
	memcpy(out, A, 8);
	return (0);
}
static int
kw_unwrap(const uint8_t *kek, int kl, const uint8_t *in, size_t len, uint8_t *out)
{
	size_t n, i;
	uint8_t A[8], B[16];
	int j, k;

	if (len < 24 || len % 8) return (-1);
	n = len / 8 - 1; memcpy(A, in, 8); memcpy(out, in + 8, n * 8);
	for (j = 5; j >= 0; j--) for (i = n; i >= 1; i--) {
		uint64_t t = (uint64_t)n * j + i;
		for (k = 0; k < 8; k++) B[k] = A[k] ^ (uint8_t)(t >> (8 * (7 - k)));
		memcpy(B + 8, out + 8 * (i - 1), 8); aes_ecb(kek, kl, B, B, 0);
		memcpy(A, B, 8); memcpy(out + 8 * (i - 1), B + 8, 8);
	}
	for (k = 0; k < 8; k++) if (A[k] != 0xa6) return (-1);
	return (0);
}

/* ---- the device key ("UID"): made once per machine, read from and written to a file that only the kernel uses ---- */
static uint8_t aks_uid[32], aks_dev[32];
static int aks_uid_ready;
#ifndef AKS_UID_FILE
#define	AKS_UID_FILE	"/var/db/AppleKeyStore.uid"
#define	AKS_DEVICE_FILE	"/var/db/AppleKeyStore.device.kb"
#endif

#ifdef AKS_HOST		/* tests/akshost.sh: the module's code in a user program; the files are the host's */
int aks_file_io(const char *path, void *buf, size_t len, int write);
#else
static int
aks_file_io(const char *path, void *buf, size_t len, int write)
{
	struct nameidata nd;
	struct thread *td = curthread;
	struct vnode *vp;
	int flags = write ? (FREAD | FWRITE | O_CREAT | O_TRUNC) : FREAD, error;
	ssize_t resid = 0;

	NDINIT(&nd, LOOKUP, 0, UIO_SYSSPACE, path);
	if ((error = vn_open(&nd, &flags, 0600, NULL)) != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;
	VOP_UNLOCK(vp);
	if (vp->v_type != VREG)
		error = EINVAL;
	else
		error = vn_rdwr(write ? UIO_WRITE : UIO_READ, vp, buf, len, 0, UIO_SYSSPACE, (write ? IO_SYNC : 0), td->td_ucred, NOCRED, &resid, td);
	if (error == 0 && resid != 0)
		error = EIO;
	vn_close(vp, flags, td->td_ucred, td);
	return (error);
}
#endif
static void
aks_uid_init(void)
{
	static const uint8_t one[16] = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };

	if (aks_uid_ready) return;
	if (aks_file_io(AKS_UID_FILE, aks_uid, sizeof(aks_uid), 0) != 0) {
		read_random(aks_uid, sizeof(aks_uid));
		if (aks_file_io(AKS_UID_FILE, aks_uid, sizeof(aks_uid), 1) != 0)
			printf("darwinator: AppleKeyStore: cannot keep the device key in %s: it is new at every boot\n", AKS_UID_FILE);
	}
	aes_ecb(aks_uid, 32, one, aks_dev, 1); aes_ecb(aks_uid, 32, one, aks_dev + 16, 1);	/* "key 0x835": AES-256-ECB of 16 bytes 0x01 under the UID, twice */
	aks_uid_ready = 1;
}

/* ---- key bags ---- */
#define	NCLASS		32
#define	MAXBAGS		32
#define	ITER		100000
#define	KB_VERSION	5
struct kbclass { int have, wrap, ktyp, wl, haspb; uint8_t uuid[16], wpky[40], pbky[32]; };
struct bag {
	int used, locked, has_pass, hk_ok, rawlen, type, assertions;
	int64_t owner;			/* the session (here: the user id) a bag was made or loaded for; -1: none (the device bag) */
	uint8_t uuid[16], salt[20], hmck[40], usid[16], hk[32], sign[20], *raw;
	uint32_t iter, gen;
	struct kbclass cl[NCLASS];
	uint8_t ck[NCLASS][32];
};
static struct bag *bags[MAXBAGS];	/* index 0: the system (device) bag, made at the first use */
static struct sx aks_mtx;
SX_SYSINIT(aks_mtx, &aks_mtx, "darwin_aks");
static const int kb_classes[] = { 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12 };
#define	KB_NCLASSES	((int)nitems(kb_classes))
#define	STATE_LOCKED	1
#define	STATE_NOPIN	2
#define	STATE_BEEN	4

static int kb_wrapbits(int c) { return (c == 8 || c == 11 ? 1 : 3); }
static void bag_free(struct bag *b) { if (b->raw) free(b->raw, M_AKS); explicit_bzero(b, sizeof(*b)); }
static int
passkey(struct bag *b, const uint8_t *pw, size_t pwl, uint8_t pk[32])
{
	uint8_t t[32];

	pbkdf2_sha1(pw, pwl, b->salt, 20, b->iter, t);
	aes_cbc32(aks_dev, t, pk, 1);
	explicit_bzero(t, sizeof(t));
	return (0);
}
static void
seal_class(struct bag *b, const uint8_t pk[32], int c)
{
	struct kbclass *k = &b->cl[c];
	uint8_t inner[32];

	if (k->wrap & 1) aes_cbc32(aks_dev, b->ck[c], inner, 1); else memcpy(inner, b->ck[c], 32);
	if (k->wrap & 2) { k->wl = 40; kw_wrap(pk, 32, inner, 32, k->wpky); } else { k->wl = 32; memcpy(k->wpky, inner, 32); }
}
static int
unseal_class(struct bag *b, const uint8_t pk[32], int c, uint8_t out[32])
{
	struct kbclass *k = &b->cl[c];
	uint8_t inner[32];

	if (k->wrap & 2) { if (k->wl != 40 || kw_unwrap(pk, 32, k->wpky, 40, inner)) return (-1); }
	else { if (k->wl != 32) return (-1); memcpy(inner, k->wpky, 32); }
	if (k->wrap & 1) aes_cbc32(aks_dev, inner, out, 0); else memcpy(out, inner, 32);
	return (0);
}
static void
seal_all(struct bag *b, const uint8_t *pw, size_t pwl)
{
	uint8_t pk[32];
	int c;

	passkey(b, pw, pwl, pk);
	read_random(b->hk, 32); kw_wrap(pk, 32, b->hk, 32, b->hmck); b->hk_ok = 1;
	for (c = 0; c < NCLASS; c++) if (b->cl[c].have) seal_class(b, pk, c);
	explicit_bzero(pk, sizeof(pk));
	if (b->raw) { free(b->raw, M_AKS); b->raw = NULL; b->rawlen = 0; }
}
static void
make_bag(struct bag *b, const uint8_t *pw, size_t pwl, int type)
{
	int i;

	bzero(b, sizeof(*b)); b->used = 1; b->type = type; b->has_pass = pwl > 0; b->iter = ITER; b->gen = 1;
	read_random(b->uuid, 16); read_random(b->usid, 16); read_random(b->salt, 20);
	b->uuid[6] = (b->uuid[6] & 0x0f) | 0x40; b->uuid[8] = (b->uuid[8] & 0x3f) | 0x80;
	for (i = 0; i < KB_NCLASSES; i++) {
		int c = kb_classes[i];
		struct kbclass *k = &b->cl[c];

		k->have = 1; k->wrap = kb_wrapbits(c); k->ktyp = c == 2; read_random(k->uuid, 16); read_random(b->ck[c], 32);
		if (k->ktyp) { curve25519_generate_public(k->pbky, b->ck[c]); k->haspb = 1; }
	}
	seal_all(b, pw, pwl);
}
static int
try_unlock(struct bag *b, const uint8_t *pw, size_t pwl)
{
	uint8_t pk[32], hk[32], (*t)[32];
	int c, r = 0;

	passkey(b, pw, pwl, pk);
	if (kw_unwrap(pk, 32, b->hmck, 40, hk)) { explicit_bzero(pk, sizeof(pk)); return (KIO_BADPASS); }
	if (b->raw) {
		uint8_t sg[20];

		hmac_sha1(hk, 32, b->raw, b->rawlen, sg);
		if (memcmp(sg, b->sign, 20) != 0) { explicit_bzero(pk, sizeof(pk)); return (KIO_DECODE); }
	}
	t = malloc(NCLASS * 32, M_AKS, M_WAITOK | M_ZERO);
	for (c = 0; c < NCLASS && r == 0; c++) if (b->cl[c].have && unseal_class(b, pk, c, t[c])) r = KIO_DECODE;
	if (r == 0) {
		for (c = 0; c < NCLASS; c++) if (b->cl[c].have) memcpy(b->ck[c], t[c], 32);
		memcpy(b->hk, hk, 32); b->hk_ok = 1; b->locked = 0;
	}
	explicit_bzero(t, NCLASS * 32); free(t, M_AKS); explicit_bzero(pk, sizeof(pk)); explicit_bzero(hk, sizeof(hk));
	return (r);
}
static void tag_put(uint8_t **q, const char *t, const void *v, uint32_t l) { uint8_t *p = *q; memcpy(p, t, 4); p[4] = l >> 24; p[5] = l >> 16; p[6] = l >> 8; p[7] = l; if (l) memcpy(p + 8, v, l); *q = p + 8 + l; }
static void tag_u32(uint8_t **q, const char *t, uint32_t v) { uint8_t b[4] = { v >> 24, v >> 16, v >> 8, v }; tag_put(q, t, b, 4); }
#define	BAG_MAX	(8 + 600 + NCLASS * 200 + 28)
static int
bag_serialize(struct bag *b, uint8_t *p)		/* p: BAG_MAX bytes; returns the length */
{
	uint8_t *q, *body = p + 8;
	uint32_t bl;
	int c;

	q = body;
	tag_u32(&q, "VERS", KB_VERSION); tag_u32(&q, "TYPE", (uint32_t)b->type); tag_put(&q, "UUID", b->uuid, 16); tag_put(&q, "HMCK", b->hmck, 40); tag_u32(&q, "WRAP", 1);
	tag_put(&q, "SALT", b->salt, 20); tag_u32(&q, "ITER", b->iter); tag_u32(&q, "GRCE", 0x7fffffff);
	{ uint8_t cfg[8] = { 0, 0, 0, 0, 0, 0, 0, (uint8_t)(b->has_pass ? 1 : 0) }; tag_put(&q, "CFGF", cfg, 8); }
	tag_put(&q, "USID", b->usid, 16);
	{ uint8_t gr[16] = { 0 }; tag_put(&q, "GRID", gr, 16); }
	for (c = 0; c < NCLASS; c++) {
		struct kbclass *k = &b->cl[c];

		if (!k->have) continue;
		tag_put(&q, "UUID", k->uuid, 16); tag_u32(&q, "CLAS", c); tag_u32(&q, "WRAP", (uint32_t)k->wrap); tag_u32(&q, "KTYP", (uint32_t)k->ktyp); tag_put(&q, "WPKY", k->wpky, (uint32_t)k->wl);
		if (k->haspb) tag_put(&q, "PBKY", k->pbky, 32);
	}
	bl = (uint32_t)(q - body); memcpy(p, "DATA", 4); p[4] = bl >> 24; p[5] = bl >> 16; p[6] = bl >> 8; p[7] = bl;
	if (b->hk_ok) hmac_sha1(b->hk, 32, body, bl, b->sign);	/* signed when the HMAC key is known; a loaded locked bag keeps the SIGN it came with */
	tag_put(&q, "SIGN", b->sign, 20);
	return ((int)(q - p));
}
static uint32_t rd32be(const uint8_t *p) { return ((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]); }
static int
bag_parse(const uint8_t *d, int len, struct bag *b)
{
	uint32_t bl;
	struct kbclass t;
	int tin = 0, cidx = -1, vers = 0, nuuid = 0, i;
	const uint8_t *p, *end;

	if (len < 8 + 28 || memcmp(d, "DATA", 4)) return (-1);
	bl = rd32be(d + 4);
	if (bl > (uint32_t)len - 8 || (uint32_t)len - 8 - bl < 28 || memcmp(d + 8 + bl, "SIGN", 4) || rd32be(d + 8 + bl + 4) != 20) return (-1);
	bzero(b, sizeof(*b)); b->used = 1; b->locked = 1; memcpy(b->sign, d + 8 + bl + 8, 20);
	b->raw = malloc(bl ? bl : 1, M_AKS, M_WAITOK); memcpy(b->raw, d + 8, bl); b->rawlen = (int)bl;
	bzero(&t, sizeof(t)); p = d + 8; end = d + 8 + bl;
#define	COMMIT()	do { if (tin) { if (cidx < 1 || cidx >= NCLASS || !t.wl) goto bad; t.have = 1; b->cl[cidx] = t; } bzero(&t, sizeof(t)); tin = 0; cidx = -1; } while (0)
	while (p + 8 <= end) {
		uint32_t l = rd32be(p + 4);
		const uint8_t *v = p + 8;

		if (l > (uint32_t)(end - v)) goto bad;
		if (!memcmp(p, "VERS", 4)) { if (l != 4 || rd32be(v) != KB_VERSION) goto bad; vers = 1; }
		else if (!memcmp(p, "TYPE", 4) && l == 4) b->type = (int)rd32be(v);
		else if (!memcmp(p, "UUID", 4) && l == 16) { if (nuuid++ == 0) memcpy(b->uuid, v, 16); else { COMMIT(); tin = 1; memcpy(t.uuid, v, 16); } }
		else if (!memcmp(p, "HMCK", 4) && l == 40) memcpy(b->hmck, v, 40);
		else if (!memcmp(p, "SALT", 4) && l == 20) memcpy(b->salt, v, 20);
		else if (!memcmp(p, "ITER", 4) && l == 4) b->iter = rd32be(v);
		else if (!memcmp(p, "USID", 4) && l == 16) memcpy(b->usid, v, 16);
		else if (!memcmp(p, "CFGF", 4) && l == 8) b->has_pass = v[7] & 1;
		else if (!memcmp(p, "CLAS", 4) && l == 4 && tin) cidx = (int)rd32be(v);
		else if (!memcmp(p, "WRAP", 4) && l == 4 && tin) t.wrap = (int)rd32be(v);
		else if (!memcmp(p, "KTYP", 4) && l == 4 && tin) t.ktyp = (int)rd32be(v);
		else if (!memcmp(p, "WPKY", 4) && (l == 40 || l == 32) && tin) { memcpy(t.wpky, v, l); t.wl = (int)l; }
		else if (!memcmp(p, "PBKY", 4) && l == 32 && tin) { memcpy(t.pbky, v, 32); t.haspb = 1; }
		p += 8 + l;
	}
	COMMIT();
	if (!vers || !b->iter || b->iter > 10000000) goto bad;
	for (i = 0; i < NCLASS; i++) if (b->cl[i].have) return (0);
bad:
	bag_free(b);
	return (-1);
}
static void
bag_persist_device(void)
{
	uint8_t *buf;
	int l;

	if (bags[0] == NULL) return;
	buf = malloc(BAG_MAX + 4, M_AKS, M_WAITOK | M_ZERO);
	l = bag_serialize(bags[0], buf + 4);
	buf[0] = l >> 24; buf[1] = l >> 16; buf[2] = l >> 8; buf[3] = l;
	aks_file_io(AKS_DEVICE_FILE, buf, BAG_MAX + 4, 1);
	free(buf, M_AKS);
}
static int64_t aks_session;		/* the user id of the caller of the call being served (the stand-in for its audit session) */
static struct bag *
bag_get(int64_t h)
{
	int i;

	aks_uid_init();
	if (h == -1) return (NULL);
	if (h == 0 && aks_session != 0) {	/* the session bag: the bag of the caller's session, if it has one; else the device bag */
		for (i = MAXBAGS - 1; i >= 2; i--) if (bags[i] != NULL && bags[i]->owner == aks_session) return (bags[i]);
	}
	if (h < 2) {					/* the system (device) bag: handle 0, and the handles that libaks's headers give to the session / device / system keychain bags */
		if (bags[0] == NULL) {
			uint8_t *buf = malloc(BAG_MAX + 4, M_AKS, M_WAITOK | M_ZERO);
			struct bag *b = malloc(sizeof(*b), M_AKS, M_WAITOK | M_ZERO);
			int l = 0;

			if (aks_file_io(AKS_DEVICE_FILE, buf, BAG_MAX + 4, 0) == 0)
				l = (int)rd32be(buf);
			if (l > 0 && l <= BAG_MAX && bag_parse(buf + 4, l, b) == 0 && try_unlock(b, NULL, 0) == 0) {
				b->owner = -1; bags[0] = b;		/* the system bag of an earlier boot, opened with no passcode */
			} else {
				bzero(b, sizeof(*b));
				make_bag(b, NULL, 0, 0); b->owner = -1; try_unlock(b, NULL, 0);
				bags[0] = b;
				bag_persist_device();
			}
			free(buf, M_AKS);
		}
		return (bags[0]);
	}
	i = (int)h;
	if (h >= MAXBAGS || bags[i] == NULL) return (NULL);
	return (bags[i]);
}
static int
bag_add(struct bag *nb, int64_t *h)
{
	int i;

	for (i = 2; i < MAXBAGS; i++) if (bags[i] == NULL) { bags[i] = nb; *h = i; return (0); }
	bag_free(nb); free(nb, M_AKS);
	return (KIO_NOMEM);
}

/* ---- the caller ---- */
static bool
aks_caller_ok(struct thread *td, uint32_t sel)
{
	static const char *const any[] = { "com.apple.keystore.device", "com.apple.keystore.console", "com.apple.keystore.keybag.create", "com.apple.keystore.keybag.load",
	    "com.apple.keystore.access-keychain-keys", "com.apple.keystore.config.set", "com.apple.keystore.filevault", "com.apple.keystore.domain.console", "com.apple.keystore.escrow.create" };
	const char *want = NULL;
	size_t i;

	if (aks_entitlements == 0) return (true);
	switch (sel) {
	case 0: case 7: case 0xe: case 0x17: case 0x28: case 0x11: case 0x23: return (true);		/* open, lock state, system, uuid, generation, device state: public */
	case 0xa: case 0xb: case 0x2b: want = "com.apple.keystore.access-keychain-keys"; break;
	case 2: case 3: want = "com.apple.keystore.keybag.create"; break;
	case 4: case 6: case 0x57: want = "com.apple.keystore.keybag.load"; break;
	case 0x1a: case 0x1b: want = "com.apple.keystore.lockassertion"; break;
	case 0xa0: want = "com.apple.keystore.enable_cache_flow"; break;
	default: break;
	}
	if (aks_entitlements == 1 && !darwin_has_signature(td)) return (true);		/* an unsigned program: our own builds of the daemons (no signing tool on the VM) */
	if (want != NULL && darwin_entitled(td, want)) return (true);
	if (want == NULL || sel == 4 || sel == 6)
		for (i = 0; i < nitems(any); i++) if (darwin_entitled(td, any[i])) return (true);
	return (false);
}

/* the caller's memory: passcodes are addresses in the scalars */
static int
user_pw(uint64_t addr, uint64_t len, uint8_t **out, size_t *outl)
{
	uint8_t *b;

	*out = NULL; *outl = 0;
	if (addr == 0 || len == 0) return (0);
	if (len > 1024) return (KIO_BADARG);
	b = malloc(len, M_AKS, M_WAITOK);
	if (copyin((const void *)(uintptr_t)addr, b, len) != 0) { free(b, M_AKS); return (KIO_BADARG); }
	*out = b; *outl = len;
	return (0);
}

int
darwin_aks_call(struct thread *td, uint32_t sel, const uint64_t *sc, uint32_t nsc, const uint8_t *in, uint32_t inlen, uint64_t *osc, uint32_t *nosc, uint8_t *out, uint32_t *outlen)
{
	struct bag *b;
	uint8_t *pw = NULL, *pw2 = NULL;
	size_t pwl = 0, pwl2 = 0;
	uint32_t i, maxout = *outlen, maxosc = *nosc;
	int r = KIO_UNSUPP;

	*nosc = 0; *outlen = 0;
	if (darwin_debug >= 1) {
		printf("darwinator: %s[%d]: AppleKeyStore selector %#x: %u scalars", td->td_proc->p_comm, td->td_proc->p_pid, sel, nsc);
		for (i = 0; i < nsc && i < 12; i++) printf(" %#jx", (uintmax_t)sc[i]);
		printf("; input %u bytes", inlen);
		for (i = 0; i < inlen && i < 16; i++) printf("%s%02x", i ? "" : " ", in[i]);
		printf("; output up to %u scalars, %u bytes\n", maxosc, maxout);
	}
	if (!aks_caller_ok(td, sel)) {
		printf("darwinator: %s[%d]: AppleKeyStore selector %#x refused: no com.apple.keystore entitlement\n", td->td_proc->p_comm, td->td_proc->p_pid, sel);
		return (KIO_NOTPRIV);
	}
	sx_xlock(&aks_mtx);
	aks_uid_init();					/* the device key before any bag is made or opened */
	aks_session = td->td_ucred->cr_uid != 0 ? (int64_t)td->td_ucred->cr_uid : 0;	/* root has no session bag of its own: handle 0 is the device bag for it */
	switch (sel) {
	case 0:						/* open the user client */
		r = KIO_OK; break;
	case 7:						/* aks_get_lock_state(handle) -> state */
		if (nsc < 1 || maxosc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		osc[0] = (b->locked ? STATE_LOCKED : 0) | (b->has_pass ? 0 : STATE_NOPIN) | STATE_BEEN; *nosc = 1; r = KIO_OK; break;
	case 0xe:					/* aks_get_system([handle]) -> the system bag's handle */
		if (maxosc < 1 || bag_get(0) == NULL) { r = KIO_ERROR; break; }
		osc[0] = 0; *nosc = 1; r = KIO_OK; break;
	case 5:						/* aks_set_system: the bag becomes the system bag's replacement: not supported, the system bag is made by the kernel */
		r = KIO_OK; break;
	case 0x17:					/* aks_get_bag_uuid(handle) -> 16 bytes */
		if (nsc < 1 || maxout < 16 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		memcpy(out, b->uuid, 16); *outlen = 16; r = KIO_OK; break;
	case 0x28:					/* aks_generation(handle, option) -> generation */
		if (nsc < 1 || maxosc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		osc[0] = b->gen; *nosc = 1; r = KIO_OK; break;
	case 0x1a:					/* aks_assert_hold(handle, type, timeout) */
		if (nsc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		b->assertions++; r = KIO_OK; break;
	case 0x1b:					/* aks_assert_drop(handle, type) */
		if (nsc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		if (b->assertions > 0) b->assertions--;
		r = KIO_OK; break;
	case 0xa0:					/* aks_enable_cache_flow */
		r = KIO_OK; break;
	case 0xd:					/* aks_lock_bag(handle) */
		if (nsc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		{ int c;
		  if (b->hk_ok) { uint8_t *buf = malloc(BAG_MAX, M_AKS, M_WAITOK); int l = bag_serialize(b, buf);	/* SIGN of what a later unlock checks */
			if (b->raw) free(b->raw, M_AKS);
			b->rawlen = l - 36; b->raw = malloc(b->rawlen, M_AKS, M_WAITOK); memcpy(b->raw, buf + 8, b->rawlen); free(buf, M_AKS); }
		  b->locked = 1; for (c = 0; c < NCLASS; c++) explicit_bzero(b->ck[c], 32); explicit_bzero(b->hk, 32); b->hk_ok = 0; }
		r = KIO_OK; break;
	case 0xc:					/* aks_unlock_bag(handle, passcode address, length, options & 1, options) */
		if (nsc < 3 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		if ((r = user_pw(sc[1], sc[2], &pw, &pwl)) != 0) break;
		r = try_unlock(b, pw, pwl);
		if (r == 0 && b == bags[0]) bag_persist_device();
		break;
	case 2: {					/* aks_create_bag(type, session, passcode address, length, address2, length2, flags) -> handle */
		struct bag *nb;
		int64_t h;

		if (nsc < 4 || maxosc < 1) { r = KIO_BADARG; break; }
		if ((r = user_pw(sc[2], sc[3], &pw, &pwl)) != 0) break;
		nb = malloc(sizeof(*nb), M_AKS, M_WAITOK | M_ZERO);
		make_bag(nb, pw, pwl, (int)sc[0]); nb->owner = (int64_t)sc[1] != -1 ? (int64_t)sc[1] : aks_session; try_unlock(nb, pw, pwl);
		if ((r = bag_add(nb, &h)) == 0) { osc[0] = (uint64_t)h; *nosc = 1; }
		break;
	}
	case 3: {					/* aks_save_bag(handle) -> the bag */
		uint8_t *buf;
		int l;

		if (nsc < 1 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		buf = malloc(BAG_MAX, M_AKS, M_WAITOK | M_ZERO); l = bag_serialize(b, buf);
		if (!b->raw && b->hk_ok) { b->rawlen = l - 36; b->raw = malloc(b->rawlen, M_AKS, M_WAITOK); memcpy(b->raw, buf + 8, b->rawlen); }
		if ((uint32_t)l > maxout) r = KIO_BADARG; else { memcpy(out, buf, l); *outlen = l; r = KIO_OK; }
		free(buf, M_AKS); break;
	}
	case 6: {					/* aks_load_bag(the bag) -> handle */
		struct bag *nb;
		int64_t h;

		if (maxosc < 1) { r = KIO_BADARG; break; }
		nb = malloc(sizeof(*nb), M_AKS, M_WAITOK | M_ZERO);
		if (bag_parse(in, inlen, nb) != 0) { free(nb, M_AKS); r = KIO_DECODE; break; }
		nb->owner = aks_session;
		{ int i2; for (i2 = 2; i2 < MAXBAGS; i2++)		/* the same bag loaded again (securityd's other process, a second load): the handle of the one in the kernel, with its lock state */
			if (bags[i2] != NULL && memcmp(bags[i2]->uuid, nb->uuid, 16) == 0) { bag_free(nb); free(nb, M_AKS); osc[0] = (uint64_t)i2; *nosc = 1; r = KIO_OK; goto loaded; } }
		if ((r = bag_add(nb, &h)) == 0) { osc[0] = (uint64_t)h; *nosc = 1; }
loaded:
		break;
	}
	case 4:						/* aks_unload_bag(handle) */
		if (nsc < 1 || sc[0] < 2 || sc[0] >= MAXBAGS || bags[sc[0]] == NULL) { r = KIO_BADARG; break; }
		bag_free(bags[sc[0]]); free(bags[sc[0]], M_AKS); bags[sc[0]] = NULL; r = KIO_OK; break;
	case 0xa: {					/* aks_wrap_key(handle, class) key -> class used, wrapped key (key + 8) */
		int c;

		if (nsc < 2 || maxosc < 1 || inlen < 16 || inlen % 8 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		c = (int)(sc[1] & 0x1f);
		if (c >= NCLASS || !b->cl[c].have || b->cl[c].ktyp != 0) { r = KIO_NOTFOUND; break; }
		if (b->locked && c != 8 && c != 11) { r = KIO_NOPERM; break; }		/* secd: kAKSReturnNoPermission is "Keychain is locked": errSecInteractionNotAllowed */
		if (maxout < inlen + 8 || kw_wrap(b->ck[c], 32, in, inlen, out)) { r = KIO_BADARG; break; }
		*outlen = inlen + 8; osc[0] = (uint64_t)c; *nosc = 1; r = KIO_OK; break;
	}
	case 0xb: {					/* aks_unwrap_key(handle, class) wrapped key -> key */
		int c;

		if (nsc < 2 || inlen < 24 || inlen % 8 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		c = (int)(sc[1] & 0x1f);
		if (c >= NCLASS || !b->cl[c].have || b->cl[c].ktyp != 0) { r = KIO_NOTFOUND; break; }
		if (b->locked && c != 8 && c != 11) { r = KIO_NOPERM; break; }		/* secd: kAKSReturnNoPermission is "Keychain is locked": errSecInteractionNotAllowed */
		if (maxout < inlen - 8) { r = KIO_BADARG; break; }
		if (kw_unwrap(b->ck[c], 32, in, inlen, out)) { r = KIO_DECODE; break; }
		*outlen = inlen - 8; r = KIO_OK; break;
	}
	case 0xf:					/* aks_change_secret(handle, old passcode address, length, new address, length, ...): scalars 0, 3, 4, 5, 6 of the 12 */
		if (nsc < 7 || (b = bag_get((int32_t)sc[0])) == NULL) { r = KIO_BADARG; break; }
		if ((r = user_pw(sc[3], sc[4], &pw, &pwl)) != 0) break;
		if ((r = user_pw(sc[5], sc[6], &pw2, &pwl2)) != 0) break;
		if (!(pwl == 0 && !b->locked) && (r = try_unlock(b, pw, pwl)) != 0) break;		/* an unlocked bag may be reset without the old passcode (securityd: kb_reset) */
		b->has_pass = pwl2 > 0; read_random(b->salt, 20); seal_all(b, pw2, pwl2); b->gen++;
		if (b == bags[0]) bag_persist_device();
		r = KIO_OK; break;
	default:
		r = sel < 0x100 ? KIO_UNSUPP : KIO_BADARG; break;	/* macOS: a selector past the last one is a bad argument */
	}
	sx_xunlock(&aks_mtx);
	if (pw) { explicit_bzero(pw, pwl); free(pw, M_AKS); }
	if (pw2) { explicit_bzero(pw2, pwl2); free(pw2, M_AKS); }
	return (r);
}
