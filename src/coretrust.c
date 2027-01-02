/*
 * darwinator: certificate (CMS) code signatures, the part CoreTrust has in XNU (com.apple.kext.CoreTrust,
 * CTEvaluateAMFICodeSignatureCMS).  Verifies the SignedData over the code directory (signed attributes, code
 * directory hash agility, RSA PKCS#1 v1.5) and the certificate chain, and says who signed: Apple's software (a
 * platform binary), the Mac App Store, a Developer ID or someone else.  The formats are RFC 5652 and X.509; the Apple
 * object identifiers and the layout of the attributes were read from the signatures of macOS 26.7.2.
 *
 * Only Apple's root anchors an Apple class; it is known here by its SHA-256.  Certificate dates and revocation are not
 * looked at.  Elliptic curve keys are not verified (such a signature counts as "someone else").
 */
#ifdef DCT_USER			/* the test harness (tests/coretrust) */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define	DCT_ALLOC(n)	calloc(1, (n))
#define	DCT_FREE(p)	free(p)
#else
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
static MALLOC_DEFINE(M_DCT, "darwin_coretrust", "certificate signature verification");
#define	DCT_ALLOC(n)	malloc((n), M_DCT, M_WAITOK | M_ZERO)
#define	DCT_FREE(p)	free((p), M_DCT)
#endif

#include "coretrust.h"

#define	DCT_CERTS	8
#define	DCT_LIMBS	128		/* 4096 bit keys */

/* the Apple Root CA certificate, by its SHA-256 */
uint8_t dct_anchor[32] = {
	0xb0, 0xb1, 0x73, 0x0e, 0xcb, 0xc7, 0xff, 0x45, 0x05, 0x14, 0x2c, 0x49, 0xf1, 0x29, 0x5e, 0x6e,
	0xda, 0x6b, 0xca, 0xed, 0x7e, 0x2c, 0x68, 0xc5, 0xbe, 0x91, 0xb5, 0xa1, 0x10, 0x01, 0xf0, 0x24,
};

/* ---- DER ---- */

struct der {
	const uint8_t	*p;
	size_t		n;
};

/* the next element of IN: its tag, contents and (if asked) the whole encoding */
static bool
der_next(struct der *in, int *tag, struct der *body, struct der *whole)
{
	const uint8_t *p = in->p;
	size_t n = in->n, len, h = 2, i;

	if (n < 2 || (p[0] & 0x1f) == 0x1f)
		return (false);
	len = p[1];
	if (len & 0x80) {
		size_t k = len & 0x7f;

		if (k == 0 || k > 3 || n < 2 + k)
			return (false);
		for (len = 0, i = 0; i < k; i++)
			len = len << 8 | p[2 + i];
		h += k;
	}
	if (len > n - h)
		return (false);
	*tag = p[0];
	if (body != NULL) {
		body->p = p + h;
		body->n = len;
	}
	if (whole != NULL) {
		whole->p = p;
		whole->n = h + len;
	}
	in->p = p + h + len;
	in->n = n - h - len;
	return (true);
}

static bool
der_get(struct der *in, int want, struct der *body, struct der *whole)
{
	struct der save = *in;
	int tag;

	if (der_next(in, &tag, body, whole) && tag == want)
		return (true);
	*in = save;
	return (false);
}

static bool
der_is(const struct der *a, const uint8_t *b, size_t n)
{
	return (a->n == n && memcmp(a->p, b, n) == 0);
}
#define	OID_IS(d, o)	der_is((d), (o), sizeof(o))

static const uint8_t oid_signed_data[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
static const uint8_t oid_message_digest[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
static const uint8_t oid_hash_agility[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02 };	/* 1.2.840.113635.100.9.2 */
static const uint8_t oid_sha1[] = { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
static const uint8_t oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint8_t oid_sha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
static const uint8_t oid_rsa[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
static const uint8_t oid_sha1rsa[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 };
static const uint8_t oid_sha256rsa[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
static const uint8_t oid_sha384rsa[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c };
static const uint8_t oid_basic_constraints[] = { 0x55, 0x1d, 0x13 };
/* the marks on Apple's leaf certificates: 1.2.840.113635.100.6.22 (macOS Software Signing), .6.1.9 (Mac App Store), .6.1.13 (Developer ID) */
static const uint8_t oid_software_signing[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x16 };
static const uint8_t oid_app_store[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x01, 0x09 };
static const uint8_t oid_developer_id[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x01, 0x0d };

/* a digest algorithm: our hash type (the code directory's numbers) and its length */
static int
dct_digest(const struct der *oid, size_t *len)
{
	if (OID_IS(oid, oid_sha256))
		return (*len = 32, 2);
	if (OID_IS(oid, oid_sha384))
		return (*len = 48, 4);
	if (OID_IS(oid, oid_sha1))
		return (*len = 20, 1);
	return (0);
}

/* ---- certificates ---- */

struct dct_cert {
	struct der	whole, tbs, issuer, subject, serial, n, e, sig, sigalg;
	bool		ca, store, software, devid;
};

static bool
dct_cert_parse(struct der whole, struct dct_cert *c)
{
	struct der in = whole, cert, tbs, b, alg, spki, ext, exts, one, oid, val, key;
	int tag;

	memset(c, 0, sizeof(*c));
	c->whole = whole;
	if (!der_get(&in, 0x30, &cert, NULL) || !der_get(&cert, 0x30, &tbs, &c->tbs) || !der_get(&cert, 0x30, &alg, NULL) ||
	    !der_get(&alg, 0x06, &c->sigalg, NULL) || !der_get(&cert, 0x03, &c->sig, NULL) || c->sig.n < 2 || c->sig.p[0] != 0)
		return (false);
	c->sig.p++;
	c->sig.n--;
	(void)der_get(&tbs, 0xa0, &b, NULL);			/* version */
	if (!der_get(&tbs, 0x02, &c->serial, NULL) || !der_get(&tbs, 0x30, &b, NULL) || !der_get(&tbs, 0x30, &b, &c->issuer) ||
	    !der_get(&tbs, 0x30, &b, NULL) || !der_get(&tbs, 0x30, &b, &c->subject) || !der_get(&tbs, 0x30, &spki, NULL))
		return (false);
	if (der_get(&spki, 0x30, &alg, NULL) && der_get(&alg, 0x06, &oid, NULL) && OID_IS(&oid, oid_rsa) &&
	    der_get(&spki, 0x03, &key, NULL) && key.n > 1 && key.p[0] == 0) {
		key.p++;
		key.n--;
		if (der_get(&key, 0x30, &b, NULL) && der_get(&b, 0x02, &c->n, NULL) && der_get(&b, 0x02, &c->e, NULL))
			while (c->n.n > 0 && c->n.p[0] == 0) {
				c->n.p++;
				c->n.n--;
			}
	}
	while (der_next(&tbs, &tag, &ext, NULL)) {
		if (tag != 0xa3 || !der_get(&ext, 0x30, &exts, NULL))
			continue;
		while (der_get(&exts, 0x30, &one, NULL)) {
			if (!der_get(&one, 0x06, &oid, NULL))
				return (false);
			(void)der_get(&one, 0x01, &b, NULL);		/* critical */
			if (!der_get(&one, 0x04, &val, NULL))
				return (false);
			if (OID_IS(&oid, oid_basic_constraints))
				c->ca = der_get(&val, 0x30, &b, NULL) && der_get(&b, 0x01, &one, NULL) && one.n == 1 && one.p[0] != 0;
			else if (OID_IS(&oid, oid_software_signing))
				c->software = true;
			else if (OID_IS(&oid, oid_app_store))
				c->store = true;
			else if (OID_IS(&oid, oid_developer_id))
				c->devid = true;
		}
	}
	return (true);
}

/* ---- RSA: s^e mod n by Montgomery multiplication ---- */

struct dct_rsa {
	uint32_t	n[DCT_LIMBS], r2[DCT_LIMBS], s[DCT_LIMBS], x[DCT_LIMBS], y[DCT_LIMBS], t[DCT_LIMBS + 2];
	uint8_t		em[DCT_LIMBS * 4];
};

static int
bn_cmp(const uint32_t *a, const uint32_t *b, int k)
{
	while (k-- > 0)
		if (a[k] != b[k])
			return (a[k] > b[k] ? 1 : -1);
	return (0);
}

static void
bn_sub(uint32_t *a, const uint32_t *b, int k)
{
	uint64_t borrow = 0;
	int i;

	for (i = 0; i < k; i++) {
		uint64_t d = (uint64_t)a[i] - b[i] - borrow;

		a[i] = (uint32_t)d;
		borrow = d >> 63;
	}
}

/* out = a b R^-1 mod n */
static void
bn_mont(uint32_t *out, const uint32_t *a, const uint32_t *b, struct dct_rsa *r, uint32_t n0, int k)
{
	uint32_t *t = r->t;
	int i, j;

	memset(t, 0, (k + 2) * sizeof(*t));
	for (i = 0; i < k; i++) {
		uint64_t c = 0, v;
		uint32_t m;

		for (j = 0; j < k; j++) {
			v = (uint64_t)a[j] * b[i] + t[j] + c;
			t[j] = (uint32_t)v;
			c = v >> 32;
		}
		v = (uint64_t)t[k] + c;
		t[k] = (uint32_t)v;
		t[k + 1] = (uint32_t)(v >> 32);
		m = t[0] * n0;
		v = (uint64_t)m * r->n[0] + t[0];
		c = v >> 32;
		for (j = 1; j < k; j++) {
			v = (uint64_t)m * r->n[j] + t[j] + c;
			t[j - 1] = (uint32_t)v;
			c = v >> 32;
		}
		v = (uint64_t)t[k] + c;
		t[k - 1] = (uint32_t)v;
		t[k] = t[k + 1] + (uint32_t)(v >> 32);
	}
	if (t[k] != 0 || bn_cmp(t, r->n, k) >= 0)
		bn_sub(t, r->n, k);
	memcpy(out, t, k * sizeof(*t));
}

static void
bn_load(uint32_t *a, const uint8_t *p, size_t len, int k)
{
	size_t i;

	memset(a, 0, k * sizeof(*a));
	for (i = 0; i < len; i++)
		a[i / 4] |= (uint32_t)p[len - 1 - i] << (8 * (i % 4));
}

/* is SIG the PKCS#1 v1.5 signature of the digest H (hash type TYPE) by the key of C? */
static bool
dct_rsa_verify(const struct dct_cert *c, struct der sig, int type, const uint8_t *h, size_t hlen)
{
	static const uint8_t di1[] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 };
	static const uint8_t di2[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
	static const uint8_t di4[] = { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 };
	const uint8_t *di = type == 1 ? di1 : type == 2 ? di2 : di4;
	size_t dilen = type == 1 ? sizeof(di1) : type == 2 ? sizeof(di2) : sizeof(di4);
	size_t len = c->n.n, i, pad;
	struct dct_rsa *r;
	uint32_t n0, e = 0;
	int k, j, bit;
	bool ok = false;

	if (len < 128 || len > DCT_LIMBS * 4 || sig.n != len || c->e.n == 0 || c->e.n > 4 || (c->n.p[len - 1] & 1) == 0 || len < dilen + hlen + 11)
		return (false);
	for (i = 0; i < c->e.n; i++)
		e = e << 8 | c->e.p[i];
	if (e < 3)
		return (false);
	k = (len + 3) / 4;
	r = DCT_ALLOC(sizeof(*r));
	bn_load(r->n, c->n.p, len, k);
	bn_load(r->s, sig.p, len, k);
	if (bn_cmp(r->s, r->n, k) >= 0)
		goto out;
	for (n0 = r->n[0], j = 0; j < 4; j++)		/* the inverse of n mod 2^32 */
		n0 *= 2 - r->n[0] * n0;
	n0 = -n0;
	r->r2[0] = 1;					/* R^2 mod n by doubling */
	for (j = 0; j < 2 * 32 * k; j++) {
		uint32_t carry = 0, next;

		for (i = 0; i < (size_t)k; i++) {
			next = r->r2[i] >> 31;
			r->r2[i] = r->r2[i] << 1 | carry;
			carry = next;
		}
		if (carry != 0 || bn_cmp(r->r2, r->n, k) >= 0)
			bn_sub(r->r2, r->n, k);
	}
	bn_mont(r->x, r->s, r->r2, r, n0, k);		/* s R */
	memcpy(r->y, r->x, k * sizeof(*r->y));
	for (bit = 30 - __builtin_clz(e); bit >= 0; bit--) {
		bn_mont(r->y, r->y, r->y, r, n0, k);
		if (e >> bit & 1)
			bn_mont(r->y, r->y, r->x, r, n0, k);
	}
	memset(r->s, 0, k * sizeof(*r->s));
	r->s[0] = 1;
	bn_mont(r->y, r->y, r->s, r, n0, k);		/* out of Montgomery form */
	for (i = 0; i < len; i++)
		r->em[len - 1 - i] = r->y[i / 4] >> (8 * (i % 4));
	/* 00 01 FF..FF 00 DigestInfo digest */
	pad = len - dilen - hlen - 3;
	if (r->em[0] != 0 || r->em[1] != 1 || r->em[2 + pad] != 0)
		goto out;
	for (i = 0; i < pad; i++)
		if (r->em[2 + i] != 0xff)
			goto out;
	ok = memcmp(r->em + 3 + pad, di, dilen) == 0 && memcmp(r->em + 3 + pad + dilen, h, hlen) == 0;
out:
	DCT_FREE(r);
	return (ok);
}

/* does the chain of LEAF among CERTS end in Apple's root? */
static bool
dct_chain(const struct dct_cert *certs, int ncerts, const struct dct_cert *leaf)
{
	const struct dct_cert *c = leaf;
	uint8_t h[48];
	int depth, i, type;
	size_t hlen;

	for (depth = 0; depth < DCT_CERTS; depth++) {
		dct_hash(2, c->whole.p, c->whole.n, h);
		if (memcmp(h, dct_anchor, 32) == 0)
			return (depth > 0);
		if (OID_IS(&c->sigalg, oid_sha256rsa))
			type = 2, hlen = 32;
		else if (OID_IS(&c->sigalg, oid_sha1rsa))
			type = 1, hlen = 20;
		else if (OID_IS(&c->sigalg, oid_sha384rsa))
			type = 4, hlen = 48;
		else
			return (false);
		dct_hash(type, c->tbs.p, c->tbs.n, h);
		for (i = 0; i < ncerts; i++)
			if (&certs[i] != c && certs[i].ca && der_is(&certs[i].subject, c->issuer.p, c->issuer.n) &&
			    dct_rsa_verify(&certs[i], c->sig, type, h, hlen))
				break;
		if (i == ncerts)
			return (false);
		c = &certs[i];
	}
	return (false);
}

/* ---- the SignedData ---- */

/* the value of the signed attribute OID: the first element of its SET */
static bool
dct_attribute(struct der attrs, const uint8_t *oid, size_t oidlen, struct der *set)
{
	struct der a, o;

	while (der_get(&attrs, 0x30, &a, NULL))
		if (der_get(&a, 0x06, &o, NULL) && der_is(&o, oid, oidlen))
			return (der_get(&a, 0x31, set, NULL));
	return (false);
}

static int
dct_signed_data(struct der cms, struct dct_cert *certs, const void *cd, size_t cdlen, const void *primary, size_t plen, const char **why)
{
	struct der ci, oid, x, sd, set, signers, si, sid, issuer, serial, alg, attrs, whole, sig, v, body;
	const struct dct_cert *leaf = NULL;
	int tag, ncerts = 0, type, i;
	size_t hlen;
	uint8_t h[48], *buf;

	*why = "the certificate signature cannot be read";
	if (!der_get(&cms, 0x30, &ci, NULL) || !der_get(&ci, 0x06, &oid, NULL) || !OID_IS(&oid, oid_signed_data) ||
	    !der_get(&ci, 0xa0, &x, NULL) || !der_get(&x, 0x30, &sd, NULL) || !der_get(&sd, 0x02, &v, NULL) ||
	    !der_get(&sd, 0x31, &v, NULL) || !der_get(&sd, 0x30, &v, NULL))
		return (DCT_BROKEN);
	if (der_get(&sd, 0xa0, &set, NULL))
		while (ncerts < DCT_CERTS && der_next(&set, &tag, NULL, &whole))
			if (tag == 0x30 && dct_cert_parse(whole, &certs[ncerts]))
				ncerts++;
	(void)der_get(&sd, 0xa1, &v, NULL);
	if (!der_get(&sd, 0x31, &signers, NULL) || !der_get(&signers, 0x30, &si, NULL) || !der_get(&si, 0x02, &v, NULL) ||
	    !der_get(&si, 0x30, &sid, NULL) || !der_get(&sid, 0x30, &v, &issuer) || !der_get(&sid, 0x02, &serial, NULL) ||
	    !der_get(&si, 0x30, &alg, NULL) || !der_get(&alg, 0x06, &oid, NULL) || !der_get(&si, 0xa0, &attrs, &whole) ||
	    !der_get(&si, 0x30, &v, NULL) || !der_get(&si, 0x04, &sig, NULL))
		return (DCT_BROKEN);
	if ((type = dct_digest(&oid, &hlen)) == 0) {
		*why = "an unknown digest in the certificate signature";
		return (DCT_BROKEN);
	}
	/* the signature speaks for the primary code directory, and through hash agility for the others */
	*why = "the certificate signature is of another code directory";
	dct_hash(type, primary, plen, h);
	if (!dct_attribute(attrs, oid_message_digest, sizeof(oid_message_digest), &set) || !der_get(&set, 0x04, &v, NULL) || !der_is(&v, h, hlen))
		return (DCT_BROKEN);
	if (cd != primary) {
		bool found = false;
		struct der rest = attrs, a, o;

		while (!found && der_get(&rest, 0x30, &a, NULL)) {
			if (!der_get(&a, 0x06, &o, NULL) || !OID_IS(&o, oid_hash_agility) || !der_get(&a, 0x31, &set, NULL))
				continue;
			while (!found && der_get(&set, 0x30, &body, NULL)) {
				size_t l;
				int t;

				if (!der_get(&body, 0x06, &o, NULL) || !der_get(&body, 0x04, &v, NULL) || (t = dct_digest(&o, &l)) == 0)
					continue;
				dct_hash(t, cd, cdlen, h);
				found = der_is(&v, h, l);
			}
		}
		if (!found)
			return (DCT_BROKEN);
	}
	for (i = 0; i < ncerts; i++)
		if (der_is(&certs[i].issuer, issuer.p, issuer.n) && der_is(&certs[i].serial, serial.p, serial.n))
			leaf = &certs[i];
	*why = "the signer's certificate is missing";
	if (leaf == NULL)
		return (DCT_BROKEN);
	*why = NULL;
	if (leaf->n.n == 0)		/* not an RSA key: not verified, so nobody in particular */
		return (DCT_OTHER);
	/* signed is the attributes as a SET, not as the [0] they are stored as */
	buf = DCT_ALLOC(whole.n);
	memcpy(buf, whole.p, whole.n);
	buf[0] = 0x31;
	dct_hash(type, buf, whole.n, h);
	DCT_FREE(buf);
	if (!dct_rsa_verify(leaf, sig, type, h, hlen)) {
		*why = "the certificate signature is wrong";
		return (DCT_BROKEN);
	}
	if (!dct_chain(certs, ncerts, leaf))
		return (DCT_OTHER);
	return (leaf->software ? DCT_APPLE_SOFTWARE : leaf->store ? DCT_APP_STORE : leaf->devid ? DCT_DEVELOPER_ID : DCT_APPLE_OTHER);
}

int
dct_evaluate(const void *cms, size_t len, const void *cd, size_t cdlen, const void *primary, size_t plen, const char **why)
{
	struct der in = { cms, len };
	struct dct_cert *certs = DCT_ALLOC(DCT_CERTS * sizeof(*certs));
	int r = dct_signed_data(in, certs, cd, cdlen, primary, plen, why);

	DCT_FREE(certs);
	return (r);
}
