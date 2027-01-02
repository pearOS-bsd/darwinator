/*
 * darwinator: code signature verification and the AMFI policy.
 *
 * Behaviour sources: XNU (bsd/kern/ubc_subr.c cs_validate_csblob / cs_validate_codedirectory, osfmk/kern/cs_blobs.h),
 * AppleMobileFileIntegrity of macOS 26.7.2 (_vnode_check_signature, processEntitlements and its entitlement lists) and
 * csops measurements on that system.  See the docs of pearOS, development/CODE-SIGNING.md.
 *
 * kern.darwinator.amfi: 0 = signatures are not verified, 1 = (default) report: everything is verified and what would
 * be refused is logged, nothing is refused, 2 = enforce.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/endian.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/signalvar.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>
#include <crypto/sha1.h>
#include <crypto/sha2/sha256.h>
#include <crypto/sha2/sha384.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "codesign.h"
#include "coretrust.h"

static MALLOC_DEFINE(M_DCS, "darwin_cs", "Mach-O code signatures");

#define	BE32(p)			be32dec(p)
#define	CSMAGIC_SUPERBLOB	0xfade0cc0
#define	CSMAGIC_CODEDIRECTORY	0xfade0c02
#define	CSMAGIC_ENTITLEMENTS	0xfade7171
#define	CSMAGIC_DER_ENTITLEMENTS 0xfade7172
#define	CSMAGIC_BLOBWRAPPER	0xfade0b01
#define	CSSLOT_CODEDIRECTORY	0
#define	CSSLOT_REQUIREMENTS	2
#define	CSSLOT_ENTITLEMENTS	5
#define	CSSLOT_DER_ENTITLEMENTS	7
#define	CSSLOT_ALTERNATE	0x1000
#define	CSSLOT_ALTERNATE_LIMIT	0x1005
#define	CSSLOT_SIGNATURE	0x10000
#define	CS_ALLOWED_MACHO	(DCS_ADHOC | DCS_HARD | DCS_KILL | 0x400 | DCS_RESTRICT | 0x1000 | DCS_REQUIRE_LV | DCS_RUNTIME | DCS_LINKER_SIGNED)

#define	DCS_MAXBLOB		(8 * 1024 * 1024)
#define	DCS_CHUNK		(64 * 1024)

struct darwin_cs {
	u_int		refs;
	const char	*invalid;	/* NULL: the signature and every page hash are right */
	uint8_t		cdhash[DCS_CDHASH_LEN];
	uint8_t		hashtype;
	uint32_t	cdflags;
	char		ident[256];
	char		team[32];
	uint8_t		*blob;		/* the SuperBlob */
	size_t		blen;
	uint32_t	ent, entlen, der, derlen;	/* offsets in blob (0: none) */
	int8_t		signer;		/* of the certificate signature (coretrust.h); 0: ad hoc */
	uint8_t		cdplatform;	/* the platform byte of the code directory */
	uint32_t	cms, cmslen;	/* the SignedData in blob (0: none) */
	uint32_t	primary, primarylen;	/* the code directory of slot 0 */
	bool		restricted;	/* an entitlement that only a platform binary or a provisioned one may have */
	bool		resflag;	/* CS_RESTRICT */
	bool		amfiflags;	/* app-sandbox, app-protection: CS_KILL */
	bool		get_task_allow;
	bool		soft;		/* com.apple.application-identifier, application groups: validated, no restriction */
	uint64_t	slice;
};

static int darwin_amfi = 1;
static int
darwin_amfi_sysctl(SYSCTL_HANDLER_ARGS)
{
	int v = darwin_amfi, error = sysctl_handle_int(oidp, &v, 0, req);

	if (error != 0 || req->newptr == NULL)
		return (error);
	if (v < 0 || v > 2)
		return (EINVAL);
	if (darwin_amfi == 2 && v != 2)		/* enforcement cannot be taken back while the system runs, as on a Mac */
		return (EPERM);
	darwin_amfi = v;
	return (0);
}
SYSCTL_DECL(_kern_darwinator);
SYSCTL_PROC(_kern_darwinator, OID_AUTO, amfi, CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, NULL, 0, darwin_amfi_sysctl, "I",
    "code signing: 0 = not verified, 1 = verified and reported (default), 2 = enforced (cannot be lowered again)");
static u_long darwin_cs_violations;
SYSCTL_ULONG(_kern_darwinator, OID_AUTO, amfi_violations, CTLFLAG_RD, &darwin_cs_violations, 0, "programs and libraries that enforcement refuses (or would refuse)");

/* ---- the trust cache: the cdhashes of the platform binaries (format of Apple's trust caches, version 1) ---- */

struct dcs_tc_entry {
	uint8_t	cdhash[DCS_CDHASH_LEN];
	uint8_t	hashtype;
	uint8_t	flags;
} __packed;

struct dcs_tc_head {
	uint32_t	version;
	uint8_t		uuid[16];
	uint32_t	count;
} __packed;

struct dcs_tc {
	SLIST_ENTRY(dcs_tc) link;
	uint32_t	count;
	struct dcs_tc_entry e[];
};

static SLIST_HEAD(, dcs_tc) dcs_tcs = SLIST_HEAD_INITIALIZER(dcs_tcs);
static struct sx dcs_tc_sx;
static u_int dcs_tc_total;
static int dcs_tc_locked;
SYSCTL_UINT(_kern_darwinator, OID_AUTO, trustcache_entries, CTLFLAG_RD, &dcs_tc_total, 0, "cdhashes in the trust caches");

static int
dcs_tc_add(const void *data, size_t len)
{
	const struct dcs_tc_head *h = data;
	struct dcs_tc *tc;
	uint32_t n;

	if (len < sizeof(*h) || le32toh(h->version) != 1)
		return (EINVAL);
	n = le32toh(h->count);
	if (n > 1000000 || len != sizeof(*h) + (size_t)n * sizeof(struct dcs_tc_entry))
		return (EINVAL);
	tc = malloc(sizeof(*tc) + (size_t)n * sizeof(struct dcs_tc_entry), M_DCS, M_WAITOK);
	tc->count = n;
	memcpy(tc->e, h + 1, (size_t)n * sizeof(struct dcs_tc_entry));
	sx_xlock(&dcs_tc_sx);
	SLIST_INSERT_HEAD(&dcs_tcs, tc, link);
	dcs_tc_total += n;
	sx_xunlock(&dcs_tc_sx);
	return (0);
}

static bool
dcs_tc_lookup(const uint8_t *cdhash)
{
	struct dcs_tc *tc;
	bool found = false;

	sx_slock(&dcs_tc_sx);
	SLIST_FOREACH(tc, &dcs_tcs, link) {
		uint32_t lo = 0, hi = tc->count;

		while (lo < hi && !found) {		/* the entries of a trust cache are sorted */
			uint32_t mid = lo + (hi - lo) / 2;
			int c = memcmp(cdhash, tc->e[mid].cdhash, DCS_CDHASH_LEN);

			if (c == 0)
				found = true;
			else if (c < 0)
				hi = mid;
			else
				lo = mid + 1;
		}
		if (found)
			break;
	}
	sx_sunlock(&dcs_tc_sx);
	return (found);
}

static int
dcs_tc_load_file(struct thread *td, const char *path)
{
	struct nameidata nd;
	struct vattr va;
	uint8_t *buf = NULL;
	ssize_t resid = 0;
	size_t len = 0;
	int flags = FREAD, error;

	NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, path);
	error = vn_open(&nd, &flags, 0, NULL);
	if (error != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	error = nd.ni_vp->v_type != VREG ? EINVAL : VOP_GETATTR(nd.ni_vp, &va, td->td_ucred);
	if (error == 0 && (va.va_size < sizeof(struct dcs_tc_head) || va.va_size > 32 * 1024 * 1024))
		error = EINVAL;
	if (error == 0) {
		len = va.va_size;
		buf = malloc(len, M_DCS, M_WAITOK);
		error = vn_rdwr(UIO_READ, nd.ni_vp, buf, len, 0, UIO_SYSSPACE, IO_NODELOCKED, td->td_ucred, NOCRED, &resid, td);
		if (error == 0 && resid != 0)
			error = EIO;
	}
	VOP_UNLOCK(nd.ni_vp);
	(void)vn_close(nd.ni_vp, FREAD, td->td_ucred, td);
	if (error == 0)
		error = dcs_tc_add(buf, len);
	free(buf, M_DCS);
	return (error);
}

static int
dcs_tc_load_sysctl(SYSCTL_HANDLER_ARGS)
{
	char *path = malloc(MAXPATHLEN, M_DCS, M_WAITOK | M_ZERO);
	int error = sysctl_handle_string(oidp, path, MAXPATHLEN, req);

	if (error == 0 && req->newptr != NULL)
		error = dcs_tc_locked != 0 || securelevel_gt(req->td->td_ucred, 0) != 0 ? EPERM : dcs_tc_load_file(req->td, path);
	free(path, M_DCS);
	return (error);
}
SYSCTL_PROC(_kern_darwinator, OID_AUTO, trustcache_load, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, dcs_tc_load_sysctl, "A",
    "write the path of a trust cache file to add it (root, until trustcache_lock is set)");

static int
dcs_tc_lock_sysctl(SYSCTL_HANDLER_ARGS)
{
	int v = dcs_tc_locked, error = sysctl_handle_int(oidp, &v, 0, req);

	if (error == 0 && req->newptr != NULL) {
		if (v == 0 && dcs_tc_locked != 0)
			return (EPERM);
		dcs_tc_locked = v != 0;
	}
	return (error);
}
SYSCTL_PROC(_kern_darwinator, OID_AUTO, trustcache_lock, CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, NULL, 0, dcs_tc_lock_sysctl, "I", "1: no more trust caches can be loaded");

/* ---- entitlements ---- */

/* Apple's lists (AppleMobileFileIntegrity 26.7.2): what every signature may claim, what is soft, what sets no CS_RESTRICT */
static const struct dcs_key {
	const char	*s;
	bool		prefix;
} dcs_soft[] = {
	{ "com.apple.application-identifier", false }, { "com.apple.security.application-groups", true }, { NULL, false }
}, dcs_flagged[] = {
	{ "com.apple.security.app-protection", false }, { "com.apple.security.app-sandbox", false }, { NULL, false }
}, dcs_unrestricted[] = {
	{ "com.apple.private.signing-identifier", false }, { "com.apple.security.", true }, { "com.apple.developer.hardened-process", false },
	{ "com.apple.developer.hardened-process.", true }, { NULL, false }
}, dcs_norestrict[] = {
	{ "com.apple.developer.", true }, { "keychain-access-groups", false }, { "com.apple.private.dark-wake-", true },
	{ "com.apple.private.aps-connection-initiate", false }, { "com.apple.private.icloud-account-access", false },
	{ "com.apple.private.cloudkit.masquerade", false }, { "com.apple.private.mailservice.delivery", false },
	{ "com.apple.tcc.delegated-services", false }, { "beta-reports-active", true }, { NULL, false }
};

static bool
dcs_key_in(const struct dcs_key *l, const char *key, size_t klen)
{
	for (; l->s != NULL; l++) {
		size_t n = strlen(l->s);

		if ((l->prefix ? klen >= n : klen == n) && memcmp(key, l->s, n) == 0)
			return (true);
	}
	return (false);
}

/*
 * The keys of the top dictionary of an entitlements plist (XML).  each() gets the key and whether its value is <true/>.
 * false: the text is not well formed.
 */
static bool
dcs_plist_keys(const char *p, size_t len, void (*each)(const char *, size_t, bool, void *), void *arg)
{
	const char *end = p + len, *key = NULL;
	size_t klen = 0;
	int depth = 0, dictdepth = 0;

	while (p < end) {
		const char *tag, *close;
		size_t tlen;
		bool closing, empty;

		if (*p != '<') {
			p++;
			continue;
		}
		if (end - p >= 4 && memcmp(p, "<!--", 4) == 0) {
			for (p += 4; end - p >= 3 && memcmp(p, "-->", 3) != 0; p++)
				;
			if (end - p < 3)
				return (false);
			p += 3;
			continue;
		}
		close = memchr(p, '>', end - p);
		if (close == NULL)
			return (false);
		tag = p + 1;
		p = close + 1;
		if (*tag == '?' || *tag == '!')
			continue;
		closing = *tag == '/';
		if (closing)
			tag++;
		empty = close > tag && close[-1] == '/';
		for (tlen = 0; tag + tlen < close && tag[tlen] != ' ' && tag[tlen] != '/' && tag[tlen] != '\t' && tag[tlen] != '\n'; tlen++)
			;
		if (closing) {
			if (--depth < 0)
				return (false);
			if (dictdepth != 0 && depth < dictdepth)
				return (key == NULL);		/* the top dictionary ends */
			continue;
		}
		if (dictdepth == 0) {
			if (tlen == 4 && memcmp(tag, "dict", 4) == 0) {
				if (empty)
					return (true);
				dictdepth = ++depth;
				continue;
			}
		} else if (depth == dictdepth) {
			if (tlen == 3 && memcmp(tag, "key", 3) == 0 && !empty) {
				const char *s = p;

				if (key != NULL)
					return (false);
				while (p < end && *p != '<')
					p++;
				if (end - p < 6 || memcmp(p, "</key>", 6) != 0)
					return (false);
				key = s;
				klen = p - s;
				p += 6;
				continue;
			}
			if (key == NULL)
				return (false);
			each(key, klen, empty && tlen == 4 && memcmp(tag, "true", 4) == 0, arg);
			key = NULL;
		}
		if (!empty)
			depth++;
	}
	return (false);
}

static void
dcs_classify(const char *key, size_t klen, bool istrue, void *arg)
{
	struct darwin_cs *cs = arg;

	if (istrue && klen == 33 && memcmp(key, "com.apple.security.get-task-allow", 33) == 0)
		cs->get_task_allow = true;
	if (dcs_key_in(dcs_soft, key, klen)) {
		cs->soft = true;
		return;
	}
	if (dcs_key_in(dcs_flagged, key, klen)) {
		cs->amfiflags = true;
		return;
	}
	if (dcs_key_in(dcs_unrestricted, key, klen))
		return;
	cs->restricted = true;
	if (!dcs_key_in(dcs_norestrict, key, klen))
		cs->resflag = true;
}

struct dcs_want {
	const char	*key;
	bool		yes;
};

static void
dcs_wanted(const char *key, size_t klen, bool istrue, void *arg)
{
	struct dcs_want *w = arg;

	if (strlen(w->key) == klen && memcmp(w->key, key, klen) == 0)
		w->yes = istrue;
}

static bool
dcs_ent_true(const struct darwin_cs *cs, const char *key)
{
	struct dcs_want w = { key, false };

	return (cs->ent != 0 && dcs_plist_keys((const char *)cs->blob + cs->ent + 8, cs->entlen - 8, dcs_wanted, &w) && w.yes);
}

/* ---- hashes ---- */

union dcs_ctx {
	SHA1_CTX	s1;
	SHA256_CTX	s256;
	SHA384_CTX	s384;
};

/* the size of a hash in the code directory for its type (0: unknown type) and the rank among alternate directories */
static int
dcs_hashsize(uint8_t type)
{
	return (type == 1 ? 20 : type == 2 ? 32 : type == 3 ? 20 : type == 4 ? 48 : 0);
}

static int
dcs_rank(uint8_t type)
{
	return (type == 1 ? 1 : type == 3 ? 2 : type == 2 ? 3 : type == 4 ? 4 : 0);
}

static void
dcs_init(union dcs_ctx *c, uint8_t type)
{
	if (type == 1)
		SHA1Init(&c->s1);
	else if (type == 4)
		SHA384_Init(&c->s384);
	else
		SHA256_Init(&c->s256);
}

static void
dcs_update(union dcs_ctx *c, uint8_t type, const void *d, size_t n)
{
	if (type == 1)
		SHA1Update(&c->s1, d, n);
	else if (type == 4)
		SHA384_Update(&c->s384, d, n);
	else
		SHA256_Update(&c->s256, d, n);
}

static void
dcs_final(union dcs_ctx *c, uint8_t type, uint8_t out[48])
{
	if (type == 1)
		SHA1Final(out, &c->s1);
	else if (type == 4)
		SHA384_Final(out, &c->s384);
	else
		SHA256_Final(out, &c->s256);
}

static void
dcs_hash(uint8_t type, const void *d, size_t n, uint8_t out[48])
{
	union dcs_ctx c;

	dcs_init(&c, type);
	dcs_update(&c, type, d, n);
	dcs_final(&c, type, out);
}

/* ---- reading and verifying one slice ---- */

static int
dcs_read(struct vnode *vp, void *buf, size_t len, off_t off, struct thread *td)
{
	ssize_t resid = 0;
	int error = vn_rdwr(UIO_READ, vp, buf, len, off, UIO_SYSSPACE, 0, td->td_ucred, NOCRED, &resid, td);

	return (error != 0 ? error : resid != 0 ? ENOEXEC : 0);
}

/* the header of the slice at base: where the signature is, and how far the segments that hold code and data reach */
static int
dcs_macho(struct vnode *vp, off_t base, struct thread *td, uint32_t *sigoff, uint32_t *sigsize, uint64_t *segend)
{
	uint8_t hdr[32], *lc;
	uint32_t ncmds, size, o, i;
	int error;

	*sigoff = *sigsize = 0;
	*segend = 0;
	error = dcs_read(vp, hdr, sizeof(hdr), base, td);
	if (error != 0 || le32dec(hdr) != 0xfeedfacf)
		return (ENOENT);
	ncmds = le32dec(hdr + 16);
	size = le32dec(hdr + 20);
	if (size == 0 || size > 1024 * 1024)
		return (ENOENT);
	lc = malloc(size, M_DCS, M_WAITOK);
	error = dcs_read(vp, lc, size, base + 32, td);
	for (o = 0, i = 0; error == 0 && i < ncmds && o + 8 <= size; i++) {
		uint32_t cmd = le32dec(lc + o), sz = le32dec(lc + o + 4);

		if (sz < 8 || sz > size - o)
			break;
		if (cmd == 0x1d && sz >= 16) {
			*sigoff = le32dec(lc + o + 8);
			*sigsize = le32dec(lc + o + 12);
		} else if (cmd == 0x19 && sz >= 72 && strncmp((const char *)lc + o + 8, "__LINKEDIT", 16) != 0) {
			uint64_t end = le64dec(lc + o + 40) + le64dec(lc + o + 48);

			if (le64dec(lc + o + 48) != 0 && end > *segend)
				*segend = end;
		}
		o += sz;
	}
	free(lc, M_DCS);
	return (error != 0 ? ENOENT : *sigoff == 0 || *sigsize < 12 || *sigsize > 64 * 1024 * 1024 ? ENOENT : 0);
}

/* the blobs of the SuperBlob, the best code directory and the special slots */
static const char *
dcs_parse(struct darwin_cs *cs, const uint8_t **cdp, size_t *cdlenp)
{
	const uint8_t *b = cs->blob, *cd = NULL, *blobs[8] = { NULL };
	size_t blen[8] = { 0 }, cdlen = 0;
	uint32_t count, i, version, hashoff, nspecial, ncode, identoff, hs;
	int best = 0, slot;
	bool primary = false;

	count = BE32(b + 8);
	if (count > (cs->blen - 12) / 8)
		return ("bad blob index");
	for (i = 0; i < count; i++) {
		uint32_t type = BE32(b + 12 + i * 8), off = BE32(b + 16 + i * 8), magic, len;

		if (off > cs->blen || cs->blen - off < 8)
			return ("blob outside the signature");
		magic = BE32(b + off);
		len = BE32(b + off + 4);
		if (len < 8 || len > cs->blen - off)
			return ("bad blob length");
		if (type == CSSLOT_CODEDIRECTORY || (type >= CSSLOT_ALTERNATE && type < CSSLOT_ALTERNATE_LIMIT)) {
			if (magic != CSMAGIC_CODEDIRECTORY || len < 44)
				return ("bad code directory");
			if (type == CSSLOT_CODEDIRECTORY) {
				primary = true;
				cs->primary = off;
				cs->primarylen = len;
			}
			if (dcs_rank(b[off + 37]) > best) {
				best = dcs_rank(b[off + 37]);
				cd = b + off;
				cdlen = len;
			} else if (best != 0 && dcs_rank(b[off + 37]) == best)
				return ("two code directories of one hash type");
		} else if (type < 8) {
			if (blobs[type] != NULL)
				return ("a slot twice");
			if ((type == CSSLOT_ENTITLEMENTS && magic != CSMAGIC_ENTITLEMENTS) || (type == CSSLOT_DER_ENTITLEMENTS && magic != CSMAGIC_DER_ENTITLEMENTS))
				return ("bad entitlements blob");
			blobs[type] = b + off;
			blen[type] = len;
		} else if (type == CSSLOT_SIGNATURE && magic == CSMAGIC_BLOBWRAPPER && len > 8) {
			cs->cms = off + 8;
			cs->cmslen = len - 8;
		}
	}
	if (!primary || cd == NULL)
		return ("no usable code directory");
	*cdp = cd;
	*cdlenp = cdlen;
	version = BE32(cd + 8);
	cs->cdflags = BE32(cd + 12);
	hashoff = BE32(cd + 16);
	identoff = BE32(cd + 20);
	nspecial = BE32(cd + 24);
	ncode = BE32(cd + 28);
	cs->hashtype = cd[37];
	cs->cdplatform = cd[38];
	hs = cd[36];
	if (version < 0x20001 || version > 0x2f000 || (int)hs != dcs_hashsize(cs->hashtype))
		return ("code directory version or hash size");
	if (hashoff > cdlen || nspecial > hashoff / hs || ncode > (cdlen - hashoff) / hs)
		return ("hash slots outside the code directory");
	if (identoff < 44 || identoff >= cdlen || memchr(cd + identoff, 0, cdlen - identoff) == NULL)
		return ("bad identifier");
	strlcpy(cs->ident, (const char *)cd + identoff, sizeof(cs->ident));
	if (version >= 0x20200 && cdlen >= 52 && BE32(cd + 48) != 0) {
		uint32_t to = BE32(cd + 48);

		if (to >= cdlen || memchr(cd + to, 0, cdlen - to) == NULL)
			return ("bad team identifier");
		strlcpy(cs->team, (const char *)cd + to, sizeof(cs->team));
	}
	/* the blobs that the directory speaks for must have the hash it says */
	for (slot = CSSLOT_REQUIREMENTS; slot <= CSSLOT_DER_ENTITLEMENTS; slot++) {
		static const uint8_t zero[48];
		uint8_t h[48];

		if (slot != CSSLOT_REQUIREMENTS && slot != CSSLOT_ENTITLEMENTS && slot != CSSLOT_DER_ENTITLEMENTS)
			continue;
		if (blobs[slot] == NULL) {
			if (slot != CSSLOT_REQUIREMENTS && (uint32_t)slot <= nspecial && memcmp(cd + hashoff - slot * hs, zero, hs) != 0)
				return ("the entitlements are missing");
			continue;
		}
		if ((uint32_t)slot > nspecial)
			return ("a blob that the code directory does not cover");
		dcs_hash(cs->hashtype, blobs[slot], blen[slot], h);
		if (memcmp(h, cd + hashoff - slot * hs, hs) != 0)
			return ("a blob does not match its hash");
	}
	if (blobs[CSSLOT_ENTITLEMENTS] != NULL) {
		cs->ent = blobs[CSSLOT_ENTITLEMENTS] - cs->blob;
		cs->entlen = blen[CSSLOT_ENTITLEMENTS];
	}
	if (blobs[CSSLOT_DER_ENTITLEMENTS] != NULL) {
		cs->der = blobs[CSSLOT_DER_ENTITLEMENTS] - cs->blob;
		cs->derlen = blen[CSSLOT_DER_ENTITLEMENTS];
	}
	return (NULL);
}

static const char *
dcs_pages(struct darwin_cs *cs, struct vnode *vp, off_t base, const uint8_t *cd, uint32_t sigoff, uint64_t segend, struct thread *td)
{
	uint32_t version = BE32(cd + 8), hashoff = BE32(cd + 16), ncode = BE32(cd + 28), hs = cd[36], i;
	uint64_t limit = BE32(cd + 32), done = 0;
	uint32_t shift = cd[39];
	size_t page;
	const char *why = NULL;
	uint8_t *buf;

	if (version >= 0x20300 && BE32(cd + 4) >= 64 && be64dec(cd + 56) != 0)
		limit = be64dec(cd + 56);
	if (version >= 0x20100 && BE32(cd + 4) >= 48 && BE32(cd + 44) != 0)
		return ("scatter vector");
	if (shift != 0 && (shift < 12 || shift > 16))
		return ("page size");
	/* everything that can be mapped as code or data is under the signature */
	if (limit < sigoff || limit < segend || limit > (uint64_t)sigoff + 16)
		return ("the signed range does not cover the file");
	page = shift == 0 ? 0 : (size_t)1 << shift;
	if (page == 0 ? ncode != 1 : ncode != howmany(limit, page))
		return ("number of page hashes");
	buf = malloc(DCS_CHUNK, M_DCS, M_WAITOK);
	for (i = 0; i < ncode && why == NULL; i++) {
		uint64_t n = page == 0 ? limit : MIN((uint64_t)page, limit - done), left;
		union dcs_ctx c;
		uint8_t h[48];

		dcs_init(&c, cs->hashtype);
		for (left = n; left > 0;) {
			size_t r = MIN(left, DCS_CHUNK);

			if (dcs_read(vp, buf, r, base + done, td) != 0) {
				why = "the file cannot be read";
				break;
			}
			dcs_update(&c, cs->hashtype, buf, r);
			done += r;
			left -= r;
		}
		dcs_final(&c, cs->hashtype, h);
		if (why == NULL && memcmp(h, cd + hashoff + (size_t)i * hs, hs) != 0)
			why = "a page does not match its hash";
	}
	free(buf, M_DCS);
	return (why);
}

static void
dcs_free(struct darwin_cs *cs)
{
	free(cs->blob, M_DCS);
	free(cs, M_DCS);
}

void
darwin_cs_rele(struct darwin_cs *cs)
{
	if (cs != NULL && refcount_release(&cs->refs))
		dcs_free(cs);
}

void
dct_hash(int type, const void *d, size_t n, uint8_t out[48])
{
	dcs_hash(type, d, n, out);
}

/* a platform binary: in a trust cache, or Apple's own software by its certificate (on a Mac: CoreTrust's policy flags) */
static bool
dcs_platform(const struct darwin_cs *cs)
{
	return (dcs_tc_lookup(cs->cdhash) || (cs->signer == DCT_APPLE_SOFTWARE && cs->cdplatform != 0));
}

/* restricted entitlements are honoured for platform binaries and for what the Mac App Store signed */
static bool
dcs_may_restrict(const struct darwin_cs *cs, bool platform)
{
	return (platform || cs->signer == DCT_APP_STORE);
}

/* NULL: no signature.  The vnode is not locked. */
static struct darwin_cs *
dcs_verify(struct vnode *vp, off_t base, struct thread *td)
{
	struct darwin_cs *cs;
	uint32_t sigoff, sigsize;
	uint64_t segend;
	const uint8_t *cd = NULL;
	size_t cdlen = 0;
	uint8_t sh[12], h[48];

	if (dcs_macho(vp, base, td, &sigoff, &sigsize, &segend) != 0)
		return (NULL);
	if (dcs_read(vp, sh, sizeof(sh), base + sigoff, td) != 0 || BE32(sh) != CSMAGIC_SUPERBLOB)
		return (NULL);
	cs = malloc(sizeof(*cs), M_DCS, M_WAITOK | M_ZERO);
	refcount_init(&cs->refs, 1);
	cs->slice = base;
	cs->blen = BE32(sh + 4);
	if (cs->blen < 12 || cs->blen > sigsize || cs->blen > DCS_MAXBLOB) {
		cs->blen = 0;
		cs->invalid = "signature length";
		return (cs);
	}
	cs->blob = malloc(cs->blen, M_DCS, M_WAITOK);
	if (dcs_read(vp, cs->blob, cs->blen, base + sigoff, td) != 0) {
		cs->invalid = "the signature cannot be read";
		return (cs);
	}
	cs->invalid = dcs_parse(cs, &cd, &cdlen);
	if (cd != NULL) {
		dcs_hash(cs->hashtype, cd, cdlen, h);
		memcpy(cs->cdhash, h, DCS_CDHASH_LEN);
	}
	if (cs->invalid == NULL && darwin_amfi != 0)
		cs->invalid = dcs_pages(cs, vp, base, cd, sigoff, segend, td);
	if (cs->invalid == NULL && darwin_amfi != 0) {
		if (cs->cms != 0) {
			const char *why = NULL;

			cs->signer = dct_evaluate(cs->blob + cs->cms, cs->cmslen, cd, cdlen, cs->blob + cs->primary, cs->primarylen, &why);
			if (cs->signer == DCT_BROKEN)
				cs->invalid = why;
		} else if ((cs->cdflags & DCS_ADHOC) == 0)
			cs->invalid = "neither an ad hoc nor a certificate signature";
	}
	if (cs->ent != 0 && !dcs_plist_keys((const char *)cs->blob + cs->ent + 8, cs->entlen - 8, dcs_classify, cs)) {
		cs->restricted = cs->resflag = true;	/* what cannot be read is not trusted */
		if (cs->invalid == NULL)
			cs->invalid = "entitlements that are not a property list";
	}
	return (cs);
}

/* ---- a cache of verified slices, keyed by the file and its times ---- */

struct dcs_cache {
	TAILQ_ENTRY(dcs_cache) link;
	dev_t		fsid;
	uint64_t	fileid, gen, size;
	struct timespec	mtime, ctime;
	off_t		base;
	int		mode;
	struct darwin_cs *cs;
};

#define	DCS_CACHE_MAX	512
static TAILQ_HEAD(dcsq, dcs_cache) dcs_cache = TAILQ_HEAD_INITIALIZER(dcs_cache);
static u_int dcs_cached;
static struct sx dcs_cache_sx;

static bool
dcs_cache_same(const struct dcs_cache *c, const struct vattr *va, off_t base)
{
	return (c->fsid == va->va_fsid && c->fileid == va->va_fileid && c->gen == va->va_gen && c->size == va->va_size && c->base == base &&
	    timespeccmp(&c->mtime, &va->va_mtime, ==) && timespeccmp(&c->ctime, &va->va_ctime, ==) && c->mode == (darwin_amfi != 0));
}

static struct darwin_cs *
dcs_get(struct vnode *vp, off_t base, struct thread *td)
{
	struct dcs_cache *c, *old = NULL;
	struct darwin_cs *cs;
	struct vattr va;
	int error;

	if (vn_lock(vp, LK_SHARED) != 0)
		return (NULL);
	error = VOP_GETATTR(vp, &va, td->td_ucred);
	VOP_UNLOCK(vp);
	if (error != 0)
		return (NULL);
	sx_xlock(&dcs_cache_sx);
	TAILQ_FOREACH(c, &dcs_cache, link)
		if (dcs_cache_same(c, &va, base)) {
			TAILQ_REMOVE(&dcs_cache, c, link);
			TAILQ_INSERT_HEAD(&dcs_cache, c, link);
			refcount_acquire(&c->cs->refs);
			cs = c->cs;
			sx_xunlock(&dcs_cache_sx);
			return (cs);
		}
	sx_xunlock(&dcs_cache_sx);
	cs = dcs_verify(vp, base, td);
	if (cs == NULL)
		return (NULL);
	c = malloc(sizeof(*c), M_DCS, M_WAITOK);
	c->fsid = va.va_fsid;
	c->fileid = va.va_fileid;
	c->gen = va.va_gen;
	c->size = va.va_size;
	c->mtime = va.va_mtime;
	c->ctime = va.va_ctime;
	c->base = base;
	c->mode = darwin_amfi != 0;
	c->cs = cs;
	refcount_acquire(&cs->refs);
	sx_xlock(&dcs_cache_sx);
	TAILQ_INSERT_HEAD(&dcs_cache, c, link);
	if (++dcs_cached > DCS_CACHE_MAX) {
		old = TAILQ_LAST(&dcs_cache, dcsq);
		TAILQ_REMOVE(&dcs_cache, old, link);
		dcs_cached--;
	}
	sx_xunlock(&dcs_cache_sx);
	if (old != NULL) {
		darwin_cs_rele(old->cs);
		free(old, M_DCS);
	}
	return (cs);
}

/* the slice of this machine in a universal file */
static off_t
dcs_slice(struct vnode *vp, struct thread *td)
{
	uint8_t h[8], a[20];
	uint32_t i, n;
#if defined(__amd64__)
	const uint32_t want = 0x01000007;
#else
	const uint32_t want = 0x0100000c;
#endif

	if (dcs_read(vp, h, sizeof(h), 0, td) != 0 || BE32(h) != 0xcafebabe)
		return (0);
	n = BE32(h + 4);
	for (i = 0; i < n && i < 16; i++) {
		if (dcs_read(vp, a, sizeof(a), 8 + (off_t)i * 20, td) != 0)
			break;
		if (BE32(a) == want)
			return (BE32(a + 8));
	}
	return (0);
}

struct darwin_cs *
darwin_cs_load(struct vnode *vp, struct thread *td)
{
	struct darwin_cs *cs;
	int locked = VOP_ISLOCKED(vp);

	VOP_UNLOCK(vp);
	cs = dcs_get(vp, dcs_slice(vp, td), td);
	vn_lock(vp, (locked == LK_EXCLUSIVE ? LK_EXCLUSIVE : LK_SHARED) | LK_RETRY);
	return (cs);
}

/* ---- processes ---- */

struct dcs_proc {
	LIST_ENTRY(dcs_proc) link;
	struct proc	*p;
	pid_t		pid;
	struct darwin_cs *cs;
	uint32_t	flags;
	uint32_t	pidversion;
	bool		platform;
};

#define	DCS_HASH	256
static LIST_HEAD(dcs_head, dcs_proc) dcs_procs[DCS_HASH];
static struct mtx dcs_mtx;
static u_int dcs_pidversion = 1;
static eventhandler_tag dcs_fork_tag, dcs_exit_tag, dcs_exec_tag;

static struct dcs_proc *
dcs_find(pid_t pid)
{
	struct dcs_proc *r;

	mtx_assert(&dcs_mtx, MA_OWNED);
	LIST_FOREACH(r, &dcs_procs[pid % DCS_HASH], link)
		if (r->pid == pid)
			return (r);
	return (NULL);
}

static void
dcs_drop(struct proc *p)
{
	struct dcs_proc *r;

	mtx_lock(&dcs_mtx);
	r = dcs_find(p->p_pid);
	if (r != NULL)
		LIST_REMOVE(r, link);
	mtx_unlock(&dcs_mtx);
	if (r != NULL) {
		darwin_cs_rele(r->cs);
		free(r, M_DCS);
	}
}

static void
dcs_fork(void *arg __unused, struct proc *parent, struct proc *child, int flags __unused)
{
	struct dcs_proc *r, *n = malloc(sizeof(*n), M_DCS, M_WAITOK | M_ZERO);

	mtx_lock(&dcs_mtx);
	r = dcs_find(parent->p_pid);
	if (r != NULL) {
		*n = *r;
		if (n->cs != NULL)
			refcount_acquire(&n->cs->refs);
		n->p = child;
		n->pid = child->p_pid;
		n->pidversion = ++dcs_pidversion;
		LIST_INSERT_HEAD(&dcs_procs[n->pid % DCS_HASH], n, link);
		n = NULL;
	}
	mtx_unlock(&dcs_mtx);
	free(n, M_DCS);
}

static void
dcs_exit(void *arg __unused, struct proc *p)
{
	dcs_drop(p);
}

/* every exec: a Mach-O one attaches its own record afterwards (the activator calls exec_new_vmspace first) */
static void
dcs_exec_event(void *arg __unused, struct proc *p, struct image_params *imgp __unused)
{
	dcs_drop(p);
}

static void
dcs_report(struct proc *p, const char *path, const char *what, bool enforce)
{
	atomic_add_long(&darwin_cs_violations, 1);
	printf("darwinator: AMFI%s: %s[%d] %s: %s\n", enforce ? "" : " (report)", p->p_comm, p->p_pid, path != NULL ? path : "?", what);
}

void
darwin_cs_exec(struct thread *td __unused, struct proc *p, struct darwin_cs *cs, const char *path)
{
	struct dcs_proc *n = malloc(sizeof(*n), M_DCS, M_WAITOK | M_ZERO);
	int mode = darwin_amfi;
	const char *why = NULL;

	n->p = p;
	n->pid = p->p_pid;
	if (cs != NULL) {
		refcount_acquire(&cs->refs);
		n->cs = cs;
		/* without any trust cache there are no platform binaries to tell apart: every signed program is one, until enforcement */
		n->platform = cs->invalid == NULL && (dcs_platform(cs) || (mode < 2 && dcs_tc_total == 0));
		n->flags = DCS_SIGNED | (cs->invalid == NULL ? DCS_VALID : 0) | (cs->cdflags & CS_ALLOWED_MACHO);
		if (n->platform)		/* as measured on the Mac: a platform binary does not show CS_ADHOC */
			n->flags = (n->flags & ~DCS_ADHOC) | DCS_PLATFORM_BINARY | DCS_DYLD_PLATFORM;
		if (cs->restricted)
			n->flags |= DCS_ENTITLEMENTS_VALIDATED | DCS_KILL;
		if (cs->resflag)
			n->flags |= DCS_RESTRICT;
		if (cs->amfiflags)
			n->flags |= DCS_KILL;
		if (cs->soft)
			n->flags |= DCS_ENTITLEMENTS_VALIDATED;
		if (cs->get_task_allow)
			n->flags |= DCS_GET_TASK_ALLOW;
		if (cs->invalid != NULL)	/* the Mac: csops status 0 for a program whose first page does not match */
			n->flags = 0;
		if (cs->invalid != NULL)
			why = cs->invalid;
		else if (cs->restricted && !dcs_may_restrict(cs, n->platform))
			why = cs->signer != 0 ? "restricted entitlements, and no provisioning profile is looked at" :
			    "restricted entitlements without a trust cache entry";
	}
	mtx_lock(&dcs_mtx);
	n->pidversion = ++dcs_pidversion;
	LIST_INSERT_HEAD(&dcs_procs[n->pid % DCS_HASH], n, link);
	mtx_unlock(&dcs_mtx);
	if (why != NULL && mode != 0) {
		dcs_report(p, path, why, mode == 2);
		if (mode == 2) {		/* as on the Mac: the exec succeeds and the process is killed */
			PROC_LOCK(p);
			kern_psignal(p, SIGKILL);
			PROC_UNLOCK(p);
		}
	}
}

bool
darwin_cs_lookup(pid_t pid, struct darwin_cs_info *info)
{
	struct dcs_proc *r;

	bzero(info, sizeof(*info));
	mtx_lock(&dcs_mtx);
	r = dcs_find(pid);
	if (r != NULL) {
		info->cs = r->cs;
		if (r->cs != NULL)
			refcount_acquire(&r->cs->refs);
		info->flags = r->flags;
		info->pidversion = r->pidversion;
		info->platform = r->platform;
	}
	mtx_unlock(&dcs_mtx);
	return (r != NULL);
}

void
darwin_cs_setflags(pid_t pid, uint32_t set, uint32_t clear)
{
	struct dcs_proc *r;

	mtx_lock(&dcs_mtx);
	if ((r = dcs_find(pid)) != NULL && r->cs != NULL)
		r->flags = (r->flags | set) & ~clear;
	mtx_unlock(&dcs_mtx);
}

uint32_t
darwin_cs_pidversion(pid_t pid)
{
	struct dcs_proc *r;
	uint32_t v = 1;

	mtx_lock(&dcs_mtx);
	if ((r = dcs_find(pid)) != NULL)
		v = r->pidversion;
	mtx_unlock(&dcs_mtx);
	return (v);
}

const uint8_t *
darwin_cs_cdhash(const struct darwin_cs *cs)
{
	return (cs->cdhash);
}

const char *
darwin_cs_identifier(const struct darwin_cs *cs)
{
	return (cs->ident);
}

const char *
darwin_cs_team(const struct darwin_cs *cs)
{
	return (cs->team);
}

const uint8_t *
darwin_cs_superblob(const struct darwin_cs *cs, size_t *len)
{
	*len = cs->blen;
	return (cs->blob);
}

const uint8_t *
darwin_cs_ent(const struct darwin_cs *cs, bool der, size_t *len)
{
	uint32_t off = der ? cs->der : cs->ent;

	*len = der ? cs->derlen : cs->entlen;
	return (off != 0 ? cs->blob + off : NULL);
}

uint64_t
darwin_cs_slice_offset(const struct darwin_cs *cs)
{
	return (cs->slice);
}

bool
darwin_cs_entitled(struct proc *p, const char *key)
{
	struct darwin_cs_info i;
	bool yes;

	if (!darwin_cs_lookup(p->p_pid, &i) || i.cs == NULL)
		return (false);
	/* enforced: only a valid signature gives entitlements, and restricted ones only to a platform binary */
	yes = (darwin_amfi != 2 || (i.cs->invalid == NULL && (!i.cs->restricted || dcs_may_restrict(i.cs, i.platform)))) && dcs_ent_true(i.cs, key);
	darwin_cs_rele(i.cs);
	return (yes);
}

bool
darwin_cs_signed(struct proc *p)
{
	struct darwin_cs_info i;

	if (!darwin_cs_lookup(p->p_pid, &i) || i.cs == NULL)
		return (false);
	darwin_cs_rele(i.cs);
	return (true);
}

bool
darwin_cs_dyld_restricted(struct proc *p)
{
	struct darwin_cs_info i;
	bool r = false;

	if (darwin_amfi != 2 || !darwin_cs_lookup(p->p_pid, &i) || i.cs == NULL)
		return (false);
	/*
	 * AMFI: no DYLD_ variables for restricted entitlements or the hardened runtime, unless the program asks for them.
	 * Not for platform binaries, unlike a Mac: pearOS puts its own libraries in the place of the dyld cache's with those
	 * variables, and the system's daemons need them.  Library validation still lets only platform libraries into such a process.
	 */
	if (!i.platform && ((i.flags & DCS_RESTRICT) != 0 || ((i.flags & DCS_RUNTIME) != 0 && !dcs_ent_true(i.cs, "com.apple.security.cs.allow-dyld-environment-variables"))))
		r = true;
	darwin_cs_rele(i.cs);
	return (r);
}

int
darwin_cs_addfilesigs(struct thread *td, struct vnode *vp, off_t slice)
{
	struct darwin_cs *cs;
	int error = 0;

	if (darwin_amfi == 0)
		return (0);
	cs = dcs_get(vp, slice, td);
	if (cs != NULL && cs->invalid != NULL) {
		dcs_report(td->td_proc, "library", cs->invalid, darwin_amfi == 2);
		if (darwin_amfi == 2)
			error = DARWIN_ERRNO_RAW + DARWIN_EBADEXEC;
	}
	darwin_cs_rele(cs);
	return (error);
}

/* library validation (XNU mac_vnode_check_library_validation, AMFI): a process that requires it loads platform libraries, and those of its own team */
int
darwin_cs_check_lv(struct thread *td, struct vnode *vp, off_t slice, char *why, size_t whylen)
{
	struct darwin_cs_info i;
	struct darwin_cs *lib;
	const char *reason = NULL;
	bool need;

	why[0] = 0;
	if (darwin_amfi == 0 || !darwin_cs_lookup(td->td_proc->p_pid, &i) || i.cs == NULL)
		return (0);
	need = i.platform || (i.flags & DCS_REQUIRE_LV) != 0 || ((i.flags & DCS_RUNTIME) != 0 &&
	    !dcs_ent_true(i.cs, "com.apple.security.cs.disable-library-validation") && !dcs_ent_true(i.cs, "com.apple.private.security.clear-library-validation"));
	/* without a trust cache nothing is really a platform binary */
	if (need && !(i.platform && dcs_tc_total == 0)) {
		lib = dcs_get(vp, slice, td);
		if (lib == NULL)
			reason = "mapped file is not signed";
		else if (lib->invalid != NULL)
			reason = "mapped file has no valid signature";
		else if (!dcs_platform(lib) && (i.platform || lib->team[0] == 0 || strcmp(lib->team, i.cs->team) != 0))
			reason = i.platform ? "mapping process is a platform binary, but mapped file is not" :
			    "mapping process and mapped file (non-platform) have different Team IDs";
		darwin_cs_rele(lib);
	}
	darwin_cs_rele(i.cs);
	if (reason == NULL)
		return (0);
	strlcpy(why, reason, whylen);
	dcs_report(td->td_proc, "library", reason, darwin_amfi == 2);
	return (darwin_amfi == 2 ? EPERM : 0);
}

void
darwin_cs_init(void)
{
	caddr_t mod = NULL;
	int i;

	for (i = 0; i < DCS_HASH; i++)
		LIST_INIT(&dcs_procs[i]);
	mtx_init(&dcs_mtx, "darwin cs", NULL, MTX_DEF);
	sx_init(&dcs_tc_sx, "darwin trustcache");
	sx_init(&dcs_cache_sx, "darwin cs cache");
	dcs_fork_tag = EVENTHANDLER_REGISTER(process_fork, dcs_fork, NULL, EVENTHANDLER_PRI_FIRST);
	dcs_exit_tag = EVENTHANDLER_REGISTER(process_exit, dcs_exit, NULL, EVENTHANDLER_PRI_LAST);
	dcs_exec_tag = EVENTHANDLER_REGISTER(process_exec, dcs_exec_event, NULL, EVENTHANDLER_PRI_FIRST);
	/* the static trust cache, as the one in a kernel collection: loader.conf darwinator_trustcache_type="darwinator_trustcache" */
	while ((mod = preload_search_next_name(mod)) != NULL) {
		const char *type = (const char *)preload_search_info(mod, MODINFO_TYPE);
		void *addr;

		if (type == NULL || strcmp(type, "darwinator_trustcache") != 0)
			continue;
		addr = preload_fetch_addr(mod);
		if (addr == NULL || dcs_tc_add(addr, preload_fetch_size(mod)) != 0)
			printf("darwinator: the preloaded trust cache is not usable\n");
	}
}

void
darwin_cs_fini(void)
{
	struct dcs_cache *c;
	struct dcs_proc *r;
	struct dcs_tc *tc;
	int i;

	EVENTHANDLER_DEREGISTER(process_fork, dcs_fork_tag);
	EVENTHANDLER_DEREGISTER(process_exit, dcs_exit_tag);
	EVENTHANDLER_DEREGISTER(process_exec, dcs_exec_tag);
	for (i = 0; i < DCS_HASH; i++)
		while ((r = LIST_FIRST(&dcs_procs[i])) != NULL) {
			LIST_REMOVE(r, link);
			darwin_cs_rele(r->cs);
			free(r, M_DCS);
		}
	while ((c = TAILQ_FIRST(&dcs_cache)) != NULL) {
		TAILQ_REMOVE(&dcs_cache, c, link);
		darwin_cs_rele(c->cs);
		free(c, M_DCS);
	}
	dcs_cached = 0;
	while ((tc = SLIST_FIRST(&dcs_tcs)) != NULL) {
		SLIST_REMOVE_HEAD(&dcs_tcs, link);
		free(tc, M_DCS);
	}
	dcs_tc_total = 0;
	sx_destroy(&dcs_cache_sx);
	sx_destroy(&dcs_tc_sx);
	mtx_destroy(&dcs_mtx);
}
