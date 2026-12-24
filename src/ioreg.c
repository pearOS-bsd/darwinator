/*
 * ioreg.c: the registry, matching and OSSerialize's binary form (ioreg.h).  Matching follows IOService::passiveMatch of xnu: the class, IONameMatch,
 * IOPropertyMatch, IORegistryEntryID, IOParentMatch; other keys of the dictionary are compared with the properties of the node (what the matchPropertyTable
 * of IOMedia and of the USB classes does with "Whole", "idVendor" ...).  BSD-2-Clause, pearOS.
 */
#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/malloc.h>
static MALLOC_DEFINE(M_IOREG, "ioreg", "I/O Kit registry");
#define	xalloc(n)	malloc((n), M_IOREG, M_WAITOK | M_ZERO)
#define	xfree(p)	free((p), M_IOREG)
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define	xalloc(n)	calloc(1, (n))
#define	xfree(p)	free(p)
#endif
#include "ioreg.h"

/* ---- writing ---- */

static void
iob_put(struct iob *o, const void *d, size_t len)
{
	size_t pad = (len + 3) & ~(size_t)3;

	if (o->overflow || o->n + pad > o->cap) { o->overflow = true; return; }
	memset(o->b + o->n, 0, pad);
	if (len > 0)
		memcpy(o->b + o->n, d, len);
	o->n += pad;
}

static void iob_word(struct iob *o, uint32_t w, bool last) { if (last) w |= IOS_END; iob_put(o, &w, 4); }
void iob_init(struct iob *o, void *buf, size_t cap) { o->b = buf; o->n = 0; o->cap = cap; o->overflow = false; iob_word(o, IOS_SIGNATURE, false); }
void iob_dict(struct iob *o, uint32_t n, bool last) { iob_word(o, IOS_DICT | n, last); }
void iob_array(struct iob *o, uint32_t n, bool last) { iob_word(o, IOS_ARRAY | n, last); }
void iob_key(struct iob *o, const char *s) { size_t l = strlen(s) + 1; iob_word(o, IOS_SYMBOL | (uint32_t)l, false); iob_put(o, s, l); }
void iob_str(struct iob *o, const char *s, bool last) { size_t l = strlen(s); iob_word(o, IOS_STRING | (uint32_t)l, last); iob_put(o, s, l); }
void iob_num(struct iob *o, uint64_t v, int bits, bool last) { iob_word(o, IOS_NUMBER | (uint32_t)bits, last); iob_put(o, &v, 8); }
void iob_bool(struct iob *o, bool v, bool last) { iob_word(o, IOS_BOOL | (v ? 1 : 0), last); }
void iob_data(struct iob *o, const void *d, size_t l, bool last) { iob_word(o, IOS_DATA | (uint32_t)l, last); iob_put(o, d, l); }

/* ---- reading ---- */

#define	IOT_MAXOBJ	4096
#define	IOT_MAXDEPTH	24

struct iotree {
	struct iov	*root;
	int		n, max;
	uint8_t		*copy;			/* the source (the tree points into it) */
	struct iov	obj[];
};

struct iorp { const uint8_t *p, *end; struct iotree *t; };

static struct iov *
ior_new(struct iorp *r)
{
	return (r->t->n < r->t->max ? &r->t->obj[r->t->n++] : NULL);
}

static struct iov *
ior_object(struct iorp *r, bool *last, int depth)
{
	struct iov *v, *k, **tail;
	uint32_t w, len;
	bool end = false;

	if (depth > IOT_MAXDEPTH || r->p + 4 > r->end || (v = ior_new(r)) == NULL)
		return (NULL);
	v->start = r->p;
	memcpy(&w, r->p, 4); r->p += 4;
	*last = (w & IOS_END) != 0;
	v->type = w & 0x7f000000u;
	len = w & 0x00ffffffu;
	switch (v->type) {
	case IOS_DICT: case IOS_ARRAY: case IOS_SET:
		tail = &v->child;
		while (len > 0 && !end) {
			if ((k = ior_object(r, &end, depth + 1)) == NULL)
				return (NULL);
			*tail = k; tail = &k->next;
		}
		break;
	case IOS_NUMBER:
		if (r->p + 8 > r->end) return (NULL);
		memcpy(&v->num, r->p, 8); r->p += 8; v->len = len;
		break;
	case IOS_SYMBOL: case IOS_STRING: case IOS_DATA:
		if (len > (size_t)(r->end - r->p)) return (NULL);
		v->raw = r->p;
		v->len = v->type == IOS_SYMBOL && len > 0 ? len - 1 : len;
		r->p += (len + 3) & ~3u;
		if (r->p > r->end) return (NULL);
		break;
	case IOS_BOOL:
		v->num = len != 0;
		break;
	case IOS_OBJECT: {			/* an object again: the len-th that was written (not a reference itself) */
		int i, seen = 0;

		for (i = 0; i < r->t->n - 1; i++)
			if (r->t->obj[i].type != IOS_OBJECT && seen++ == (int)len)
				break;
		if (i == r->t->n - 1) return (NULL);
		/* only values are taken again: a reference to a collection could point at one that encloses it */
		if (r->t->obj[i].type == IOS_DICT || r->t->obj[i].type == IOS_ARRAY || r->t->obj[i].type == IOS_SET) return (NULL);
		v->ref = &r->t->obj[i];
		v->num = r->t->obj[i].num; v->len = r->t->obj[i].len; v->raw = r->t->obj[i].raw; v->child = r->t->obj[i].child;
		break;
	}
	default:
		return (NULL);
	}
	v->end = r->p;
	return (v);
}

static struct iotree *
ior_tree_new(const void *buf, size_t len, int max)
{
	struct iotree *t = xalloc(sizeof(*t) + (size_t)max * sizeof(struct iov));

	t->max = max;
	t->copy = xalloc(len + 1);
	memcpy(t->copy, buf, len);
	return (t);
}

void
ior_tree_free(struct iotree *t)
{
	if (t != NULL) { xfree(t->copy); xfree(t); }
}

struct iotree *
ior_parse(const void *buf, size_t len)
{
	struct iotree *t;
	struct iorp r;
	uint32_t sig;
	bool last;

	if (len < 8 || len > (1u << 20))
		return (NULL);
	memcpy(&sig, buf, 4);
	if (sig != IOS_SIGNATURE)
		return (NULL);
	t = ior_tree_new(buf, len, len / 4 < IOT_MAXOBJ ? (int)(len / 4) : IOT_MAXOBJ);
	r.p = t->copy + 4; r.end = t->copy + len; r.t = t;
	if ((t->root = ior_object(&r, &last, 0)) == NULL) { ior_tree_free(t); return (NULL); }
	return (t);
}

const struct iov *ior_tree_root(const struct iotree *t) { return (t != NULL ? t->root : NULL); }

/* XML: <dict> <array> <key> <string> <integer> <true/> <false/>, the form of IOCFSerialize */
static struct iov *
ior_xml(struct iorp *r, int depth)
{
	const char *p = (const char *)r->p, *gt, *q;
	struct iov *v, *k, **tail;
	char tag[16];
	size_t n;
	bool empty;

	while (*p == ' ' || *p == '\n' || *p == '\t') p++;
	if (depth > IOT_MAXDEPTH || *p != '<' || (gt = strchr(p, '>')) == NULL || (v = ior_new(r)) == NULL)
		return (NULL);
	for (n = 0, q = p + 1; n < sizeof(tag) - 1 && q < gt && *q != ' ' && *q != '/'; n++, q++)
		tag[n] = *q;
	tag[n] = 0;
	empty = gt[-1] == '/';
	r->p = (const uint8_t *)gt + 1;
	if (strcmp(tag, "dict") == 0 || strcmp(tag, "array") == 0 || strcmp(tag, "set") == 0) {
		v->type = tag[0] == 'd' ? IOS_DICT : IOS_ARRAY;
		tail = &v->child;
		while (!empty) {
			p = (const char *)r->p;
			while (*p == ' ' || *p == '\n' || *p == '\t') p++;
			if (p[0] == '<' && p[1] == '/') {
				if ((gt = strchr(p, '>')) == NULL) return (NULL);
				r->p = (const uint8_t *)gt + 1;
				break;
			}
			r->p = (const uint8_t *)p;
			if ((k = ior_xml(r, depth + 1)) == NULL) return (NULL);
			*tail = k; tail = &k->next;
		}
		return (v);
	}
	if (strcmp(tag, "true") == 0 || strcmp(tag, "false") == 0) {
		v->type = IOS_BOOL; v->num = tag[0] == 't';
		return (v);
	}
	v->type = strcmp(tag, "key") == 0 ? IOS_SYMBOL : strcmp(tag, "integer") == 0 ? IOS_NUMBER : IOS_STRING;
	p = (const char *)r->p;
	if (empty) q = p;
	else if ((q = strstr(p, "</")) == NULL || (gt = strchr(q, '>')) == NULL) return (NULL);
	else r->p = (const uint8_t *)gt + 1;
	v->raw = (const uint8_t *)p; v->len = (uint32_t)(q - p);
	if (v->type == IOS_NUMBER) {
		uint64_t x = 0;
		int base = 10;

		if (p[0] == '0' && p[1] == 'x') { p += 2; base = 16; }
		for (; p < q; p++) {
			int d = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : -1;

			if (d < 0 || d >= base) break;
			x = x * base + d;
		}
		v->num = x;
	}
	return (v);
}

struct iotree *
ior_parse_xml(const char *xml, size_t len)
{
	struct iotree *t;
	struct iorp r;

	if (len == 0 || len > 65536)
		return (NULL);
	t = ior_tree_new(xml, len, IOT_MAXOBJ / 4);
	r.p = t->copy; r.end = t->copy + len; r.t = t;
	if ((t->root = ior_xml(&r, 0)) == NULL) { ior_tree_free(t); return (NULL); }
	return (t);
}

static bool
ior_is(const struct iov *v, const char *s)
{
	return (v != NULL && (v->type == IOS_STRING || v->type == IOS_SYMBOL || v->type == IOS_OBJECT) && v->raw != NULL &&
	    v->len == strlen(s) && memcmp(v->raw, s, v->len) == 0);
}

const struct iov *
ior_dict_get(const struct iov *d, const char *key)
{
	const struct iov *k;

	if (d == NULL || d->child == NULL)
		return (NULL);
	for (k = d->child; k != NULL && k->next != NULL; k = k->next->next)
		if (ior_is(k, key))
			return (k->next);
	return (NULL);
}

bool
ior_equal(const struct iov *a, const struct iov *b)
{
	const struct iov *x, *y;
	uint32_t at, bt;

	if (a == NULL || b == NULL)
		return (false);
	if (a->type == IOS_OBJECT) a = a->ref;
	if (b->type == IOS_OBJECT) b = b->ref;
	at = a->type == IOS_SYMBOL ? IOS_STRING : a->type;
	bt = b->type == IOS_SYMBOL ? IOS_STRING : b->type;
	if (at != bt)
		return (false);
	if (at == IOS_NUMBER || at == IOS_BOOL)
		return (a->num == b->num);
	if (at == IOS_STRING || at == IOS_DATA)
		return (a->len == b->len && memcmp(a->raw, b->raw, a->len) == 0);
	for (x = a->child, y = b->child; x != NULL && y != NULL; x = x->next, y = y->next)
		if (!ior_equal(x, y))
			return (false);
	return (x == NULL && y == NULL);
}

/* ---- classes ---- */

static const struct { const char *cls, *super; } ior_classes[] = {
	{ "IOService", "IORegistryEntry" }, { "IORegistryEntry", "OSObject" },
	{ "IOPlatformExpert", "IOService" }, { "IOPlatformExpertDevice", "IOService" }, { "AppleACPIPlatformExpert", "IOPlatformExpert" },
	{ "IOStorage", "IOService" }, { "IOMedia", "IOStorage" }, { "IOBlockStorageDevice", "IOService" }, { "IOBlockStorageDriver", "IOStorage" },
	{ "IOPartitionScheme", "IOStorage" }, { "IOGUIDPartitionScheme", "IOPartitionScheme" }, { "IOFDiskPartitionScheme", "IOPartitionScheme" },
	{ "IOUSBNub", "IOService" }, { "IOUSBHostDevice", "IOUSBNub" }, { "IOUSBHostInterface", "IOUSBNub" },
	{ "IOPCIDevice", "IOService" }, { "AppleUSBHostController", "IOService" }, { "AppleUSBXHCI", "AppleUSBHostController" },
	{ "AppleUSBXHCIPCI", "AppleUSBXHCI" }, { "AppleUSBEHCIPCI", "AppleUSBHostController" }, { "AppleUSBUHCIPCI", "AppleUSBHostController" },
	{ "AppleUSBOHCIPCI", "AppleUSBHostController" },
	{ "IOPMrootDomain", "IOService" }, { "IORootParent", "IOService" }, { "IOPowerConnection", "IOService" },
	{ "IOPMPowerSource", "IOService" }, { "AppleSmartBattery", "IOPMPowerSource" }, { "AppleSmartBatteryManager", "IOService" },
	{ "IODisplayConnect", "IOService" }, { "IODisplay", "IOService" }, { "AppleDisplay", "IODisplay" },
	{ "IONetworkController", "IOService" }, { "IOEthernetController", "IONetworkController" },
	{ "IONetworkInterface", "IOService" }, { "IOEthernetInterface", "IONetworkInterface" },
};

/* the names of the old USB classes, which a Mac still matches (IOUSBHostFamily publishes compatible names) */
static const struct { const char *old, *now; } ior_aliases[] = { { "IOUSBDevice", "IOUSBHostDevice" }, { "IOUSBInterface", "IOUSBHostInterface" } };

const char *
ior_superclass(const char *cls)
{
	size_t i;

	for (i = 0; i < sizeof(ior_classes) / sizeof(ior_classes[0]); i++)
		if (strcmp(ior_classes[i].cls, cls) == 0)
			return (ior_classes[i].super);
	if (strcmp(cls, "OSObject") == 0)
		return (NULL);
	return ("IOService");			/* a class this table does not know is a driver: a service */
}

bool
ior_conforms(const char *cls, const char *anc)
{
	size_t i;
	int depth;

	for (i = 0; i < sizeof(ior_aliases) / sizeof(ior_aliases[0]); i++)
		if (strcmp(anc, ior_aliases[i].old) == 0)
			anc = ior_aliases[i].now;
	for (depth = 0; cls != NULL && depth < 16; depth++, cls = ior_superclass(cls))
		if (strcmp(cls, anc) == 0)
			return (true);
	return (false);
}

/* ---- the nodes ---- */

const char *const ior_plane_names[IOR_NPLANES] = { "IOService", "IOPower", "IODeviceTree", "IOUSB" };
static struct ior_node *ior_nodes[IOR_MAXNODES];
static int ior_high;				/* one past the last slot in use */
static uint64_t ior_nextid = IOR_ROOT_ID;

int
ior_plane(const char *name)
{
	int i;

	if (name == NULL || name[0] == 0)
		return (IOR_SERVICE);
	for (i = 0; i < IOR_NPLANES; i++)
		if (strcmp(name, ior_plane_names[i]) == 0)
			return (i);
	return (-1);
}

static void
ior_node_free(struct ior_node *n)
{
	ior_tree_free(n->tree);
	if (n->props != NULL) xfree(n->props);
	xfree(n);
}

void
ior_reset(void)
{
	int i;

	for (i = 0; i < ior_high; i++)
		if (ior_nodes[i] != NULL) { ior_node_free(ior_nodes[i]); ior_nodes[i] = NULL; }
	ior_high = 0;
	ior_nextid = IOR_ROOT_ID;
}

struct ior_node *
ior_by_id(uint64_t id)
{
	int i;

	for (i = 0; i < ior_high; i++)
		if (ior_nodes[i] != NULL && ior_nodes[i]->id == id)
			return (ior_nodes[i]);
	return (NULL);
}

struct ior_node *
ior_by_key(uint64_t key)
{
	int i;

	for (i = 0; i < ior_high; i++)
		if (ior_nodes[i] != NULL && !ior_nodes[i]->terminated && ior_nodes[i]->key == key)
			return (ior_nodes[i]);
	return (NULL);
}

struct ior_node *
ior_next(int *cursor)
{
	while (*cursor < ior_high) {
		struct ior_node *n = ior_nodes[(*cursor)++];

		if (n != NULL && !n->terminated)
			return (n);
	}
	return (NULL);
}

/* a free slot; a full table drops the oldest node that was taken out (a client that still holds it gets "no such object") */
static int
ior_slot(void)
{
	int i, old = -1;

	for (i = 0; i < ior_high; i++) {
		if (ior_nodes[i] == NULL)
			return (i);
		if (ior_nodes[i]->terminated && (old < 0 || ior_nodes[i]->id < ior_nodes[old]->id))
			old = i;
	}
	if (ior_high < IOR_MAXNODES)
		return (ior_high++);
	if (old >= 0) { ior_node_free(ior_nodes[old]); ior_nodes[old] = NULL; }
	return (old);
}

struct ior_node *
ior_put(uint64_t key, const uint64_t parents[IOR_NPLANES], const char *name, const char *cls, const char *location, const void *props, size_t plen, bool *isnew)
{
	struct ior_node *n, *p;
	uint64_t pid[IOR_NPLANES];
	struct iotree *tree;
	uint8_t *copy;
	int i, slot;

	if (isnew != NULL) *isnew = false;
	for (i = 0; i < IOR_NPLANES; i++) {
		pid[i] = 0;
		if (parents != NULL && parents[i] != 0) {
			if (parents[i] == key || (p = ior_by_key(parents[i])) == NULL)
				return (NULL);
			pid[i] = p->id;
		}
	}
	tree = ior_parse(props, plen);
	if (tree == NULL || tree->root->type != IOS_DICT) { ior_tree_free(tree); return (NULL); }
	if ((n = ior_by_key(key)) == NULL) {
		if ((slot = ior_slot()) < 0) { ior_tree_free(tree); return (NULL); }
		n = ior_nodes[slot] = xalloc(sizeof(*n));
		n->id = ior_nextid++;
		n->key = key;
		if (isnew != NULL) *isnew = true;
	}
	copy = xalloc(plen);
	memcpy(copy, props, plen);
	if (n->props != NULL) xfree(n->props);
	ior_tree_free(n->tree);
	n->props = copy; n->plen = plen; n->tree = tree;
	strlcpy(n->name, name, sizeof(n->name));
	strlcpy(n->cls, cls, sizeof(n->cls));
	strlcpy(n->location, location != NULL ? location : "", sizeof(n->location));
	memcpy(n->parent, pid, sizeof(pid));
	return (n);
}

bool
ior_in_plane(const struct ior_node *n, int plane)
{
	return (n != NULL && !n->terminated && plane >= 0 && plane < IOR_NPLANES && (n->id == IOR_ROOT_ID || n->parent[plane] != 0));
}

int
ior_children(uint64_t id, int plane, uint64_t *out, int max)
{
	int i, n = 0;

	if (plane < 0 || plane >= IOR_NPLANES)
		return (0);
	for (i = 0; i < ior_high && n < max; i++)
		if (ior_nodes[i] != NULL && !ior_nodes[i]->terminated && ior_nodes[i]->parent[plane] == id && ior_nodes[i]->id != id) {
			/* in the order the nodes were made (a slot that was used again holds a newer one) */
			int j = n++;

			while (j > 0 && out[j - 1] > ior_nodes[i]->id) { out[j] = out[j - 1]; j--; }
			out[j] = ior_nodes[i]->id;
		}
	return (n);
}

int
ior_terminate(uint64_t key, uint64_t *gone, int max)
{
	struct ior_node *n = ior_by_key(key);
	int i, p, count = 0, head = 0;
	uint64_t *q;

	if (n == NULL || n->id == IOR_ROOT_ID)
		return (0);
	q = xalloc(IOR_MAXNODES * sizeof(*q));
	q[count++] = n->id;
	n->terminated = true;
	while (head < count) {
		uint64_t id = q[head++];

		for (i = 0; i < ior_high; i++) {
			struct ior_node *c = ior_nodes[i];

			if (c == NULL || c->terminated)
				continue;
			for (p = 0; p < IOR_NPLANES; p++)
				if (c->parent[p] == id) { c->terminated = true; q[count++] = c->id; break; }
		}
	}
	for (i = 0; i < count && i < max; i++)
		gone[i] = q[count - 1 - i];
	xfree(q);
	return (i);
}

/* where the paths of a plane start, as in xnu: the first entry below Root ("IOService:/" is the platform expert, "IOPower:/" is IORootParent) */
static struct ior_node *
ior_top(int plane)
{
	uint64_t first;

	return (ior_children(IOR_ROOT_ID, plane, &first, 1) == 1 ? ior_by_id(first) : ior_by_id(IOR_ROOT_ID));
}

/* "IOService:/AppleACPIPlatformExpert/PCI0@0": the names of the nodes below the top of the plane */
size_t
ior_path(const struct ior_node *n, int plane, char *out, size_t outsz)
{
	const struct ior_node *chain[32];
	const struct ior_node *top = ior_top(plane);
	int c = 0, k;
	size_t len;

	if (!ior_in_plane(n, plane)) { if (outsz) out[0] = 0; return (0); }
	while (n != NULL && n != top && n->id != IOR_ROOT_ID && c < 32) {
		chain[c++] = n;
		n = ior_by_id(n->parent[plane]);
	}
	snprintf(out, outsz, "%s:/", ior_plane_names[plane]);
	for (k = c - 1; k >= 0; k--) {
		strlcat(out, chain[k]->name, outsz);
		if (chain[k]->location[0] != 0) { strlcat(out, "@", outsz); strlcat(out, chain[k]->location, outsz); }
		if (k > 0) strlcat(out, "/", outsz);
	}
	len = strlen(out);
	return (len);
}

struct ior_node *
ior_from_path(const char *path)
{
	const char *p = strchr(path, ':');
	char plane_name[32], comp[192];
	struct ior_node *cur, *next;
	int plane, i;

	if (p == NULL || (size_t)(p - path) >= sizeof(plane_name))
		return (NULL);
	memcpy(plane_name, path, p - path); plane_name[p - path] = 0;
	if ((plane = ior_plane(plane_name)) < 0)
		return (NULL);
	p++;
	cur = ior_top(plane);
	while (cur != NULL && *p != 0) {
		size_t l = 0;
		char *at;

		while (*p == '/') p++;
		if (*p == 0) break;
		while (p[l] != 0 && p[l] != '/') l++;
		if (l >= sizeof(comp)) return (NULL);
		memcpy(comp, p, l); comp[l] = 0; p += l;
		if ((at = strchr(comp, '@')) != NULL) *at++ = 0;
		next = NULL;
		for (i = 0; i < ior_high && next == NULL; i++) {
			struct ior_node *c = ior_nodes[i];

			if (c != NULL && !c->terminated && c->parent[plane] == cur->id && c != cur &&
			    (strcmp(c->name, comp) == 0 || strcmp(c->cls, comp) == 0) && (at == NULL || strcmp(c->location, at) == 0))
				next = c;
		}
		cur = next;
	}
	return (cur);
}

/* ---- matching ---- */

static bool
ior_name_match(const struct ior_node *n, const struct iov *v)
{
	const struct iov *e, *compat;

	if (v->type == IOS_ARRAY || v->type == IOS_SET) {
		for (e = v->child; e != NULL; e = e->next)
			if (ior_name_match(n, e))
				return (true);
		return (false);
	}
	if (ior_is(v, n->name))
		return (true);
	compat = ior_dict_get(ior_tree_root(n->tree), "compatible");
	return (compat != NULL && ior_equal(compat, v));
}

static bool
ior_props_match(const struct ior_node *n, const struct iov *d)
{
	const struct iov *k;

	for (k = d->child; k != NULL && k->next != NULL; k = k->next->next) {
		char key[128];

		if (k->raw == NULL || k->len >= sizeof(key)) return (false);
		memcpy(key, k->raw, k->len); key[k->len] = 0;
		if (!ior_equal(ior_dict_get(ior_tree_root(n->tree), key), k->next))
			return (false);
	}
	return (true);
}

static bool
ior_match_depth(const struct ior_node *n, const struct iov *m, int depth)
{
	const struct iov *k, *v, *e;
	bool any = false;

	if (m == NULL || m->type != IOS_DICT || n == NULL || depth > 8)
		return (false);
	for (k = m->child; k != NULL && k->next != NULL; k = k->next->next) {
		char key[128];

		v = k->next;
		if (k->raw == NULL || k->len >= sizeof(key)) return (false);
		memcpy(key, k->raw, k->len); key[k->len] = 0;
		any = true;
		if (strcmp(key, "IOProviderClass") == 0 || strcmp(key, "IOClass") == 0) {
			char cls[64];

			if (v->raw == NULL || v->len >= sizeof(cls)) return (false);
			memcpy(cls, v->raw, v->len); cls[v->len] = 0;
			if (!ior_conforms(n->cls, cls)) return (false);
		} else if (strcmp(key, "IONameMatch") == 0) {
			if (!ior_name_match(n, v)) return (false);
		} else if (strcmp(key, "IOPropertyMatch") == 0) {
			if (v->type == IOS_ARRAY) {
				for (e = v->child; e != NULL; e = e->next)
					if (ior_props_match(n, e)) break;
				if (e == NULL) return (false);
			} else if (!ior_props_match(n, v))
				return (false);
		} else if (strcmp(key, "IORegistryEntryID") == 0) {
			if (v->num != n->id) return (false);
		} else if (strcmp(key, "IOParentMatch") == 0) {
			const struct ior_node *p = n;
			int i;

			for (i = 0; i < 32; i++) {
				if ((p = ior_by_id(p->parent[IOR_SERVICE])) == NULL || p->id == IOR_ROOT_ID) return (false);
				if (ior_match_depth(p, v, depth + 1)) break;
			}
		} else if (strcmp(key, "IOMatchCategory") == 0 || strcmp(key, "IOProbeScore") == 0 || strcmp(key, "IOResourceMatch") == 0 ||
		    strcmp(key, "IOMatchPhysicalInterface") == 0 || strcmp(key, "IOMatchLaunchStream") == 0 || strcmp(key, "IOServiceFirstMatch") == 0) {
			continue;
		} else if (!ior_equal(ior_dict_get(ior_tree_root(n->tree), key), v))
			return (false);
	}
	return (any);
}

bool
ior_match(const struct ior_node *n, const struct iov *m)
{
	return (n != NULL && !n->terminated && n->id != IOR_ROOT_ID && ior_match_depth(n, m, 0));
}
