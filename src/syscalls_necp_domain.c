/*
 * The domain filters and domain tries of NECP policy sessions (necp_session_action 12 .. 18, XNU: necp.c): one list of each for the system, filters numbered from 1,
 * tries from 10001; each belongs to the session that added it and goes with it.  A policy condition NECP_POLICY_CONDITION_DOMAIN_FILTER names one by its number.
 * The matching is necp_domain.h.  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysent.h>

#include "necp.h"
#include "necp_domain.h"

static MALLOC_DEFINE(M_NECP_DOM, "darwin_necpdom", "darwinator NECP domain lists");

#define	DOMAIN_FILTER_ID_MAX	10000
#define	MAX_FILTER_SIZE		65536
#define	MAX_TRIE_SIZE		(512 * 1024)
#define	MAX_PER_SESSION		64

struct necp_domain {
	LIST_ENTRY(necp_domain)	link;		/* newest first */
	const void		*owner;
	uint32_t		id;
	void			*data;		/* a filter or a trie request */
};

static LIST_HEAD(, necp_domain) domains = LIST_HEAD_INITIALIZER(domains);
static struct mtx domain_mtx;
MTX_SYSINIT(darwin_necp_domain, &domain_mtx, "darwin necp domains", MTX_DEF);

static struct necp_domain *
domain_find(uint32_t id)
{
	struct necp_domain *d;

	mtx_assert(&domain_mtx, MA_OWNED);
	LIST_FOREACH(d, &domains, link)
		if (d->id == id)
			return (d);
	return (NULL);
}

bool
necp_domain_match(uint32_t id, const char *name, uint32_t len)
{
	struct necp_domain *d;
	bool r = false;

	mtx_lock(&domain_mtx);
	if ((d = domain_find(id)) != NULL)
		r = id <= DOMAIN_FILTER_ID_MAX ? nd_bloom_contains(d->data, name, len) : nd_trie_search(d->data, name, len);
	mtx_unlock(&domain_mtx);
	return (r);
}

static int
domain_add(const void *owner, bool trie, const void *in, size_t inlen, void *out, size_t outlen)
{
	static uint32_t last[2];
	struct necp_domain *d, *o;
	uint32_t first = trie ? DOMAIN_FILTER_ID_MAX + 1 : 1, id, n = 0;
	void *data;
	int error;

	if (inlen < (trie ? sizeof(struct nd_trie_request) : 4) || inlen > (trie ? MAX_TRIE_SIZE : MAX_FILTER_SIZE) || in == NULL ||
	    outlen < 4 || out == NULL)
		return (EINVAL);
	data = malloc(inlen, M_NECP_DOM, M_WAITOK);
	if ((error = copyin(in, data, inlen)) != 0 || (trie ? !nd_trie_valid(data, inlen) : nd_bloom_size(*(uint32_t *)data) != inlen)) {
		free(data, M_NECP_DOM);
		return (error != 0 ? error : EINVAL);
	}
	d = malloc(sizeof(*d), M_NECP_DOM, M_WAITOK | M_ZERO);
	d->owner = owner;
	d->data = data;
	mtx_lock(&domain_mtx);
	LIST_FOREACH(o, &domains, link)
		if (o->owner == owner)
			n++;
	if (n >= MAX_PER_SESSION) {
		mtx_unlock(&domain_mtx);
		free(data, M_NECP_DOM);
		free(d, M_NECP_DOM);
		return (ENOMEM);
	}
	do {					/* the next free number of its space */
		id = last[trie] + 1;
		if (id < first || (!trie && id > DOMAIN_FILTER_ID_MAX))
			id = first;
		last[trie] = id;
	} while (domain_find(id) != NULL);
	d->id = id;
	if (trie)
		((struct nd_trie_request *)data)->id = id;
	LIST_INSERT_HEAD(&domains, d, link);
	mtx_unlock(&domain_mtx);
	return (copyout(&id, out, 4));
}

/* remove one (id != 0) or all of a session's filters or tries; a given number may be another session's, as on XNU */
static int
domain_remove(const void *owner, bool trie, uint32_t id)
{
	LIST_HEAD(, necp_domain) gone = LIST_HEAD_INITIALIZER(gone);
	struct necp_domain *d, *t;
	int error = id != 0 ? ENOENT : 0;

	mtx_lock(&domain_mtx);
	LIST_FOREACH_SAFE(d, &domains, link, t)
		if ((d->id > DOMAIN_FILTER_ID_MAX) == trie && (id != 0 ? d->id == id : d->owner == owner)) {
			LIST_REMOVE(d, link);
			LIST_INSERT_HEAD(&gone, d, link);
			error = 0;
		}
	mtx_unlock(&domain_mtx);
	while ((d = LIST_FIRST(&gone)) != NULL) {
		LIST_REMOVE(d, link);
		free(d->data, M_NECP_DOM);
		free(d, M_NECP_DOM);
	}
	return (error);
}

/* TRIE_DUMP_ALL: u32 count, then the 40 bytes of every trie request */
static int
domain_dump(void *out, size_t outlen)
{
	uint8_t buf[2000];
	struct necp_domain *d;
	uint32_t count = 0;
	size_t n = 4;

	mtx_lock(&domain_mtx);
	LIST_FOREACH(d, &domains, link)
		if (d->id > DOMAIN_FILTER_ID_MAX) {
			if (n + sizeof(struct nd_trie_request) <= sizeof(buf))
				memcpy(buf + n, d->data, sizeof(struct nd_trie_request));
			n += sizeof(struct nd_trie_request);
			count++;
		}
	mtx_unlock(&domain_mtx);
	if (count == 0)
		return (ENOENT);
	if (out == NULL || n > outlen || n > sizeof(buf))
		return (EINVAL);
	memcpy(buf, &count, 4);
	return (copyout(buf, out, n));
}

/* the actions 12 .. 18 of a policy session */
int
necp_domain_action(const void *owner, uint32_t action, const void *in, size_t inlen, void *out, size_t outlen)
{
	bool trie = action >= 15;
	uint32_t id;

	switch (action) {
	case 12:
	case 15:
		return (domain_add(owner, trie, in, inlen, out, outlen));
	case 13:
	case 16:
		if (inlen < 4 || in == NULL || copyin(in, &id, 4) != 0 || id == 0)
			return (EINVAL);
		return (domain_remove(owner, trie, id));
	case 14:
	case 17:
		return (domain_remove(owner, trie, 0));
	case 18:
		return (domain_dump(out, outlen));
	}
	return (EINVAL);
}

void
necp_domain_session_closed(const void *owner)
{
	(void)domain_remove(owner, false, 0);
	(void)domain_remove(owner, true, 0);
}
