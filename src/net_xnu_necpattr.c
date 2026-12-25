/*
 * net_xnu_necpattr.c: what a socket of XNU remembers for network policy and gives back: SO_NECP_ATTRIBUTES (domain, account, domain owner, context and tracker
 * domain as TLVs of one byte of type and four of length) and the two tracker marks.  libsystem_networkextension writes and reads them.  As xnu's
 * necp_set_socket_attributes / necp_get_socket_attributes (bsd/net/necp_client.c): a set replaces every attribute except when it holds the context alone; a get writes
 * the strings without their NUL, and nothing (the length stays) when there is none.  Nothing here acts on them.  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/domain.h>
#include <sys/file.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sysent.h>

#include "darwinator.h"
#include "net_xnu.h"

#define	X_SO_NECP_ATTRIBUTES	0x1109
#define	X_SO_MARK_TRACKER	0x1125
#define	X_SO_MARK_NON_APP	0x1126
#define	NA_STRMAX		253		/* NECP_MAX_SOCKET_ATTRIBUTE_STRING_LENGTH */
#define	NA_HDR			5
#define	NA_CONTEXT		13

/* in the order XNU writes them out */
static const uint8_t na_type[] = { 7 /* domain */, 11 /* domain owner */, NA_CONTEXT, 12 /* tracker domain */, 8 /* account */ };
#define	NA_COUNT		nitems(na_type)
#define	NA_GETMAX		(NA_COUNT * (NA_HDR + NA_STRMAX))

struct necpattr {
	LIST_ENTRY(necpattr)	link;
	struct socket		*so;
	int			mark[2];
	bool			has[nitems(na_type)];	/* an empty string is an attribute too */
	char			str[nitems(na_type)][NA_STRMAX + 1];
};

static MALLOC_DEFINE(M_NECPATTR, "darwin_necpattr", "darwinator NECP socket attributes");
static LIST_HEAD(, necpattr) necpattrs = LIST_HEAD_INITIALIZER(necpattrs);
static struct mtx necpattr_mtx;
MTX_SYSINIT(necpattr, &necpattr_mtx, "darwin necpattr", MTX_DEF);

static struct necpattr *
na_find(struct socket *so)
{
	struct necpattr *a;

	mtx_assert(&necpattr_mtx, MA_OWNED);
	LIST_FOREACH(a, &necpattrs, link)
		if (a->so == so)
			return (a);
	return (NULL);
}

/* the last reference of the socket is gone */
static void
na_dtor(struct socket *so)
{
	struct necpattr *a;

	mtx_lock(&necpattr_mtx);
	if ((a = na_find(so)) != NULL)
		LIST_REMOVE(a, link);
	mtx_unlock(&necpattr_mtx);
	free(a, M_NECPATTR);
}

/* the record of a socket, made on first use; returns with the mutex held, or NULL when another subsystem has the socket's destructor */
static struct necpattr *
na_get_locked(struct socket *so)
{
	struct necpattr *a, *n;

	n = malloc(sizeof(*n), M_NECPATTR, M_WAITOK | M_ZERO);
	mtx_lock(&necpattr_mtx);
	if ((a = na_find(so)) == NULL && (so->so_dtor == NULL || so->so_dtor == na_dtor)) {
		n->so = so;
		so->so_dtor = na_dtor;
		LIST_INSERT_HEAD(&necpattrs, n, link);
		return (n);
	}
	free(n, M_NECPATTR);
	if (a == NULL)
		mtx_unlock(&necpattr_mtx);
	return (a);
}

/* the string of the first TLV of a type, or NULL */
static const uint8_t *
na_tlv(const uint8_t *b, size_t len, uint8_t type, uint32_t *n)
{
	for (size_t at = 0; at + NA_HDR <= len; at += NA_HDR + *n) {
		memcpy(n, b + at + 1, sizeof(*n));
		if (*n > len - at - NA_HDR)
			break;
		if (b[at] == type)
			return (b + at + NA_HDR);
	}
	return (NULL);
}

static int
na_set(struct socket *so, const void *ubuf, size_t len)
{
	struct necpattr *a;
	const uint8_t *s;
	uint8_t *b;
	uint32_t n;
	bool context_only;
	int error;

	if (len == 0 || len > 4 * (NA_HDR + NA_STRMAX))
		return (0);
	b = malloc(len, M_NECPATTR, M_WAITOK);
	if ((error = copyin(ubuf, b, len)) != 0) {
		free(b, M_NECPATTR);
		return (error);
	}
	context_only = na_tlv(b, len, NA_CONTEXT, &n) != NULL && len == NA_HDR + n;
	if ((a = na_get_locked(so)) != NULL) {
		for (u_int i = 0; i < NA_COUNT; i++) {
			if (context_only && na_type[i] != NA_CONTEXT)
				continue;
			bzero(a->str[i], sizeof(a->str[i]));
			s = na_tlv(b, len, na_type[i], &n);
			if ((a->has[i] = s != NULL && n != 0 && n <= NA_STRMAX))
				memcpy(a->str[i], s, n);
		}
		mtx_unlock(&necpattr_mtx);
	}
	free(b, M_NECPATTR);
	return (0);
}

static int
na_getopt(struct socket *so, void *ubuf, socklen_t *ulen)
{
	struct necpattr *a;
	uint8_t *b;
	size_t at = 0;
	socklen_t len;
	int error;

	if ((error = copyin(ulen, &len, sizeof(len))) != 0)
		return (error);
	b = malloc(NA_GETMAX, M_NECPATTR, M_WAITOK);
	mtx_lock(&necpattr_mtx);
	if ((a = na_find(so)) != NULL)
		for (u_int i = 0; i < NA_COUNT; i++) {
			uint32_t n = strlen(a->str[i]);

			if (!a->has[i])
				continue;
			b[at] = na_type[i];
			memcpy(b + at + 1, &n, sizeof(n));
			memcpy(b + at + NA_HDR, a->str[i], n);
			at += NA_HDR + n;
		}
	mtx_unlock(&necpattr_mtx);
	if (at != 0) {
		len = MIN(len, at);
		if ((error = copyout(b, ubuf, len)) == 0)
			error = copyout(&len, ulen, sizeof(len));
	}
	free(b, M_NECPATTR);
	return (error);
}

static int
na_mark(struct socket *so, int which, struct darwin_args *uap, bool set)
{
	struct necpattr *a;
	socklen_t len;
	int error, v = 0;

	if (set) {
		if ((socklen_t)uap->a[4] != sizeof(v))
			return (EINVAL);
		if ((error = copyin((void *)uap->a[3], &v, sizeof(v))) != 0)
			return (error);
		if ((a = na_get_locked(so)) != NULL) {
			a->mark[which] = v != 0;
			mtx_unlock(&necpattr_mtx);
		}
		return (0);
	}
	if ((error = copyin((void *)uap->a[4], &len, sizeof(len))) != 0)
		return (error);
	mtx_lock(&necpattr_mtx);
	if ((a = na_find(so)) != NULL)
		v = a->mark[which];
	mtx_unlock(&necpattr_mtx);
	len = MIN(len, sizeof(v));
	if ((error = copyout(&v, (void *)uap->a[3], len)) == 0)
		error = copyout(&len, (void *)uap->a[4], sizeof(len));
	return (error);
}

/* true when (s, SOL_SOCKET, name) is one of these options of an internet socket: *res is the call's result */
bool
nxnu_necpattr_sockopt(struct thread *td, struct darwin_args *uap, bool set, int *res)
{
	int name = (int)uap->a[2], family;
	struct socket *so;
	struct file *fp;

	if (name != X_SO_NECP_ATTRIBUTES && name != X_SO_MARK_TRACKER && name != X_SO_MARK_NON_APP)
		return (false);
	if ((*res = getsock(td, (int)uap->a[0], &cap_no_rights, &fp)) != 0)
		return (true);
	so = fp->f_data;
	family = so->so_proto->pr_domain->dom_family;
	if (family != AF_INET && family != AF_INET6) {
		fdrop(fp, td);
		return (false);
	}
	if (name != X_SO_NECP_ATTRIBUTES)
		*res = na_mark(so, name == X_SO_MARK_NON_APP, uap, set);
	else if (set)
		*res = na_set(so, (void *)uap->a[3], (socklen_t)uap->a[4]);
	else
		*res = na_getopt(so, (void *)uap->a[3], (void *)uap->a[4]);
	fdrop(fp, td);
	return (true);
}

/* unload: sockets that live on must not call into the module */
void
nxnu_necpattr_fini(void)
{
	struct necpattr *a;

	mtx_lock(&necpattr_mtx);
	while ((a = LIST_FIRST(&necpattrs)) != NULL) {
		LIST_REMOVE(a, link);
		a->so->so_dtor = NULL;
		mtx_unlock(&necpattr_mtx);
		free(a, M_NECPATTR);
		mtx_lock(&necpattr_mtx);
	}
	mtx_unlock(&necpattr_mtx);
}
