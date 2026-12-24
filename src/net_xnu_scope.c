/*
 * net_xnu_scope.c: interface-scoped routes of XNU (RTF_IFSCOPE) on FreeBSD.  XNU keeps, next to the normal ("unscoped") routes, routes that only a lookup scoped to one
 * interface sees: IPMonitor installs a default route per non-primary interface, "route -ifscope en1" names them, and a socket with IP_BOUND_IF / IPV6_BOUND_IF looks only there.
 * FreeBSD has no such thing, but it has several routing tables (FIBs): every interface that is scoped to gets its own FIB (net.fibs grows by one; tables of the administrator are
 * not touched), which holds
 *   - the connected routes of that interface (copied here, followed when the addresses or the link change),
 *   - the scoped routes that programs add (RTF_STATIC or RTF_GATEWAY; only these are shown in a dump, with XNU's flag I),
 *   - a copy of the unscoped default route while that goes through this interface (marked RTF_PROTO3, never shown): on XNU the primary interface's default serves its scope too.
 * A bound socket gets the FIB (SO_SETFIB), so FreeBSD's own route lookup of the socket does the scoping.  Routing messages with RTF_IFSCOPE are done here (rib_action on the FIB)
 * and their answers are put on the XNU routing sockets directly: FreeBSD would only hand them to sockets of the same FIB.
 * BSD-2-Clause, pearOS.
 */
/* the prefix accessors of net/route/route_ctl.h are declared per protocol; FreeBSD's GENERIC has both */
#ifndef INET
#define	INET	1
#endif
#ifndef INET6
#define	INET6	1
#endif
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/sysent.h>
#include <sys/errno.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/rmlock.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sockbuf.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sx.h>
#include <sys/taskqueue.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_private.h>
#include <net/vnet.h>
#include <net/route.h>
#include <net/route/nhop.h>
#include <net/route/route_ctl.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_NXNU_SC, "darwin_netxnuscope", "darwinator scoped routes");

#define	SCOPE_MAX	64
#define	SCOPE_MIRROR	RTF_PROTO3
/* SA_SIZE of net/route.h casts the const away */
#define	SCOPE_SA_SIZE(sa)	((sa)->sa_len == 0 ? sizeof(long) : 1 + (((sa)->sa_len - 1) | (sizeof(long) - 1)))

static struct scope {
	u_int		ifindex;	/* 0: the table is free for the next interface */
	uint32_t	fib;		/* 0: never made */
} scopes[SCOPE_MAX];
static struct sx scope_sx;
SX_SYSINIT(nxnu_scope, &scope_sx, "darwin scoped routes");

struct rtsub {
	LIST_ENTRY(rtsub)	link;
	struct socket		*so;
};
static LIST_HEAD(, rtsub) rtsubs = LIST_HEAD_INITIALIZER(rtsubs);
static struct mtx rtsub_mtx;
MTX_SYSINIT(nxnu_rtsub, &rtsub_mtx, "darwin routing sockets", MTX_DEF);

static struct task scope_task;
static bool scope_ready;		/* nxnu_scope_init ran (at the first Mach-O exec) */
static eventhandler_tag eh_link, eh_addr, eh_if, eh_depart;
static struct rib_subscription *sub4, *sub6;

/* ---- the routing sockets of Darwin programs ---- */

void
nxnu_scope_listen(struct socket *so)
{
	struct rtsub *s = malloc(sizeof(*s), M_NXNU_SC, M_WAITOK | M_ZERO);

	s->so = so;
	mtx_lock(&rtsub_mtx);
	LIST_INSERT_HEAD(&rtsubs, s, link);
	mtx_unlock(&rtsub_mtx);
}

void
nxnu_scope_unlisten(struct socket *so)
{
	struct rtsub *s;

	mtx_lock(&rtsub_mtx);
	LIST_FOREACH(s, &rtsubs, link)
		if (s->so == so)
			break;
	if (s != NULL)
		LIST_REMOVE(s, link);
	mtx_unlock(&rtsub_mtx);
	free(s, M_NXNU_SC);
}

/* one message of FreeBSD's form to every routing socket of a Darwin program (their read converts it); own is left out when it does not want its own messages */
static void
scope_deliver(const char *msg, size_t len, struct socket *own)
{
	struct sockaddr src = { .sa_len = 2, .sa_family = PF_ROUTE };
	struct rtsub *s;
	struct mbuf *m;

	mtx_lock(&rtsub_mtx);
	LIST_FOREACH(s, &rtsubs, link) {
		if (s->so == own && (own->so_options & SO_USELOOPBACK) == 0)
			continue;
		if ((m = m_get2(len, M_NOWAIT, MT_DATA, M_PKTHDR)) == NULL)
			continue;
		memcpy(mtod(m, char *), msg, len);
		m->m_len = m->m_pkthdr.len = len;
		if (sbappendaddr(&s->so->so_rcv, &src, m, NULL) == 0) {
			soroverflow(s->so);
			m_freem(m);
		} else
			sorwakeup(s->so);
	}
	mtx_unlock(&rtsub_mtx);
}

/* ---- the tables ---- */

static uint32_t
scope_lookup_fib(u_int ifindex)
{
	int i;

	for (i = 0; i < SCOPE_MAX; i++)
		if (ifindex != 0 && scopes[i].ifindex == ifindex)
			return (scopes[i].fib);
	return (0);
}

uint32_t
nxnu_scope_fib_of(u_int ifindex)
{
	return (scope_lookup_fib(ifindex));
}

u_int
nxnu_scope_of_fib(uint32_t fib)
{
	int i;

	for (i = 0; i < SCOPE_MAX; i++)
		if (fib != 0 && scopes[i].fib == fib)
			return (scopes[i].ifindex);
	return (0);
}

/* net.fibs + 1: the sysctl wants a privilege that the program (which may only bind a socket) need not have */
static int
scope_new_fib(struct thread *td, uint32_t *fib)
{
	struct ucred *old = td->td_ucred;
	u_int n = 0, nn;
	size_t len = sizeof(n), ret;
	int error;

	CURVNET_SET(TD_TO_VNET(td));
	td->td_ucred = thread0.td_ucred;
	error = kernel_sysctlbyname(td, "net.fibs", &n, &len, NULL, 0, &ret, 0);
	if (error == 0) {
		nn = n + 1;
		error = kernel_sysctlbyname(td, "net.fibs", NULL, NULL, &nn, sizeof(nn), &ret, 0);
	}
	td->td_ucred = old;
	CURVNET_RESTORE();
	if (error == 0)
		*fib = n;
	return (error);
}

static void
sa_zero(struct sockaddr_storage *ss, int family)
{
	memset(ss, 0, sizeof(*ss));
	ss->ss_family = family;
	ss->ss_len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}

static int
scope_is_copy(const struct rtentry *rt __unused, const struct nhop_object *nh, void *arg __unused)
{
	int f = nhop_get_rtflags(nh);

	return ((f & SCOPE_MIRROR) != 0 || (f & (RTF_STATIC | RTF_GATEWAY)) == 0);
}

static int
scope_all(const struct rtentry *rt __unused, const struct nhop_object *nh __unused, void *arg __unused)
{
	return (1);
}

/*
 * Is there already a route for exactly this destination and prefix in the table?  (FreeBSD would add a second one next to it as another path of a multipath route; XNU answers
 * EEXIST.)  *copy says whether it is one of this file's copies.
 */
struct scope_prefix {
	const struct sockaddr	*dst, *mask;
	bool			found, copy;
};

static int
scope_prefix_len(const struct sockaddr *mask)
{
	const uint8_t *p = mask->sa_family == AF_INET6 ? ((const struct sockaddr_in6 *)mask)->sin6_addr.s6_addr :
	    (const uint8_t *)&((const struct sockaddr_in *)mask)->sin_addr;
	int i, n = 0, len = mask->sa_family == AF_INET6 ? 16 : 4;

	for (i = 0; i < len; i++)
		n += bitcount32(p[i]);
	return (n);
}

static int
scope_prefix_cb(struct rtentry *rt, void *arg)
{
	struct scope_prefix *q = arg;
	int plen, want = scope_prefix_len(q->mask), i;
	uint32_t scopeid;

	if (q->dst->sa_family == AF_INET) {
		struct in_addr a;

		rt_get_inet_prefix_plen(rt, &a, &plen, &scopeid);
		if (plen != want || ((ntohl(a.s_addr) ^ ntohl(((const struct sockaddr_in *)q->dst)->sin_addr.s_addr)) & (plen == 0 ? 0 : 0xffffffffu << (32 - plen))) != 0)
			return (0);
	} else {
		const uint8_t *d = ((const struct sockaddr_in6 *)q->dst)->sin6_addr.s6_addr;
		struct in6_addr a;

		rt_get_inet6_prefix_plen(rt, &a, &plen, &scopeid);
		if (plen != want)
			return (0);
		for (i = 0; i < plen; i++)
			if (((a.s6_addr[i / 8] ^ d[i / 8]) & (0x80 >> (i % 8))) != 0 && !(i / 8 == 2 || i / 8 == 3))	/* the scope of a link-local address */
				return (0);
	}
	q->found = true;
	if (scope_is_copy(rt, rt_get_raw_nhop(rt), NULL))
		q->copy = true;
	return (0);
}

static struct scope_prefix
scope_find(uint32_t fib, const struct sockaddr *dst, const struct sockaddr *mask)
{
	struct scope_prefix q = { .dst = dst, .mask = mask };

	rib_walk(fib, dst->sa_family, false, scope_prefix_cb, &q);
	return (q);
}

/* connected routes of the interface and the mirrored default into its table (scope_sx held, curvnet set) */
static void
scope_sync(const struct scope *s)
{
	static const int fams[] = { AF_INET, AF_INET6 };
	struct epoch_tracker et;
	struct ifnet *ifp;
	struct ifaddr *ifa;
	struct rib_cmd_info rc;
	u_int i;

	for (i = 0; i < nitems(fams); i++)
		rib_walk_del(s->fib, fams[i], scope_is_copy, NULL, false);
	NET_EPOCH_ENTER(et);
	ifp = ifnet_byindex(s->ifindex);
	if (ifp == NULL || (ifp->if_flags & IFF_UP) == 0 || ifp->if_link_state == LINK_STATE_DOWN) {
		NET_EPOCH_EXIT(et);
		return;
	}
	CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
		struct rt_addrinfo info = { 0 };
		struct sockaddr_dl sdl;
		int fam = ifa->ifa_addr->sa_family;

		if ((fam != AF_INET && fam != AF_INET6) || ifa->ifa_netmask == NULL)
			continue;
		memset(&sdl, 0, sizeof(sdl));
		sdl.sdl_len = sizeof(sdl);
		sdl.sdl_family = AF_LINK;
		sdl.sdl_index = ifp->if_index;
		sdl.sdl_type = ifp->if_type;
		info.rti_ifa = ifa;
		info.rti_ifp = ifp;
		info.rti_flags = RTF_UP;
		info.rti_info[RTAX_DST] = ifa->ifa_addr;
		info.rti_info[RTAX_NETMASK] = ifa->ifa_netmask;
		info.rti_info[RTAX_GATEWAY] = (struct sockaddr *)&sdl;
		if (!scope_find(s->fib, ifa->ifa_addr, ifa->ifa_netmask).found)
			(void)rib_action(s->fib, RTM_ADD, &info, &rc);
	}
	for (i = 0; i < nitems(fams); i++) {
		struct sockaddr_storage any, mask;
		struct rt_addrinfo info = { 0 };
		struct nhop_object *nh;

		sa_zero(&any, fams[i]);
		sa_zero(&mask, fams[i]);
		nh = rib_lookup(RT_DEFAULT_FIB, (struct sockaddr *)&any, NHR_NONE, 0);
		if (nh == NULL || nh->nh_ifp != ifp || (nhop_get_rtflags(nh) & RTF_GATEWAY) == 0)
			continue;
		if (scope_find(s->fib, (struct sockaddr *)&any, (struct sockaddr *)&mask).found)
			continue;		/* the program's own scoped default */
		info.rti_ifa = nh->nh_ifa;
		info.rti_ifp = ifp;
		info.rti_flags = RTF_UP | RTF_GATEWAY | SCOPE_MIRROR;
		info.rti_info[RTAX_DST] = (struct sockaddr *)&any;
		info.rti_info[RTAX_NETMASK] = (struct sockaddr *)&mask;
		info.rti_info[RTAX_GATEWAY] = &nh->gw_sa;
		(void)rib_action(s->fib, RTM_ADD, &info, &rc);
	}
	NET_EPOCH_EXIT(et);
}

/* the table of an interface; made when create is set.  0 and *fib, or an errno */
static int
scope_get(struct thread *td, u_int ifindex, bool create, uint32_t *fib)
{
	struct epoch_tracker et;
	struct scope *s = NULL;
	bool exists;
	int i, error = 0;

	sx_xlock(&scope_sx);
	if ((*fib = scope_lookup_fib(ifindex)) != 0)
		goto out;
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	exists = ifindex != 0 && ifnet_byindex(ifindex) != NULL;
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	if (!exists) {
		error = ENXIO;
		goto out;
	}
	if (!create) {
		error = ESRCH;
		goto out;
	}
	for (i = 0; i < SCOPE_MAX && s == NULL; i++)		/* a table that an interface left behind */
		if (scopes[i].ifindex == 0 && scopes[i].fib != 0)
			s = &scopes[i];
	for (i = 0; i < SCOPE_MAX && s == NULL; i++)
		if (scopes[i].fib == 0)
			s = &scopes[i];
	if (s == NULL)
		error = ENOBUFS;
	else if (s->fib == 0)
		error = scope_new_fib(td, &s->fib);
	if (error != 0)
		goto out;
	s->ifindex = ifindex;
	*fib = s->fib;
	{
		CURVNET_SET(TD_TO_VNET(td));
		scope_sync(s);
		CURVNET_RESTORE();
	}
out:
	sx_xunlock(&scope_sx);
	return (error);
}

/* ---- IP_BOUND_IF / IPV6_BOUND_IF ---- */

int
nxnu_scope_bind(struct thread *td, int fd, u_int ifindex)
{
	uint32_t fib = td->td_proc->p_fibnum;
	int error, val;

	if (ifindex != 0 && (error = scope_get(td, ifindex, true, &fib)) != 0)
		return (error);
	val = fib;
	return (kern_setsockopt(td, fd, SOL_SOCKET, SO_SETFIB, &val, UIO_SYSSPACE, sizeof(val)));
}

int
nxnu_scope_bound(struct thread *td, int fd, u_int *ifindex)
{
	struct file *fp;
	struct socket *so;
	cap_rights_t rights;
	int error;

	if ((error = getsock(td, fd, cap_rights_init_one(&rights, CAP_GETSOCKOPT), &fp)) != 0)
		return (error);
	so = fp->f_data;
	*ifindex = nxnu_scope_of_fib(so->so_fibnum);
	fdrop(fp, td);
	return (0);
}

/* ---- routing messages with RTF_IFSCOPE ---- */

/* a copy of an address of a message, in the form that the routing table wants (the scope of a link-local IPv6 address inside it) */
static void
scope_sa_copy(const struct sockaddr *sa, struct sockaddr_storage *ss, u_int ifindex)
{
	memset(ss, 0, sizeof(*ss));
	memcpy(ss, sa, MIN(sa->sa_len, sizeof(*ss)));
	if (ss->ss_family == AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;

		if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) {
			s6->sin6_addr.s6_addr16[1] = htons(s6->sin6_scope_id != 0 ? s6->sin6_scope_id : ifindex);
			s6->sin6_scope_id = 0;
		}
	}
}

static size_t
scope_put_sa(char *p, const struct sockaddr *sa)
{
	struct sockaddr_storage ss;
	size_t n = SCOPE_SA_SIZE(sa);

	memset(&ss, 0, sizeof(ss));
	memcpy(&ss, sa, MIN(sa->sa_len, sizeof(ss)));
	if (ss.ss_family == AF_INET6) {				/* out of the table's form */
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

		if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) {
			s6->sin6_scope_id = ntohs(s6->sin6_addr.s6_addr16[1]);
			s6->sin6_addr.s6_addr16[1] = 0;
		}
	}
	memcpy(p, &ss, n);
	return (n);
}

/*
 * RTM_ADD / RTM_DELETE / RTM_CHANGE / RTM_GET with RTF_IFSCOPE, already in FreeBSD's form (in, len); rtm_index names the interface.  The answer goes to the routing sockets.
 */
int
nxnu_scope_rt_write(struct socket *so, char *in, size_t len, struct thread *td)
{
	struct rt_msghdr *rtm = (struct rt_msghdr *)in, *r;
	const struct sockaddr *sa[RTAX_MAX] = { NULL };
	struct sockaddr_storage dst, mask, gw, o_dst, o_mask, o_gw;
	struct rt_addrinfo info = { 0 };
	struct rib_cmd_info rc = { 0 };
	struct epoch_tracker et;
	struct nhop_object *nh = NULL;
	struct ifnet *ifp;
	u_int ifindex = rtm->rtm_index;
	uint32_t fib = 0;
	char *p, out[sizeof(struct rt_msghdr) + 3 * sizeof(struct sockaddr_storage)];
	size_t off = sizeof(*rtm), olen;
	int i, error, flags = 0, fam;
	bool mirrored = false, has_mask, resync = false;

	for (i = 0; i < NXNU_RTAX_MAX && off < len; i++) {
		const struct sockaddr *a = (const struct sockaddr *)(in + off);

		if ((rtm->rtm_addrs & (1 << i)) == 0)
			continue;
		if (off + SCOPE_SA_SIZE(a) > len)
			return (EINVAL);
		sa[i] = a;
		off += SCOPE_SA_SIZE(a);
	}
	if (sa[RTAX_DST] == NULL || ((fam = sa[RTAX_DST]->sa_family) != AF_INET && fam != AF_INET6))
		return (EINVAL);
	if (rtm->rtm_type != RTM_GET && (error = priv_check(td, PRIV_NET_ROUTE)) != 0)
		return (error);
	error = scope_get(td, ifindex, rtm->rtm_type == RTM_ADD || rtm->rtm_type == RTM_GET, &fib);
	if (error != 0)
		return (error);

	scope_sa_copy(sa[RTAX_DST], &dst, ifindex);
	sa_zero(&mask, fam);
	has_mask = (rtm->rtm_addrs & RTA_NETMASK) != 0 && (rtm->rtm_flags & RTF_HOST) == 0;
	if (has_mask && sa[RTAX_NETMASK] != NULL) {		/* a mask of length 0 or of another family means zero bytes */
		size_t at = fam == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr);
		size_t end = fam == AF_INET ? at + 4 : at + 16;
		size_t have = MIN(sa[RTAX_NETMASK]->sa_len, end);

		if (have > at)
			memcpy((char *)&mask + at, (const char *)sa[RTAX_NETMASK] + at, have - at);
	}

	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	if ((ifp = ifnet_byindex(ifindex)) == NULL) {
		error = ENXIO;
		goto done;
	}
	info.rti_info[RTAX_DST] = (struct sockaddr *)&dst;
	info.rti_flags = rtm->rtm_flags & (RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC | RTF_REJECT | RTF_BLACKHOLE | RTF_PROTO1 | RTF_PROTO2);
	if (has_mask)
		info.rti_info[RTAX_NETMASK] = (struct sockaddr *)&mask;
	else
		info.rti_flags |= RTF_HOST;
	info.rti_mflags = rtm->rtm_inits;
	info.rti_rmx = &rtm->rtm_rmx;
	if (sa[RTAX_GATEWAY] != NULL) {
		scope_sa_copy(sa[RTAX_GATEWAY], &gw, ifindex);
		info.rti_info[RTAX_GATEWAY] = (struct sockaddr *)&gw;
	}

	if (!has_mask)
		memset((char *)&mask + (fam == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr)), 0xff, fam == AF_INET ? 4 : 16);
	switch (rtm->rtm_type) {
	case RTM_ADD:
	case RTM_CHANGE:
		if (info.rti_info[RTAX_GATEWAY] == NULL) {
			error = EINVAL;
			break;
		}
		info.rti_ifp = ifp;
		info.rti_ifa = ifaof_ifpforaddr((struct sockaddr *)(gw.ss_family == fam ? &gw : &dst), ifp);
		if (info.rti_ifa == NULL) {
			error = ENETUNREACH;
			break;
		}
		info.rti_flags |= RTF_UP | RTF_STATIC;
		if (rtm->rtm_type == RTM_ADD) {			/* the mirrored default gives way to the program's own */
			struct scope_prefix q = scope_find(fib, (struct sockaddr *)&dst, (struct sockaddr *)&mask);

			if (q.found && !q.copy) {
				error = EEXIST;
				break;
			}
			if (q.found)				/* a copy gives way to the program's own route */
				rib_walk_del(fib, fam, scope_is_copy, NULL, false);
			error = rib_action(fib, RTM_ADD, &info, &rc);
			resync = true;
		} else
			error = rib_action(fib, RTM_CHANGE, &info, &rc);
		if (error == 0)
			nh = rc.rc_nh_new;
		break;
	case RTM_DELETE: {
		struct scope_prefix q = scope_find(fib, (struct sockaddr *)&dst, (struct sockaddr *)&mask);

		if (!q.found || q.copy) {			/* the copies are not the program's */
			error = ESRCH;
			break;
		}
		error = rib_action(fib, RTM_DELETE, &info, &rc);
		if (error == 0) {
			nh = rc.rc_nh_old;
			resync = true;		/* the copies come back */
		}
		break;
	}
	case RTM_GET:
		/* the longest match in the scope; a lookup for the unscoped default also answers when that goes through the interface */
		nh = rib_lookup(fib, (struct sockaddr *)&dst, NHR_NONE, 0);
		if (nh == NULL || nh->nh_ifp != ifp) {
			nh = rib_lookup(RT_DEFAULT_FIB, (struct sockaddr *)&dst, NHR_NONE, 0);
			mirrored = true;
			if (nh == NULL || nh->nh_ifp != ifp) {
				nh = NULL;
				error = ESRCH;
			}
		}
		break;
	default:
		error = EOPNOTSUPP;
		break;
	}
done:
	memset(out, 0, sizeof(*rtm));
	r = (struct rt_msghdr *)out;
	r->rtm_version = RTM_VERSION;
	r->rtm_type = rtm->rtm_type;
	r->rtm_index = ifindex;
	r->rtm_pid = td->td_proc->p_pid;
	r->rtm_seq = rtm->rtm_seq;
	r->rtm_errno = error;
	p = out + sizeof(*r);
	if (nh != NULL) {
		flags = nhop_get_rtflags(nh);
		mirrored = mirrored || (flags & SCOPE_MIRROR) != 0;
		r->rtm_rmx.rmx_mtu = nh->nh_mtu;
	} else
		flags = rtm->rtm_flags;
	r->rtm_flags = (flags & ~SCOPE_MIRROR) | (mirrored ? 0 : NXNU_RTF_IFSCOPE) | (error == 0 ? RTF_DONE : 0);
	/* the destination and the mask: what was asked for, except for a RTM_GET of an address, which names the route that was found */
	o_dst = dst;
	o_mask = mask;
	if (rtm->rtm_type == RTM_GET && error == 0 && !has_mask) {
		struct sockaddr_storage any;

		sa_zero(&any, fam);
		if ((flags & RTF_GATEWAY) != 0 && (flags & RTF_HOST) == 0) {
			o_dst = any;				/* the default route is the only gateway route a scope holds as a rule */
			o_mask = any;
			has_mask = true;
		}
	}
	p += scope_put_sa(p, (struct sockaddr *)&o_dst);
	r->rtm_addrs = RTA_DST;
	if (nh != NULL && (flags & RTF_GATEWAY) != 0) {
		p += scope_put_sa(p, &nh->gw_sa);
		r->rtm_addrs |= RTA_GATEWAY;
	} else if (sa[RTAX_GATEWAY] != NULL) {
		o_gw = gw;
		p += scope_put_sa(p, (struct sockaddr *)&o_gw);
		r->rtm_addrs |= RTA_GATEWAY;
	}
	if (has_mask) {
		p += scope_put_sa(p, (struct sockaddr *)&o_mask);
		r->rtm_addrs |= RTA_NETMASK;
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	if (resync) {				/* after the epoch: the answer holds nothing of the table any more */
		sx_xlock(&scope_sx);
		for (i = 0; i < SCOPE_MAX; i++)
			if (scopes[i].ifindex == ifindex) {
				CURVNET_SET(TD_TO_VNET(td));
				scope_sync(&scopes[i]);
				CURVNET_RESTORE();
			}
		sx_xunlock(&scope_sx);
	}
	r->rtm_msglen = olen = p - out;
	scope_deliver(out, olen, so);
	if (error == 0 && rtm->rtm_type != RTM_GET)
		nxnu_path_changed();
	return (error);
}

/* ---- the dump: the scoped routes of every table behind the unscoped ones ---- */

/* a connected route whose subnet the unscoped table gives to another interface: XNU lists it scoped ("UCSI") */
static bool
scope_second_interface(struct thread *td, const struct rt_msghdr *rtm, u_int ifindex)
{
	const struct sockaddr *dst = (const struct sockaddr *)(rtm + 1);
	struct epoch_tracker et;
	struct nhop_object *nh;
	bool r;

	if ((rtm->rtm_addrs & RTA_DST) == 0 || (dst->sa_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((const struct sockaddr_in6 *)dst)->sin6_addr)))
		return (false);
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	nh = rib_lookup(RT_DEFAULT_FIB, dst, NHR_NONE, 0);
	r = nh != NULL && (nhop_get_rtflags(nh) & RTF_GATEWAY) == 0 && nh->nh_ifp->if_index != ifindex && (nh->nh_ifp->if_flags & IFF_LOOPBACK) == 0;
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	return (r);
}

int
nxnu_scope_dump(struct thread *td, int fam, char **bufp, size_t *lenp)
{
	int i, error = 0;

	sx_slock(&scope_sx);
	for (i = 0; i < SCOPE_MAX && error == 0; i++) {
		char *part = NULL, *nb;
		size_t plen = 0, p, n;

		if (scopes[i].ifindex == 0 || scopes[i].fib == 0)
			continue;
		if ((error = nxnu_bsd_rtdump_fib(td, fam, scopes[i].fib, &part, &plen)) != 0)
			break;
		nb = malloc(*lenp + plen, M_NXNU_SC, M_WAITOK);
		memcpy(nb, *bufp, *lenp);
		for (p = 0, n = *lenp; p + sizeof(struct rt_msghdr) <= plen;) {
			struct rt_msghdr *rtm = (struct rt_msghdr *)(part + p);

			if (rtm->rtm_msglen == 0 || p + rtm->rtm_msglen > plen)
				break;
			if ((rtm->rtm_flags & SCOPE_MIRROR) == 0 && ((rtm->rtm_flags & (RTF_STATIC | RTF_GATEWAY)) != 0 ||
			    scope_second_interface(td, rtm, scopes[i].ifindex))) {
				rtm->rtm_flags |= NXNU_RTF_IFSCOPE;
				memcpy(nb + n, rtm, rtm->rtm_msglen);
				n += rtm->rtm_msglen;
			}
			p += rtm->rtm_msglen;
		}
		nxnu_free_rtbuf(part);
		nxnu_free_rtbuf(*bufp);
		*bufp = nxnu_alloc_rtbuf(n);
		memcpy(*bufp, nb, n);
		*lenp = n;
		free(nb, M_NXNU_SC);
	}
	sx_sunlock(&scope_sx);
	return (error);
}

/* ---- changes of the system: the copies follow, NECP looks at the paths again ---- */

static void
scope_task_fn(void *arg __unused, int pending __unused)
{
	int i;

	sx_xlock(&scope_sx);
	CURVNET_SET(vnet0);
	for (i = 0; i < SCOPE_MAX; i++)
		if (scopes[i].ifindex != 0)
			scope_sync(&scopes[i]);
	CURVNET_RESTORE();
	sx_xunlock(&scope_sx);
	darwin_necp_path_update();
}

void
nxnu_path_changed(void)
{
	if (scope_ready)
		taskqueue_enqueue(taskqueue_thread, &scope_task);
}

static void
scope_route_event(struct rib_head *rh __unused, struct rib_cmd_info *rc __unused, void *arg __unused)
{
	nxnu_path_changed();
}

static void
scope_link_event(void *arg __unused, struct ifnet *ifp __unused, int state __unused)
{
	nxnu_path_changed();
}

static void
scope_if_event(void *arg __unused, struct ifnet *ifp __unused, int ev __unused)
{
	nxnu_path_changed();
}

static void
scope_addr_event(void *arg __unused, struct ifnet *ifp __unused, struct ifaddr *ifa __unused, int ev __unused)
{
	nxnu_path_changed();
}

static void
scope_depart(void *arg __unused, struct ifnet *ifp)
{
	static const int fams[] = { AF_INET, AF_INET6 };
	int i;
	u_int j;

	nxnu_agent_departed(ifp->if_index);
	sx_xlock(&scope_sx);
	for (i = 0; i < SCOPE_MAX; i++)
		if (scopes[i].ifindex == ifp->if_index) {
			CURVNET_SET(ifp->if_vnet);
			for (j = 0; j < nitems(fams); j++)
				rib_walk_del(scopes[i].fib, fams[j], scope_all, NULL, false);
			CURVNET_RESTORE();
			scopes[i].ifindex = 0;
		}
	sx_xunlock(&scope_sx);
	nxnu_path_changed();
}

void
nxnu_scope_init(void)
{
	TASK_INIT(&scope_task, 0, scope_task_fn, NULL);
	eh_link = EVENTHANDLER_REGISTER(ifnet_link_event, scope_link_event, NULL, EVENTHANDLER_PRI_ANY);
	eh_if = EVENTHANDLER_REGISTER(ifnet_event, scope_if_event, NULL, EVENTHANDLER_PRI_ANY);
	eh_addr = EVENTHANDLER_REGISTER(ifaddr_event_ext, scope_addr_event, NULL, EVENTHANDLER_PRI_ANY);
	eh_depart = EVENTHANDLER_REGISTER(ifnet_departure_event, scope_depart, NULL, EVENTHANDLER_PRI_ANY);
	CURVNET_SET(vnet0);
	sub4 = rib_subscribe(RT_DEFAULT_FIB, AF_INET, scope_route_event, NULL, RIB_NOTIFY_DELAYED, true);
	sub6 = rib_subscribe(RT_DEFAULT_FIB, AF_INET6, scope_route_event, NULL, RIB_NOTIFY_DELAYED, true);
	CURVNET_RESTORE();
	scope_ready = true;
}

void
nxnu_scope_fini(void)
{
	struct rtsub *s;

	if (!scope_ready)
		return;
	{
		struct epoch_tracker et;

		NET_EPOCH_ENTER(et);	/* rib_unsubscribe() asserts the epoch (a kernel with INVARIANTS panics at kldunload) */
		if (sub4 != NULL)
			rib_unsubscribe(sub4);
		if (sub6 != NULL)
			rib_unsubscribe(sub6);
		NET_EPOCH_EXIT(et);
	}
	NET_EPOCH_WAIT();
	EVENTHANDLER_DEREGISTER(ifnet_link_event, eh_link);
	EVENTHANDLER_DEREGISTER(ifnet_event, eh_if);
	EVENTHANDLER_DEREGISTER(ifaddr_event_ext, eh_addr);
	EVENTHANDLER_DEREGISTER(ifnet_departure_event, eh_depart);
	taskqueue_drain(taskqueue_thread, &scope_task);
	sx_xlock(&scope_sx);
	CURVNET_SET(vnet0);
	for (int i = 0; i < SCOPE_MAX; i++)		/* the tables stay (net.fibs cannot shrink): leave them empty */
		if (scopes[i].fib != 0) {
			rib_walk_del(scopes[i].fib, AF_INET, scope_all, NULL, false);
			rib_walk_del(scopes[i].fib, AF_INET6, scope_all, NULL, false);
		}
	CURVNET_RESTORE();
	sx_xunlock(&scope_sx);
	while ((s = LIST_FIRST(&rtsubs)) != NULL) {
		LIST_REMOVE(s, link);
		free(s, M_NXNU_SC);
	}
}
