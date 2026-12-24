/*
 * NECP (Network Extension Control Policy): necp_open (501) and necp_client_action (502), the way Network.framework asks the kernel about a path before it makes a socket.  A program
 * adds a client (a TLV list of parameters: the remote endpoint, the interface it wants ...), reads the result (which interface, whether the path is satisfied) and removes it.  The
 * sockets themselves are normal sockets; the kernel only keeps the clients and answers the path with the interface that the remote address is reachable on.
 *
 * This is the kernel side of the question "is there a path": the clients belong to the necp descriptor; the result of a client comes from FreeBSD's routing tables (the unscoped
 * one, or the interface's own table of net_xnu_scope.c) with the interface constraints of the parameters (bound, required type, prohibited); the descriptor is readable while a
 * client has a result that was not read, and the results are built again when routes, addresses or links change (XNU: necp_client.c, necp_fd_poll / necp_client_copy).  Also
 * COPY_PARAMETERS, COPY_LIST, COPY_INTERFACE, ADD_FLOW / REMOVE_FLOW (registration id and the statistics blocks), CLAIM, AGENT (accepted, nothing is done), MAP_SYSCTLS (ENOTSUP).
 * Not there: network agents, policy sessions (necp_session_*), nexus.  The constants and the layout of the result are those of Apple's public header bsd/net/necp.h (APSL, read
 * for the numbers only; no code is copied).
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/queue.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/poll.h>
#include <sys/selinfo.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <sys/mman.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_private.h>
#include <net/if_types.h>
#include <net/vnet.h>
#include <net/route.h>
#include <net/route/nhop.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "net_xnu.h"

#include <sys/sysctl.h>

SYSCTL_DECL(_kern_darwinator);
int darwin_necp_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, necp_trace, CTLFLAG_RW, &darwin_necp_trace, 0, "1: log every necp_open / necp_client_action (action, sizes, result)");

static MALLOC_DEFINE(M_DARWIN_NECP, "darwin_necp", "darwinator NECP clients");

#define	NECP_ACTION_ADD			1
#define	NECP_ACTION_REMOVE		2
#define	NECP_ACTION_COPY_PARAMETERS	3
#define	NECP_ACTION_COPY_RESULT		4
#define	NECP_ACTION_COPY_LIST		5
#define	NECP_ACTION_AGENT		7
#define	NECP_ACTION_COPY_AGENT		8
#define	NECP_ACTION_COPY_INTERFACE	9
#define	NECP_ACTION_MAP_SYSCTLS		13
#define	NECP_ACTION_UPDATE_CACHE	14
#define	NECP_ACTION_COPY_UPDATED_RESULT	16
#define	NECP_ACTION_ADD_FLOW		17
#define	NECP_ACTION_REMOVE_FLOW		18
#define	NECP_ACTION_CLAIM		19
#define	NECP_ACTION_GET_INTERFACE_ADDRESS 21
#define	NECP_ACTION_COPY_UPDATED_RESULT_FINAL 26

#define	TLV_BOUND_INTERFACE	9
#define	TLV_PROHIBIT_INTERFACE	100
#define	TLV_PROHIBIT_IF_TYPE	101
#define	TLV_REQUIRE_IF_TYPE	111
#define	TLV_REMOTE_ENDPOINT	201

/* the functional types of XNU (ifru_functional_type, net/if.h) */
#define	FT_LOOPBACK	1
#define	FT_WIRED	2
#define	FT_WIFI_INFRA	3

#define	R_CLIENT_ID	1
#define	R_POLICY_RESULT	2
#define	R_POLICY_PARAM	3
#define	R_FILTER_UNIT	4
#define	R_FLAGS		7
#define	R_INTERFACE	8
#define	R_MTU		10
#define	R_LOCAL_ENDPOINT	200
#define	R_REMOTE_ENDPOINT	201

#define	RF_IS_LOCAL	0x0001
#define	RF_IS_DIRECT	0x0002
#define	RF_HAS_IPV4	0x0004
#define	RF_HAS_IPV6	0x0008
#define	RF_SATISFIED	0x0020
#define	RF_FLOW_ASSIGNED 0x0040
#define	RF_FLOW_VIABLE	0x0080
#define	RF_ALLOW_QOS	0x1000

#define	NECP_MAX_CLIENTS	4096
#define	NECP_MAX_PARAMS		16384
#define	NECP_RESULT_MAX		256

struct necp_client {
	LIST_ENTRY(necp_client)	link;
	uint8_t			id[16];
	uint8_t			*params;
	uint32_t		plen;
	uint8_t			result[NECP_RESULT_MAX];
	uint32_t		rlen;
	bool			unread;		/* the program has not copied this result yet: the descriptor is readable */
};

/* one necp_open */
struct necp_fdata {
	LIST_ENTRY(necp_fdata)		link;
	LIST_HEAD(, necp_client)	clients;
	struct selinfo			si;
	struct vnet			*vnet;
};

/*
 * A flow (NECP_CLIENT_ACTION_ADD_FLOW): the kernel makes the registration id and, for every statistics request, maps a zeroed block of the caller's memory and gives its address back
 * (stats_addr).  Network.framework keeps the address (nw_path_flow_registration_get_stats_area) and reads and writes the counters there.  When the call did nothing, stats_addr stayed
 * what the caller had in its buffer (stack or heap garbage) and Networking wrote through it: random heap objects were overwritten (found 2026-12-18: objc_retain of a freed
 * object, "class" arguments that were heap pointers).
 */
#define	NECP_FLOW_MAX_STATS	4
#define	NECP_FLOW_HDR		36		/* uuid agent, uuid registration id, u16 flags, u16 stats request count */
#define	NECP_FLOW_STATS_REQ	24		/* u32 type, u32 version, u32 size, (pad), u64 address */
#define	NECP_STATS_MAX_SIZE	4096

struct necp_flow {
	LIST_ENTRY(necp_flow)	link;
	uint8_t			id[16];		/* registration id */
	pid_t			pid;
	uint64_t		addr[NECP_FLOW_MAX_STATS];
	uint32_t		size[NECP_FLOW_MAX_STATS];
};

static LIST_HEAD(, necp_flow) necp_flows = LIST_HEAD_INITIALIZER(necp_flows);
static LIST_HEAD(, necp_fdata) necp_fds = LIST_HEAD_INITIALIZER(necp_fds);
static struct mtx necp_mtx;
MTX_SYSINIT(darwin_necp, &necp_mtx, "darwin necp", MTX_DEF);
static int necp_nclients;

/* the TLV: u8 type, u32 length (packed), value */
static uint32_t
tlv_put(uint8_t *b, uint32_t off, uint8_t type, const void *val, uint32_t len)
{
	b[off] = type;
	memcpy(b + off + 1, &len, 4);
	if (len > 0)
		memcpy(b + off + 5, val, len);
	return (off + 5 + len);
}

/* what the parameters of a client ask of a path */
struct necp_want {
	struct sockaddr_storage	dst;		/* FreeBSD's form; ss_family 0: no remote endpoint */
	char			bound[IFNAMSIZ];
	char			prohibit[4][IFNAMSIZ];
	int			nprohibit;
	uint32_t		no_types;	/* bits of functional types */
	uint8_t			type;		/* required functional type, 0: any */
};

static void
necp_parse(const uint8_t *b, uint32_t blen, struct necp_want *w)
{
	uint32_t off = 0, l;

	memset(w, 0, sizeof(*w));
	while (off + 5 <= blen) {
		const uint8_t *v = b + off + 5;

		memcpy(&l, b + off + 1, 4);
		if (l > blen - off - 5)
			return;
		switch (b[off]) {
		case TLV_REMOTE_ENDPOINT:		/* a sockaddr of XNU: length, family, port, address */
			if (l >= 8 && v[1] == AF_INET) {
				struct sockaddr_in *s4 = (struct sockaddr_in *)&w->dst;

				s4->sin_len = sizeof(*s4);
				s4->sin_family = AF_INET;
				memcpy(&s4->sin_addr, v + 4, 4);
			} else if (l >= 28 && v[1] == NXNU_AF_INET6) {
				struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&w->dst;
				uint32_t scope;

				s6->sin6_len = sizeof(*s6);
				s6->sin6_family = AF_INET6;
				memcpy(&s6->sin6_addr, v + 8, 16);
				memcpy(&scope, v + 24, 4);
				if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) && scope != 0)
					s6->sin6_addr.s6_addr16[1] = htons(scope);
			}
			break;
		case TLV_BOUND_INTERFACE:
			memcpy(w->bound, v, MIN(l, IFNAMSIZ - 1));
			break;
		case TLV_PROHIBIT_INTERFACE:
			if (w->nprohibit < (int)nitems(w->prohibit))
				memcpy(w->prohibit[w->nprohibit++], v, MIN(l, IFNAMSIZ - 1));
			break;
		case TLV_PROHIBIT_IF_TYPE:
			if (l >= 1 && v[0] < 32)
				w->no_types |= 1u << v[0];
			break;
		case TLV_REQUIRE_IF_TYPE:
			if (l >= 1)
				w->type = v[0];
			break;
		}
		off += 5 + l;
	}
}

static int
necp_if_type(const struct ifnet *ifp)
{
	if (ifp->if_flags & IFF_LOOPBACK)
		return (FT_LOOPBACK);
	return (strncmp(ifp->if_dname, "wlan", 4) == 0 ? FT_WIFI_INFRA : FT_WIRED);
}

static bool
necp_if_ok(const struct ifnet *ifp, const struct necp_want *w)
{
	int i, t = necp_if_type(ifp);

	if ((ifp->if_flags & IFF_UP) == 0 || ifp->if_link_state == LINK_STATE_DOWN)
		return (false);
	if (w->bound[0] != '\0' && strcmp(ifp->if_xname, w->bound) != 0)
		return (false);
	if ((w->type != 0 && t != w->type) || (w->no_types & (1u << t)) != 0)
		return (false);
	for (i = 0; i < w->nprohibit; i++)
		if (strcmp(ifp->if_xname, w->prohibit[i]) == 0)
			return (false);
	return (true);
}

/* is dst inside a subnet of the interface? */
static bool
necp_on_link(struct ifnet *ifp, const struct sockaddr *dst)
{
	struct ifaddr *ifa;

	CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
		if (ifa->ifa_addr->sa_family != dst->sa_family || ifa->ifa_netmask == NULL)
			continue;
		if (dst->sa_family == AF_INET) {
			uint32_t a = ((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr, m = ((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;

			if (((a ^ ((const struct sockaddr_in *)dst)->sin_addr.s_addr) & m) == 0)
				return (true);
		} else {
			const uint8_t *a = ((const struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr.s6_addr, *m = ((const struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr.s6_addr;
			const uint8_t *d = ((const struct sockaddr_in6 *)dst)->sin6_addr.s6_addr;
			int i;

			for (i = 0; i < 16 && ((a[i] ^ d[i]) & m[i]) == 0; i++)
				;
			if (i == 16)
				return (true);
		}
	}
	return (false);
}

/*
 * The interface that carries dst under the constraints, NULL if none (in the net epoch).  First the unscoped route; when its interface is not allowed, every allowed
 * interface with its scoped routes, as XNU falls back to a scoped route.
 */
static struct ifnet *
necp_route(const struct sockaddr *dst, const struct necp_want *w, bool *direct)
{
	struct nhop_object *nh;
	struct ifnet *ifp;
	uint32_t fib;

	nh = rib_lookup(RT_DEFAULT_FIB, dst, NHR_NONE, 0);
	if (nh != NULL && (nh->nh_flags & (NHF_REJECT | NHF_BLACKHOLE)) == 0) {
		/* an address of this host goes over lo0; the path is that of the loopback */
		if (necp_if_ok(nh->nh_ifp, w)) {
			*direct = (nh->nh_flags & NHF_GATEWAY) == 0;
			return (nh->nh_ifp);
		}
	}
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link) {
		if (((ifp->if_flags & IFF_LOOPBACK) != 0 && w->bound[0] == '\0') || !necp_if_ok(ifp, w))
			continue;
		if ((fib = nxnu_scope_fib_of(ifp->if_index)) != 0 && (nh = rib_lookup(fib, dst, NHR_NONE, 0)) != NULL && nh->nh_ifp == ifp) {
			*direct = (nh->nh_flags & NHF_GATEWAY) == 0;
			return (ifp);
		}
		if (necp_on_link(ifp, dst)) {
			*direct = true;
			return (ifp);
		}
	}
	return (NULL);
}

/* the result of a client: what the kernel tells about the path */
static uint32_t
necp_build_result(const struct necp_client *c, uint8_t *b)
{
	struct necp_want w;
	struct epoch_tracker et;
	struct ifnet *ifp = NULL;
	struct ifaddr *ifa;
	uint32_t off = 0, l, zero = 0, mtu = 0, idx = 0, flags = 0;
	uint32_t ifr[2];
	bool direct = false, v4 = false, v6 = false, local = false;

	necp_parse(c->params, c->plen, &w);
	NET_EPOCH_ENTER(et);
	if (w.dst.ss_family != 0) {
		if (w.dst.ss_family == AF_INET)
			local = (ntohl(((struct sockaddr_in *)&w.dst)->sin_addr.s_addr) >> 24) == 127;
		else
			local = IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)&w.dst)->sin6_addr);
		ifp = necp_route((struct sockaddr *)&w.dst, &w, &direct);
	} else {					/* no remote endpoint (a path monitor): is there a default route, IPv4 or IPv6? */
		struct sockaddr_in any4 = { .sin_len = sizeof(any4), .sin_family = AF_INET };
		struct sockaddr_in6 any6 = { .sin6_len = sizeof(any6), .sin6_family = AF_INET6 };

		if ((ifp = necp_route((struct sockaddr *)&any4, &w, &direct)) == NULL)
			ifp = necp_route((struct sockaddr *)&any6, &w, &direct);
		direct = false;
	}
	if (ifp != NULL) {
		idx = ifp->if_index;
		mtu = ifp->if_mtu;
		local = local || (ifp->if_flags & IFF_LOOPBACK) != 0;
		CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
			if (ifa->ifa_addr->sa_family == AF_INET)
				v4 = true;
			else if (ifa->ifa_addr->sa_family == AF_INET6 && !IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr))
				v6 = true;
		}
		flags = RF_SATISFIED | RF_FLOW_ASSIGNED | RF_FLOW_VIABLE | RF_ALLOW_QOS | (v4 ? RF_HAS_IPV4 : 0) | (v6 ? RF_HAS_IPV6 : 0);
		if (direct)
			flags |= RF_IS_DIRECT;
	}
	NET_EPOCH_EXIT(et);
	if (local)
		flags |= RF_IS_LOCAL;
	off = tlv_put(b, off, R_CLIENT_ID, c->id, 16);
	l = 1;						/* NECP_KERNEL_POLICY_RESULT_PASS */
	off = tlv_put(b, off, R_POLICY_RESULT, &l, 4);
	off = tlv_put(b, off, R_POLICY_PARAM, &zero, 4);
	off = tlv_put(b, off, R_FILTER_UNIT, &zero, 4);
	off = tlv_put(b, off, R_FLAGS, &flags, 4);
	if (idx != 0) {
		ifr[0] = 1; ifr[1] = idx;		/* generation, index */
		off = tlv_put(b, off, R_INTERFACE, ifr, 8);
		off = tlv_put(b, off, R_MTU, &mtu, 4);
	}
	return (off);
}

/* build the result again; true when it is another one than before (necp_mtx held, curvnet set) */
static bool
necp_refresh(struct necp_client *c)
{
	uint8_t b[NECP_RESULT_MAX];
	uint32_t len = necp_build_result(c, b);

	if (len == c->rlen && memcmp(b, c->result, len) == 0)
		return (false);
	memcpy(c->result, b, len);
	c->rlen = len;
	c->unread = true;
	return (true);
}

static void
necp_wake(struct necp_fdata *d)
{
	selwakeup(&d->si);
	KNOTE_LOCKED(&d->si.si_note, 0);
}

/* routes, addresses or links changed (net_xnu_scope.c, on a task) */
void
darwin_necp_path_update(void)
{
	struct necp_fdata *d;
	struct necp_client *c;

	mtx_lock(&necp_mtx);
	LIST_FOREACH(d, &necp_fds, link) {
		bool changed = false;

		CURVNET_SET(d->vnet);
		LIST_FOREACH(c, &d->clients, link)
			if (necp_refresh(c))
				changed = true;
		CURVNET_RESTORE();
		if (changed)
			necp_wake(d);
	}
	mtx_unlock(&necp_mtx);
}

/* ---- the descriptor ---- */

static bool
necp_unread(const struct necp_fdata *d)
{
	const struct necp_client *c;

	LIST_FOREACH(c, &d->clients, link)
		if (c->unread)
			return (true);
	return (false);
}

static int
necp_fo_poll(struct file *fp, int events, struct ucred *cred __unused, struct thread *td)
{
	struct necp_fdata *d = fp->f_data;
	int revents = 0;

	mtx_lock(&necp_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0) {
		if (necp_unread(d))
			revents = events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &d->si);
	}
	mtx_unlock(&necp_mtx);
	return (revents);
}

static void
necp_kqdetach(struct knote *kn)
{
	struct necp_fdata *d = kn->kn_hook;

	knlist_remove(&d->si.si_note, kn, 0);
}

static int
necp_kqread(struct knote *kn, long hint __unused)
{
	return (necp_unread(kn->kn_hook));		/* the knlist's lock is necp_mtx */
}

static const struct filterops necp_read_filtops = {
	.f_isfd = 1,
	.f_detach = necp_kqdetach,
	.f_event = necp_kqread,
};

static int
necp_fo_kqfilter(struct file *fp, struct knote *kn)
{
	struct necp_fdata *d = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &necp_read_filtops;
	kn->kn_hook = d;
	knlist_add(&d->si.si_note, kn, 0);
	return (0);
}

static void
necp_client_free(struct necp_client *c)
{
	free(c->params, M_DARWIN_NECP);
	free(c, M_DARWIN_NECP);
}

static int
necp_fo_close(struct file *fp, struct thread *td __unused)
{
	struct necp_fdata *d = fp->f_data;
	struct necp_client *c;

	mtx_lock(&necp_mtx);
	LIST_REMOVE(d, link);
	mtx_unlock(&necp_mtx);
	while ((c = LIST_FIRST(&d->clients)) != NULL) {
		LIST_REMOVE(c, link);
		atomic_subtract_int(&necp_nclients, 1);
		necp_client_free(c);
	}
	seldrain(&d->si);
	knlist_clear(&d->si.si_note, 0);
	knlist_destroy(&d->si.si_note);
	free(d, M_DARWIN_NECP);
	fp->f_ops = &badfileops;
	return (0);
}

static int
necp_fo_stat(struct file *fp __unused, struct stat *sb, struct ucred *cred __unused)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	return (0);
}

static int
necp_fo_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif, struct filedesc *fdp __unused)
{
	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static struct fileops necp_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = necp_fo_poll,
	.fo_kqfilter = necp_fo_kqfilter,
	.fo_stat = necp_fo_stat,
	.fo_close = necp_fo_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = necp_fo_fill_kinfo,
};

/* necp_open(flags): a descriptor that holds the clients */
static int
darwin_necp_open(struct thread *td, struct darwin_args *uap __unused)
{
	struct necp_fdata *d;
	struct file *fp;
	int error, fd;

	if ((error = falloc(td, &fp, &fd, O_CLOEXEC)) != 0)
		return (error);
	d = malloc(sizeof(*d), M_DARWIN_NECP, M_WAITOK | M_ZERO);
	LIST_INIT(&d->clients);
	d->vnet = TD_TO_VNET(td);
	knlist_init_mtx(&d->si.si_note, &necp_mtx);
	mtx_lock(&necp_mtx);
	LIST_INSERT_HEAD(&necp_fds, d, link);
	mtx_unlock(&necp_mtx);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, d, &necp_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_open(%#lx) -> fd %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)uap->a[0], fd);
	return (0);
}

/* the blocks of a flow go back to the system (the caller's address space) */
static void
necp_flow_unmap(struct proc *p, struct necp_flow *f)
{
	u_int i;

	for (i = 0; i < NECP_FLOW_MAX_STATS; i++)
		if (f->addr[i] != 0)
			vm_map_remove(&p->p_vmspace->vm_map, (vm_offset_t)f->addr[i], (vm_offset_t)(f->addr[i] + round_page(f->size[i])));
}

/*
 * ADD_FLOW, input and output: struct necp_client_add_flow { uuid agent_uuid; uuid registration_id; u16 flags; u16 stats_request_count; struct { u32 type; u32 version; u32 size; u64 stats_addr } [count] }
 * (packed outside, the requests are 24 bytes each).  The registration id is made here; every request gets a zeroed block of the caller's memory with the statistics header (type, version)
 * and its address in stats_addr.
 */
static int
necp_add_flow(struct thread *td, uint64_t baddr, uint32_t bsize)
{
	struct necp_flow *f;
	uint8_t *b;
	uint16_t count;
	uint32_t i, nflows = 0;
	int error = 0;

	if (bsize < NECP_FLOW_HDR || bsize > NECP_FLOW_HDR + NECP_FLOW_MAX_STATS * NECP_FLOW_STATS_REQ + 256)
		return (EINVAL);
	b = malloc(bsize, M_DARWIN_NECP, M_WAITOK | M_ZERO);
	if ((error = copyin((void *)(uintptr_t)baddr, b, bsize)) != 0)
		goto out;
	memcpy(&count, b + 34, 2);
	if (count > NECP_FLOW_MAX_STATS || NECP_FLOW_HDR + (uint32_t)count * NECP_FLOW_STATS_REQ > bsize) {
		error = EINVAL;
		goto out;
	}
	f = malloc(sizeof(*f), M_DARWIN_NECP, M_WAITOK | M_ZERO);
	f->pid = td->td_proc->p_pid;
	arc4rand(f->id, 16, 0);
	f->id[6] = (f->id[6] & 0x0f) | 0x40; f->id[8] = (f->id[8] & 0x3f) | 0x80;
	memcpy(b + 16, f->id, 16);
	for (i = 0; i < count && error == 0; i++) {
		uint8_t *r = b + NECP_FLOW_HDR + i * NECP_FLOW_STATS_REQ;
		uint32_t type, ver, size;
		struct mmap_req mr = { 0 };
		uint64_t addr;
		uint32_t hdr[4] = { 0 };

		memcpy(&type, r, 4); memcpy(&ver, r + 4, 4); memcpy(&size, r + 8, 4);
		if (size < 16 || size > NECP_STATS_MAX_SIZE) {
			error = EINVAL;
			break;
		}
		mr.mr_hint = 0;
		mr.mr_len = round_page(size);
		mr.mr_prot = PROT_READ | PROT_WRITE;
		mr.mr_flags = MAP_ANON | MAP_PRIVATE;
		mr.mr_fd = -1;
		if ((error = kern_mmap(td, &mr)) != 0)
			break;
		addr = (uint64_t)td->td_retval[0];
		f->addr[i] = addr;
		f->size[i] = size;
		hdr[0] = type; hdr[1] = ver;
		if ((error = copyout(hdr, (void *)(uintptr_t)addr, sizeof(hdr))) != 0)
			break;
		memcpy(r + 16, &addr, 8);
	}
	td->td_retval[0] = 0;
	if (error == 0)
		error = copyout(b, (void *)(uintptr_t)baddr, bsize);
	if (error == 0) {
		struct necp_flow *o;

		mtx_lock(&necp_mtx);
		LIST_FOREACH(o, &necp_flows, link)
			if (o->pid == f->pid)
				nflows++;
		if (nflows >= 512)
			error = ENOMEM;
		else
			LIST_INSERT_HEAD(&necp_flows, f, link);
		mtx_unlock(&necp_mtx);
	}
	if (error != 0) {
		necp_flow_unmap(td->td_proc, f);
		free(f, M_DARWIN_NECP);
	}
out:
	free(b, M_DARWIN_NECP);
	return (error);
}

/* REMOVE_FLOW: the registration id; the blocks of the flow are unmapped */
static int
necp_remove_flow(struct thread *td, const uint8_t *id, uint32_t idlen)
{
	struct necp_flow *f, *found = NULL;

	if (idlen < 16)
		return (EINVAL);
	mtx_lock(&necp_mtx);
	LIST_FOREACH(f, &necp_flows, link)
		if (f->pid == td->td_proc->p_pid && memcmp(f->id, id, 16) == 0) { found = f; break; }
	if (found != NULL)
		LIST_REMOVE(found, link);
	mtx_unlock(&necp_mtx);
	if (found == NULL)
		return (ENOENT);
	necp_flow_unmap(td->td_proc, found);
	free(found, M_DARWIN_NECP);
	return (0);
}

/*
 * necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size): the return value is the number of bytes written for the copy actions.
 */
static struct necp_client *
necp_find(struct necp_fdata *d, const uint8_t *id)
{
	struct necp_client *c;

	mtx_assert(&necp_mtx, MA_OWNED);
	LIST_FOREACH(c, &d->clients, link)
		if (memcmp(c->id, id, 16) == 0)
			return (c);
	return (NULL);
}

static int
necp_action(struct thread *td, struct darwin_args *uap, struct necp_fdata *d)
{
	uint32_t action = (uint32_t)uap->a[1], idlen = (uint32_t)uap->a[3], bsize = (uint32_t)uap->a[5];
	uint64_t idaddr = uap->a[2], baddr = uap->a[4];
	struct necp_client *c = NULL, *n;
	uint8_t id[16] = { 0 }, *buf = NULL;
	static const uint8_t noid[16];
	int error = 0;
	uint32_t len = 0;

	td->td_retval[0] = 0;
	if (idlen >= 16 && idaddr != 0 && action != NECP_ACTION_ADD && action != NECP_ACTION_COPY_LIST && action != NECP_ACTION_COPY_INTERFACE &&
	    (error = copyin((void *)(uintptr_t)idaddr, id, 16)) != 0)
		return (error);
	switch (action) {
	case NECP_ACTION_ADD:
		if (idlen < 16 || idaddr == 0 || bsize > NECP_MAX_PARAMS)
			return (EINVAL);
		if (necp_nclients >= NECP_MAX_CLIENTS)
			return (ENOMEM);
		c = malloc(sizeof(*c), M_DARWIN_NECP, M_WAITOK | M_ZERO);
		if (bsize > 0) {
			c->params = malloc(bsize, M_DARWIN_NECP, M_WAITOK);
			if ((error = copyin((void *)(uintptr_t)baddr, c->params, bsize)) != 0) {
				necp_client_free(c);
				return (error);
			}
			c->plen = bsize;
		}
		arc4rand(c->id, 16, 0);
		c->id[6] = (c->id[6] & 0x0f) | 0x40; c->id[8] = (c->id[8] & 0x3f) | 0x80;	/* a version 4 UUID */
		if ((error = copyout(c->id, (void *)(uintptr_t)idaddr, 16)) != 0) {
			necp_client_free(c);
			return (error);
		}
		mtx_lock(&necp_mtx);
		CURVNET_SET(d->vnet);
		(void)necp_refresh(c);
		CURVNET_RESTORE();
		LIST_INSERT_HEAD(&d->clients, c, link);
		atomic_add_int(&necp_nclients, 1);
		necp_wake(d);
		mtx_unlock(&necp_mtx);
		return (0);
	case NECP_ACTION_REMOVE:
		mtx_lock(&necp_mtx);
		if ((c = necp_find(d, id)) != NULL)
			LIST_REMOVE(c, link);
		mtx_unlock(&necp_mtx);
		if (c == NULL)
			return (ENOENT);
		atomic_subtract_int(&necp_nclients, 1);
		necp_client_free(c);
		return (0);
	case NECP_ACTION_COPY_PARAMETERS:
	case NECP_ACTION_COPY_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT_FINAL: {
		bool params = action == NECP_ACTION_COPY_PARAMETERS, updated = action != NECP_ACTION_COPY_RESULT && !params;
		bool wild = memcmp(id, noid, 16) == 0;

		if (baddr == 0 || bsize == 0)
			return (EINVAL);
		buf = malloc(params ? NECP_MAX_PARAMS : NECP_RESULT_MAX, M_DARWIN_NECP, M_WAITOK | M_ZERO);
		mtx_lock(&necp_mtx);
		if (wild && !params) {				/* an id of zeros: any client whose result was not read */
			LIST_FOREACH(c, &d->clients, link)
				if (c->unread)
					break;
		} else if ((c = necp_find(d, id)) == NULL)
			error = ENOENT;
		if (c != NULL && params) {
			len = c->plen;
			if (len > 0)
				memcpy(buf, c->params, len);
		} else if (c != NULL && (!updated || c->unread)) {
			len = c->rlen;
			memcpy(buf, c->result, len);
			if (len <= bsize || action == NECP_ACTION_COPY_UPDATED_RESULT_FINAL)
				c->unread = false;
		}
		mtx_unlock(&necp_mtx);
		if (error == 0 && len > bsize)
			error = EINVAL;
		else if (error == 0 && len > 0 && (error = copyout(buf, (void *)(uintptr_t)baddr, len)) == 0)
			td->td_retval[0] = len;
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_COPY_LIST: {
		uint32_t cnt = 0, max;

		if (bsize < 4)
			return (EINVAL);
		max = MIN((bsize - 4) / 16, NECP_MAX_CLIENTS);
		buf = malloc(4 + max * 16, M_DARWIN_NECP, M_WAITOK | M_ZERO);
		mtx_lock(&necp_mtx);
		LIST_FOREACH(n, &d->clients, link)
			if (cnt < max)
				memcpy(buf + 4 + 16 * cnt++, n->id, 16);
		mtx_unlock(&necp_mtx);
		memcpy(buf, &cnt, 4);
		len = 4 + cnt * 16;
		if ((error = copyout(buf, (void *)(uintptr_t)baddr, len)) == 0)
			td->td_retval[0] = len;
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_COPY_INTERFACE: {		/* the "client id" is the interface index in 4 bytes; struct necp_interface_details, 116 bytes */
		uint8_t det[116];
		uint32_t ix, v;
		struct ifnet *ifp;
		struct epoch_tracker et;
		bool found = false;

		if (idlen < 4 || bsize < sizeof(det) || (error = copyin((void *)(uintptr_t)idaddr, &ix, 4)) != 0)
			return (error != 0 ? error : EINVAL);
		memset(det, 0, sizeof(det));
		CURVNET_SET(TD_TO_VNET(td));
		NET_EPOCH_ENTER(et);
		if ((ifp = ifnet_byindex(ix)) != NULL) {
			found = true;
			strlcpy((char *)det, ifp->if_xname, 24);
			v = ifp->if_index; memcpy(det + 24, &v, 4);
			v = 1; memcpy(det + 28, &v, 4);				/* generation */
			v = (ifp->if_flags & IFF_LOOPBACK) ? 1 : 2; memcpy(det + 32, &v, 4);	/* functional type: loopback, wired */
			v = (ifp->if_flags & IFF_MULTICAST) ? 0x200 : 0; memcpy(det + 40, &v, 4);
			if ((ifp->if_flags & IFF_LOOPBACK) == 0) { v |= 0x3000; memcpy(det + 40, &v, 4); }	/* IPv4 and IPv6 routable */
			v = ifp->if_mtu; memcpy(det + 44, &v, 4);
		}
		NET_EPOCH_EXIT(et);
		CURVNET_RESTORE();
		if (!found)
			return (ENOENT);
		if ((error = copyout(det, (void *)(uintptr_t)baddr, sizeof(det))) == 0)
			td->td_retval[0] = sizeof(det);
		return (error);
	}
	case NECP_ACTION_ADD_FLOW:
		mtx_lock(&necp_mtx);
		c = necp_find(d, id);
		mtx_unlock(&necp_mtx);
		if (c == NULL)
			return (ENOENT);
		return (necp_add_flow(td, baddr, bsize));
	case NECP_ACTION_REMOVE_FLOW:
		return (necp_remove_flow(td, id, idlen));	/* the "client id" is the registration id here */
	case NECP_ACTION_CLAIM:
	case NECP_ACTION_AGENT:
	case NECP_ACTION_UPDATE_CACHE:
		return (0);
	case NECP_ACTION_MAP_SYSCTLS:
		return (ENOTSUP);
	default:
		if (darwin_necp_trace)
			printf("darwinator: %s[%d]: necp_client_action %u is not implemented\n", td->td_proc->p_comm, td->td_proc->p_pid, action);
		return (ENOTSUP);
	}
}

/*
 * necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size): the return value is the number of bytes written for the copy actions.
 */
static int
darwin_necp_client_action(struct thread *td, struct darwin_args *uap)
{
	cap_rights_t rights;
	struct file *fp;
	int error;

	if ((error = fget(td, (int)uap->a[0], cap_rights_init_one(&rights, CAP_READ), &fp)) != 0)
		return (error);
	if (fp->f_ops != &necp_fileops)
		error = EBADF;
	else
		error = necp_action(td, uap, fp->f_data);
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_client_action(fd %d, action %u) -> %d, %ld\n", td->td_proc->p_comm, td->td_proc->p_pid, (int)uap->a[0],
		    (u_int)uap->a[1], error, (long)td->td_retval[0]);
	fdrop(fp, td);
	return (error);
}

void
darwin_necp_exit(struct proc *p)
{
	struct necp_flow *f, *ft;

	mtx_lock(&necp_mtx);
	LIST_FOREACH_SAFE(f, &necp_flows, link, ft)
		if (f->pid == p->p_pid) {
			LIST_REMOVE(f, link);
			free(f, M_DARWIN_NECP);		/* the address space goes with the process */
		}
	mtx_unlock(&necp_mtx);
}

static const struct { int num, nargs; sy_call_t *fn; const char *name; } darwin_necp_calls[] = {
	{ 501, 1, (sy_call_t *)darwin_necp_open, "necp_open" },
	{ 502, 6, (sy_call_t *)darwin_necp_client_action, "necp_client_action" },
};

void
darwin_necp_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_necp_calls); i++) {
		int n = darwin_necp_calls[i].num;

		if (darwin_sysent[n].sy_call != NULL)
			continue;
		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_necp_calls[i].nargs, .sy_call = darwin_necp_calls[i].fn,
		    .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_necp_calls[i].name;
	}
}
