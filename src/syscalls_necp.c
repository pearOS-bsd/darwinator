/*
 * NECP (Network Extension Control Policy): necp_open (501) and necp_client_action (502), the way Network.framework asks the kernel about a path before it makes a socket.  A program
 * adds a client (a TLV list of parameters: the remote endpoint, the interface it wants ...), reads the result (which interface, whether the path is satisfied) and removes it.  The
 * sockets themselves are normal sockets; the kernel only keeps the clients and answers the path with the interface that the remote address is reachable on.
 *
 * This is the kernel side of the question "is there a path": ADD, REMOVE, COPY_PARAMETERS, COPY_RESULT / COPY_UPDATED_RESULT(_FINAL), COPY_LIST, COPY_INTERFACE, ADD_FLOW /
 * REMOVE_FLOW (registration id and the statistics blocks), CLAIM, AGENT (accepted, nothing is done), MAP_SYSCTLS (ENOTSUP).  There are no agents, no policy session and no nexus: a path is always satisfied when an interface is up.  The
 * constants and the layout of the result are those of Apple's public header bsd/net/necp.h (APSL, read for the numbers only; no code is copied).
 */
#include <sys/param.h>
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
#include <sys/mman.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/vnet.h>
#include <netinet/in.h>

#include "darwinator.h"
#include "darwin_abi.h"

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

#define	TLV_REMOTE_ENDPOINT	201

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
#define	RF_HAS_IPV4	0x0004
#define	RF_HAS_IPV6	0x0008
#define	RF_SATISFIED	0x0020
#define	RF_FLOW_ASSIGNED 0x0040
#define	RF_FLOW_VIABLE	0x0080
#define	RF_ALLOW_QOS	0x1000

#define	NECP_MAX_CLIENTS	4096
#define	NECP_MAX_PARAMS		16384

struct necp_client {
	LIST_ENTRY(necp_client)	link;
	uint8_t			id[16];
	pid_t			pid;
	uint8_t			*params;
	uint32_t		plen;
	uint32_t		ifindex;	/* what the result said at the last copy */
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
static LIST_HEAD(, necp_client) necp_clients = LIST_HEAD_INITIALIZER(necp_clients);
static struct mtx necp_mtx;
static int necp_nclients;
static int necp_inited;

static void
necp_init(void)
{
	if (!necp_inited) {
		mtx_init(&necp_mtx, "darwin necp", NULL, MTX_DEF);
		necp_inited = 1;
	}
}

/* necp_open(flags): a descriptor for the clients of the process (a handle to /dev/null: the clients are kept by the process id, not by the descriptor) */
static int
darwin_necp_open(struct thread *td, struct darwin_args *uap __unused)
{
	int error;

	necp_init();
	error = kern_openat(td, AT_FDCWD, "/dev/null", UIO_SYSSPACE, O_RDWR | O_CLOEXEC, 0);
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_open(%#lx) -> fd %ld error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)uap->a[0], (long)td->td_retval[0], error);
	return (error);
}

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

static const uint8_t *
tlv_find(const uint8_t *b, uint32_t blen, uint8_t type, uint32_t *len)
{
	uint32_t off = 0, l;

	while (off + 5 <= blen) {
		memcpy(&l, b + off + 1, 4);
		if (l > blen - off - 5)
			return (NULL);
		if (b[off] == type) {
			*len = l;
			return (b + off + 5);
		}
		off += 5 + l;
	}
	return (NULL);
}

/* the index of the interface that reaches the address: lo0 for the loopback, else the first interface that is up and no loopback (0: none) */
static uint32_t
necp_pick_if(const struct sockaddr *sa, uint32_t bound, uint32_t *mtu, bool *v6)
{
	struct ifnet *ifp;
	struct epoch_tracker et;
	uint32_t idx = 0;
	bool loop = false;

	if (sa != NULL && sa->sa_family == AF_INET)
		loop = (ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr) >> 24) == 127;
	else if (sa != NULL && sa->sa_family == AF_INET6)
		loop = IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)sa)->sin6_addr);
	*v6 = (sa != NULL && sa->sa_family == AF_INET6);
	CURVNET_SET(TD_TO_VNET(curthread));
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link) {
		if ((ifp->if_flags & IFF_UP) == 0)
			continue;
		if (bound != 0) {
			if (ifp->if_index != bound)
				continue;
		} else if (loop != ((ifp->if_flags & IFF_LOOPBACK) != 0))
			continue;
		idx = ifp->if_index;
		*mtu = ifp->if_mtu;
		break;
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	return (idx);
}

/* the result of a client: what the kernel tells about the path */
static uint32_t
necp_build_result(struct necp_client *c, uint8_t *b)
{
	const uint8_t *v;
	uint32_t off = 0, l, zero = 0, mtu = 1500, idx, flags;
	const struct sockaddr *sa = NULL;
	uint32_t ifr[2];
	bool v6 = false;

	if (c->params != NULL) {
		if ((v = tlv_find(c->params, c->plen, TLV_REMOTE_ENDPOINT, &l)) != NULL && l >= 2 && l >= v[0])
			sa = (const struct sockaddr *)(const void *)v;
	}
	idx = necp_pick_if(sa, 0, &mtu, &v6);
	flags = idx != 0 ? (RF_SATISFIED | RF_FLOW_ASSIGNED | RF_FLOW_VIABLE | RF_ALLOW_QOS | (v6 ? RF_HAS_IPV6 : RF_HAS_IPV4)) : 0;
	if (sa != NULL && ((sa->sa_family == AF_INET && (ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr) >> 24) == 127) ||
	    (sa->sa_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)sa)->sin6_addr))))
		flags |= RF_IS_LOCAL;
	c->ifindex = idx;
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
static int
darwin_necp_client_action(struct thread *td, struct darwin_args *uap)
{
	uint32_t action = (uint32_t)uap->a[1], idlen = (uint32_t)uap->a[3], bsize = (uint32_t)uap->a[5];
	uint64_t idaddr = uap->a[2], baddr = uap->a[4];
	struct necp_client *c = NULL, *n;
	uint8_t id[16], *buf = NULL;
	int error = 0;
	uint32_t len = 0;

	necp_init();
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_client_action(fd %ld, action %u, id %#lx len %u, buffer %#lx size %u)\n", td->td_proc->p_comm, td->td_proc->p_pid, (long)uap->a[0], action, (u_long)idaddr, idlen, (u_long)baddr, bsize);
	td->td_retval[0] = 0;
	if (idlen >= 16 && idaddr != 0 && action != NECP_ACTION_ADD && action != NECP_ACTION_COPY_LIST && action != NECP_ACTION_COPY_INTERFACE) {
		if ((error = copyin((void *)(uintptr_t)idaddr, id, 16)) != 0)
			return (error);
		mtx_lock(&necp_mtx);
		LIST_FOREACH(n, &necp_clients, link)
			if (memcmp(n->id, id, 16) == 0) { c = n; break; }
		mtx_unlock(&necp_mtx);
	}
	switch (action) {
	case NECP_ACTION_ADD:
		if (idlen < 16 || idaddr == 0 || bsize > NECP_MAX_PARAMS)
			return (EINVAL);
		c = malloc(sizeof(*c), M_DARWIN_NECP, M_WAITOK | M_ZERO);
		if (bsize > 0) {
			c->params = malloc(bsize, M_DARWIN_NECP, M_WAITOK);
			if ((error = copyin((void *)(uintptr_t)baddr, c->params, bsize)) != 0) {
				free(c->params, M_DARWIN_NECP); free(c, M_DARWIN_NECP);
				return (error);
			}
			c->plen = bsize;
		}
		arc4rand(c->id, 16, 0);
		c->id[6] = (c->id[6] & 0x0f) | 0x40; c->id[8] = (c->id[8] & 0x3f) | 0x80;	/* a version 4 UUID */
		c->pid = td->td_proc->p_pid;
		if ((error = copyout(c->id, (void *)(uintptr_t)idaddr, 16)) != 0) {
			free(c->params, M_DARWIN_NECP); free(c, M_DARWIN_NECP);
			return (error);
		}
		mtx_lock(&necp_mtx);
		if (necp_nclients >= NECP_MAX_CLIENTS) {
			mtx_unlock(&necp_mtx);
			free(c->params, M_DARWIN_NECP); free(c, M_DARWIN_NECP);
			return (ENOMEM);
		}
		LIST_INSERT_HEAD(&necp_clients, c, link);
		necp_nclients++;
		mtx_unlock(&necp_mtx);
		return (0);
	case NECP_ACTION_REMOVE:
		if (c == NULL)
			return (ENOENT);
		mtx_lock(&necp_mtx);
		LIST_REMOVE(c, link);
		necp_nclients--;
		mtx_unlock(&necp_mtx);
		free(c->params, M_DARWIN_NECP); free(c, M_DARWIN_NECP);
		return (0);
	case NECP_ACTION_COPY_PARAMETERS:
		if (c == NULL)
			return (ENOENT);
		if (c->plen > bsize)
			return (EINVAL);
		if (c->plen > 0 && (error = copyout(c->params, (void *)(uintptr_t)baddr, c->plen)) != 0)
			return (error);
		td->td_retval[0] = c->plen;
		return (0);
	case NECP_ACTION_COPY_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT_FINAL:
		if (c == NULL)
			return (ENOENT);
		buf = malloc(512, M_DARWIN_NECP, M_WAITOK | M_ZERO);
		len = necp_build_result(c, buf);
		if (len > bsize)
			error = EINVAL;
		else if ((error = copyout(buf, (void *)(uintptr_t)baddr, len)) == 0)
			td->td_retval[0] = len;
		free(buf, M_DARWIN_NECP);
		return (error);
	case NECP_ACTION_COPY_LIST:
		len = 4;
		if (bsize < len)
			return (EINVAL);
		mtx_lock(&necp_mtx);
		{
			uint32_t cnt = 0;

			LIST_FOREACH(n, &necp_clients, link)
				if (n->pid == td->td_proc->p_pid && 4 + (cnt + 1) * 16 <= bsize) {
					cnt++;
					len = 4 + cnt * 16;
				}
			mtx_unlock(&necp_mtx);
			buf = malloc(len, M_DARWIN_NECP, M_WAITOK | M_ZERO);
			memcpy(buf, &cnt, 4);
			mtx_lock(&necp_mtx);
			cnt = 0;
			LIST_FOREACH(n, &necp_clients, link)
				if (n->pid == td->td_proc->p_pid && 4 + (cnt + 1) * 16 <= len)
					memcpy(buf + 4 + 16 * cnt++, n->id, 16);
		}
		mtx_unlock(&necp_mtx);
		error = copyout(buf, (void *)(uintptr_t)baddr, len);
		free(buf, M_DARWIN_NECP);
		if (error == 0)
			td->td_retval[0] = len;
		return (error);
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

void
darwin_necp_exit(struct proc *p)
{
	struct necp_client *c, *t;
	struct necp_flow *f, *ft;

	if (!necp_inited)
		return;
	mtx_lock(&necp_mtx);
	LIST_FOREACH_SAFE(f, &necp_flows, link, ft)
		if (f->pid == p->p_pid) {
			LIST_REMOVE(f, link);
			free(f, M_DARWIN_NECP);		/* the address space goes with the process */
		}
	LIST_FOREACH_SAFE(c, &necp_clients, link, t)
		if (c->pid == p->p_pid) {
			LIST_REMOVE(c, link);
			necp_nclients--;
			free(c->params, M_DARWIN_NECP);
			free(c, M_DARWIN_NECP);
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
